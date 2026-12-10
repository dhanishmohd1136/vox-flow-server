from base64 import b64decode, urlsafe_b64encode
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from json import dumps
from time import monotonic
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorization_transaction,
    authorize_tenant,
    require_internal_user,
    tenant_not_found,
)
from app.api.document_uploads import UPLOAD_OPENAPI, read_document_form
from app.api.private_validation import PrivateValidationRoute
from app.db import knowledge_document_uploads, knowledge_documents
from app.db.knowledge_documents import DocumentPosition
from app.schemas.knowledge_documents import (
    DocumentStatus,
    KnowledgeDocumentPage,
    KnowledgeDocumentResponse,
    KnowledgeDocumentUpdate,
)
from app.schemas.tenants import MemberRole
from app.services import document_uploads
from app.services.tigris import DocumentStorageUnavailable

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/knowledge/documents",
    tags=["knowledge documents"],
    route_class=PrivateValidationRoute,
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "Account or membership lacks permission"},
        404: {"description": "Workspace or document is unavailable"},
        422: {"description": "Invalid request fields"},
        503: {"description": "Knowledge document service is temporarily unavailable"},
    },
)
MANAGEMENT_ROLES = (MemberRole.OWNER, MemberRole.ADMIN)
UPLOAD_ATTEMPTS_PER_MINUTE = 60


@router.post(
    "/registrations",
    status_code=201,
    responses={
        200: {"model": KnowledgeDocumentResponse, "description": "Matching upload already registered"},
        408: {"description": "Multipart request timed out"},
        409: {"description": "Idempotency key used for different upload content or metadata"},
        413: {"description": "Document or multipart request exceeds the configured size limit"},
        415: {"description": "Unsupported upload media type"},
        429: {"description": "Upload rate limit exceeded"},
    },
    openapi_extra=UPLOAD_OPENAPI,
)
async def register_workspace_document(
    tenant_id: UUID,
    request: Request,
    response: Response,
    identity: VerifiedClerkIdentity,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
) -> KnowledgeDocumentResponse:
    """Upload and register a document after verifying an active owner or admin.

    Args:
        tenant_id: Workspace selected in the URL.
        request: Staff request with an unread multipart body.
        response: HTTP response carrying the commit status and cache directive.
        identity: Verified Clerk identity.
        idempotency_key: Retry UUID supplied by the authenticated caller.

    Returns:
        The safe document projection after a new commit or matching replay.

    Raises:
        AuthError: Authorization, upload validation, storage or registration failed.
    """
    # Release the read snapshot before parsing a slow request or contacting storage.
    async with asynccontextmanager(authorization_transaction)(request, identity) as connection:
        user_id = await require_internal_user(identity, connection)
        await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, MANAGEMENT_ROLES)

    if len(request.headers.getlist("idempotency-key")) != 1:
        raise AuthError(422, "INVALID_DOCUMENT_UPLOAD", "One idempotency key is required")

    storage = request.app.state.document_storage
    if storage is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document storage is temporarily unavailable")

    # Admit only a bounded number of authorized attempts per worker in any minute.
    attempts = request.app.state.document_upload_attempts
    now = monotonic()
    while attempts and attempts[0] <= now - 60:
        attempts.popleft()
    if len(attempts) >= UPLOAD_ATTEMPTS_PER_MINUTE:
        raise AuthError(429, "UPLOAD_RATE_LIMIT", "Too many document upload attempts")
    attempts.append(now)

    file_limit = request.app.state.document_upload_max_bytes
    try:
        async with read_document_form(request, file_limit) as (fields, upload):
            validated_file = await run_in_threadpool(
                document_uploads.validate_document_file, upload, file_limit,
            )
            outcome, document = await document_uploads.upload_document(
                request.app.state.database_pool, storage, identity.clerk_user_id,
                user_id, tenant_id, idempotency_key, fields, upload, validated_file,
            )
    except document_uploads.DocumentTooLarge:
        raise AuthError(413, "DOCUMENT_TOO_LARGE", "Document exceeds the upload size limit") from None
    except document_uploads.UnsupportedDocumentType:
        raise AuthError(415, "UNSUPPORTED_DOCUMENT_TYPE", "Unsupported document file type") from None
    except document_uploads.InvalidDocumentFile:
        raise AuthError(422, "INVALID_DOCUMENT_UPLOAD", "Invalid document file") from None
    except DocumentStorageUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document storage is temporarily unavailable") from None
    except (
        knowledge_document_uploads.DocumentRegistrationUnavailable,
        knowledge_document_uploads.DocumentRegistrationUncertain,
    ):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document registration is temporarily unavailable") from None

    if outcome == "inactive_user":
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    if outcome == "tenant_missing":
        raise tenant_not_found()
    if outcome == "role_denied":
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")
    if outcome == "conflict":
        raise AuthError(409, "IDEMPOTENCY_CONFLICT", "The idempotency key was used for a different upload")
    if outcome not in ("created", "replayed") or document is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document registration is temporarily unavailable")

    if outcome == "replayed":
        response.status_code = 200
    response.headers["Cache-Control"] = "no-store"
    return document


def document_cursor_scope(
    tenant_id: UUID, search: str | None, status: DocumentStatus | None, is_active: bool | None,
) -> str:
    """Identify the workspace and active filters for document pagination.

    Args:
        tenant_id: Workspace verified by the API.
        search: Normalized literal search term, if supplied.
        status: Selected ingestion state, if supplied.
        is_active: Selected activation state, if supplied.

    Returns:
        A fingerprint that does not embed the search text in the cursor.
    """
    selection = dumps([str(tenant_id), search, status, is_active], separators=(",", ":"))
    return sha256(selection.encode()).hexdigest()


def decode_document_cursor(cursor: str, scope: str) -> DocumentPosition:
    """Read the keyset position from a cursor scoped to this selection.

    Args:
        cursor: Continuation token supplied to the list endpoint.
        scope: Fingerprint of the authorized workspace and filters.

    Returns:
        Creation timestamp and UUID of the last document on the prior page.

    Raises:
        AuthError: The token is malformed or belongs to another selection.
    """
    try:
        padding = "=" * (-len(cursor) % 4)
        decoded = b64decode(cursor + padding, altchars=b"-_", validate=True).decode("ascii")
        cursor_scope, timestamp, document_id = decoded.split("|")
        created_at = datetime.fromisoformat(timestamp)
        if cursor_scope == scope and created_at.utcoffset() is not None:
            return created_at.astimezone(UTC), UUID(document_id)
    except (ValueError, OverflowError):
        pass
    raise AuthError(400, "INVALID_CURSOR", "Invalid document cursor")


@router.get("", responses={400: {"description": "Invalid document cursor"}})
async def list_workspace_documents(
    tenant_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
    q: Annotated[str | None, Query(max_length=255, pattern=r"^[^\x00]*$")] = None,
    status: DocumentStatus | None = None,
    is_active: bool | None = None,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> KnowledgeDocumentPage:
    """List document metadata in an owner or admin's verified workspace.

    Args:
        tenant_id: Workspace selected in the URL.
        response: HTTP response carrying the private cache directive.
        identity: Verified Clerk identity.
        user_id: Resolved active internal user UUID.
        connection: Read transaction shared with authorization.
        q: Optional literal search of title and filename.
        status: Optional ingestion-state filter.
        is_active: Optional activation filter.
        cursor: Continuation token from the same selection.
        limit: Maximum documents on this page.

    Returns:
        Matching documents and a continuation token when more rows exist.

    Raises:
        AuthError: Workspace authorization or cursor validation failed.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, MANAGEMENT_ROLES)
    search = q.strip() or None if q is not None else None
    scope = document_cursor_scope(tenant_id, search, status, is_active)
    after = decode_document_cursor(cursor, scope) if cursor is not None else None
    status_value = status.value if status is not None else None
    documents = await knowledge_documents.list_documents(
        connection, tenant_id, search, status_value, is_active, after, limit + 1,
    )
    next_cursor = None
    if len(documents) > limit:
        last = documents[limit - 1]
        timestamp = last.created_at.astimezone(UTC).isoformat()
        payload = f"{scope}|{timestamp}|{last.id}".encode("ascii")
        next_cursor = urlsafe_b64encode(payload).decode("ascii").rstrip("=")

    response.headers["Cache-Control"] = "no-store"
    return KnowledgeDocumentPage(items=documents[:limit], next_cursor=next_cursor)


@router.get("/{document_id}")
async def workspace_document_detail(
    tenant_id: UUID,
    document_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> KnowledgeDocumentResponse:
    """Read one document's management metadata in the authorized workspace.

    Args:
        tenant_id: Workspace selected in the URL.
        document_id: Document selected in the URL.
        response: HTTP response carrying the private cache directive.
        identity: Verified Clerk identity.
        user_id: Resolved active internal user UUID.
        connection: Read transaction shared with authorization.

    Returns:
        The active or inactive document's safe projection.

    Raises:
        AuthError: Workspace access failed or the document was not found.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, MANAGEMENT_ROLES)
    document = await knowledge_documents.get_document(connection, tenant_id, document_id)
    if document is None:
        raise AuthError(404, "NOT_FOUND", "Document not found")

    response.headers["Cache-Control"] = "no-store"
    return document


@router.patch("/{document_id}")
async def update_workspace_document(
    tenant_id: UUID,
    document_id: UUID,
    body: KnowledgeDocumentUpdate,
    request: Request,
    response: Response,
    identity: VerifiedClerkIdentity,
) -> KnowledgeDocumentResponse:
    """Update approved metadata or activation under transactional authorization.

    Args:
        tenant_id: Workspace selected in the URL.
        document_id: Document selected in the URL.
        body: Nonempty patch of editable fields.
        request: HTTP request supplying the restricted connection pool.
        response: HTTP response carrying the private cache directive.
        identity: Verified Clerk identity.

    Returns:
        The document after the database commits the update and audit event.

    Raises:
        AuthError: Account, membership, document or database checks failed.
    """
    try:
        outcome, document = await knowledge_documents.write_document(
            request.app.state.database_pool, identity.clerk_user_id, tenant_id, document_id,
            body.model_dump(mode="json", exclude_unset=True),
        )
    except knowledge_documents.DocumentWriteUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document write is temporarily unavailable") from None
    except knowledge_documents.InvalidDocumentPatch:
        raise AuthError(422, "INVALID_DOCUMENT_PATCH", "Document patch contains invalid fields") from None

    if outcome == "inactive_user":
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    if outcome == "tenant_missing":
        raise tenant_not_found()
    if outcome == "role_denied":
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")
    if outcome == "document_missing":
        raise AuthError(404, "NOT_FOUND", "Document not found")
    if outcome != "ok" or document is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Document write is temporarily unavailable")

    response.headers["Cache-Control"] = "no-store"
    return document
