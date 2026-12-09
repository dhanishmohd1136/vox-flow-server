from base64 import b64decode, urlsafe_b64encode
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
    tenant_not_found,
)
from app.db import categories
from app.schemas.categories import (
    CategoryCreate,
    CategoryListResponse,
    CategoryResponse,
    CategoryUpdate,
)
from app.schemas.tenants import MemberRole

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/categories",
    tags=["categories"],
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "Account or membership lacks permission"},
        404: {"description": "Tenant or category is unavailable"},
        503: {"description": "Category service is temporarily unavailable"},
    },
)
CATEGORY_READ_ROLES = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)


def decode_category_cursor(cursor: str, tenant_id: UUID) -> tuple[int, UUID]:
    """Decode a continuation token issued for the selected workspace.

    Args:
        cursor: Opaque token from a previous category page.
        tenant_id: Authorized workspace ID for the current request.

    Returns:
        Last display order and category UUID.

    Raises:
        AuthError: The token is malformed or belongs to another workspace.
    """
    try:
        padding = "=" * (-len(cursor) % 4)
        decoded = b64decode(cursor + padding, altchars=b"-_", validate=True).decode("ascii")
        workspace, order, category = decoded.split(":")
        display_order = int(order)
        if UUID(workspace) == tenant_id and 0 <= display_order <= 2_147_483_647:
            return display_order, UUID(category)
    except ValueError:
        pass
    raise AuthError(400, "INVALID_CURSOR", "Invalid category cursor")


@router.get("", responses={400: {"description": "Invalid category cursor"}})
async def list_workspace_categories(
    tenant_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
    q: Annotated[str | None, Query(max_length=150, pattern=r"^[^\x00]*$")] = None,
    is_active: bool | None = None,
    cursor: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> CategoryListResponse:
    """List categories in one verified workspace.

    Args:
        tenant_id: Workspace selected in the URL.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.
        user_id: Resolved active account UUID.
        connection: Read transaction shared with authorization.
        q: Optional literal search text for category names and slugs.
        is_active: Optional active status filter.
        cursor: Continuation token from a previous page.
        limit: Maximum number of returned categories.

    Returns:
        A page and an optional continuation token.

    Raises:
        AuthError: Workspace authorization failed or the cursor is invalid.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, CATEGORY_READ_ROLES)
    after = decode_category_cursor(cursor, tenant_id) if cursor is not None else None
    search = None
    if q is not None:
        search = q.strip() or None
    items = await categories.list_categories(connection, tenant_id, search, is_active, after, limit + 1)
    next_cursor = None
    if len(items) > limit:
        items = items[:limit]
        last = items[-1]
        data = f"{tenant_id}:{last.display_order}:{last.id}".encode("ascii")
        next_cursor = urlsafe_b64encode(data).decode("ascii").rstrip("=")
    response.headers["Cache-Control"] = "no-store"
    return CategoryListResponse(items=items, next_cursor=next_cursor)


@router.get("/{category_id}")
async def workspace_category_detail(
    tenant_id: UUID,
    category_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> CategoryResponse:
    """Read an active or inactive category in the authorized workspace.

    Args:
        tenant_id: Workspace selected in the URL.
        category_id: Category selected in the URL.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.
        user_id: Resolved active account UUID.
        connection: Read transaction shared with authorization.

    Returns:
        The category visible in the selected workspace.

    Raises:
        AuthError: Workspace access failed or the category was not found.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, CATEGORY_READ_ROLES)
    category = await categories.get_category(connection, tenant_id, category_id)
    if category is None:
        raise AuthError(404, "NOT_FOUND", "Category not found")
    response.headers["Cache-Control"] = "no-store"
    return category


async def save_workspace_category(
    tenant_id: UUID,
    category_id: UUID | None,
    body: CategoryCreate | CategoryUpdate,
    request: Request,
    response: Response,
    identity: VerifiedClerkIdentity,
) -> CategoryResponse:
    """Submit a validated category write and translate its database outcome.

    Args:
        tenant_id: Workspace selected in the URL and checked during the write.
        category_id: Category to update, or None for creation.
        body: Validated create or patch fields.
        request: Request supplying the restricted connection pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed category.

    Raises:
        AuthError: Account, membership, category, slug or database checks failed.
    """
    try:
        outcome, category = await categories.write_category(
            request.app.state.database_pool, identity.clerk_user_id, tenant_id, category_id,
            body.model_dump(mode="json", exclude_unset=True),
        )
    except categories.CategorySlugTaken:
        raise AuthError(409, "DUPLICATE_SLUG", "This category slug is already in use") from None
    except categories.CategoryWriteUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Category write is temporarily unavailable") from None

    if outcome == "inactive_user":
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    if outcome == "tenant_missing":
        raise tenant_not_found()
    if outcome == "role_denied":
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")
    if outcome == "category_missing":
        raise AuthError(404, "NOT_FOUND", "Category not found")
    if outcome != "ok" or category is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Category write is temporarily unavailable")

    response.headers["Cache-Control"] = "no-store"
    return category


@router.post("", status_code=201, responses={409: {"description": "Category slug already in use"}})
async def create_workspace_category(
    tenant_id: UUID, body: CategoryCreate, request: Request, response: Response,
    identity: VerifiedClerkIdentity,
) -> CategoryResponse:
    """Create an active category for a verified owner or admin.

    Args:
        tenant_id: Workspace selected in the URL.
        body: Validated category fields.
        request: Request supplying the database pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed category.

    Raises:
        AuthError: Write authorization failed or PostgreSQL rejected the write.
    """
    return await save_workspace_category(tenant_id, None, body, request, response, identity)


@router.patch("/{category_id}", responses={409: {"description": "Category slug already in use"}})
async def update_workspace_category(
    tenant_id: UUID, category_id: UUID, body: CategoryUpdate, request: Request, response: Response,
    identity: VerifiedClerkIdentity,
) -> CategoryResponse:
    """Update only the supplied category fields for a verified owner or admin.

    Args:
        tenant_id: Workspace selected in the URL.
        category_id: Category selected in the URL.
        body: Nonempty patch containing only editable fields.
        request: Request supplying the database pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed category after applying the patch.

    Raises:
        AuthError: Write authorization failed or PostgreSQL rejected the write.
    """
    return await save_workspace_category(tenant_id, category_id, body, request, response, identity)
