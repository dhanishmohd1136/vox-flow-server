import asyncio
from datetime import datetime
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.errors import InvalidParameterValue
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from app.schemas.knowledge_documents import KnowledgeDocumentResponse

DocumentPosition = tuple[datetime, UUID]


class DocumentWriteUnavailable(Exception):
    """The knowledge document transaction could not complete."""


class InvalidDocumentPatch(Exception):
    """PostgreSQL rejected the editable document fields."""


async def list_documents(
    connection: AsyncConnection,
    tenant_id: UUID,
    search: str | None,
    status: str | None,
    is_active: bool | None,
    after: DocumentPosition | None,
    limit: int,
) -> list[KnowledgeDocumentResponse]:
    """Read a slice of projected documents under the scoped read role.

    Args:
        connection: Authorized connection with the selected tenant's RLS context.
        tenant_id: Authorized workspace UUID.
        search: Optional literal search of title and filename.
        status: Optional ingestion state.
        is_active: Optional activation filter.
        after: Optional creation timestamp and UUID of the last returned document.
        limit: Maximum number of rows, including a continuation probe.

    Returns:
        Matching documents in newest-first order with UUID as a tie breaker.

    Raises:
        psycopg.Error: The database could not read the page.
    """
    created_at, document_id = after if after is not None else (None, None)
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, title, description, source_type, file_name, file_type, file_size,
                   status, is_active, processed_at, created_at, updated_at
            FROM public.knowledge_documents
            WHERE tenant_id = %s
              AND (%s::text IS NULL OR status = %s)
              AND (%s::boolean IS NULL OR is_active = %s)
              AND (%s::text IS NULL OR strpos(lower(title), lower(%s)) > 0
                                   OR strpos(lower(file_name), lower(%s)) > 0)
              AND (%s::timestamptz IS NULL OR (created_at, id) < (%s, %s))
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            (
                tenant_id, status, status, is_active, is_active, search, search, search,
                created_at, created_at, document_id, limit,
            ),
        )
        return [KnowledgeDocumentResponse.model_validate(row) for row in await cursor.fetchall()]


async def get_document(
    connection: AsyncConnection, tenant_id: UUID, document_id: UUID,
) -> KnowledgeDocumentResponse | None:
    """Read one projected document from the authorized workspace.

    Args:
        connection: Authorized connection with tenant RLS context.
        tenant_id: Authorized workspace UUID.
        document_id: Document UUID selected by the caller.

    Returns:
        The matching document or None when it is unavailable.

    Raises:
        psycopg.Error: The database could not complete the read.
    """
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, title, description, source_type, file_name, file_type, file_size,
                   status, is_active, processed_at, created_at, updated_at
            FROM public.knowledge_documents
            WHERE tenant_id = %s AND id = %s
            """,
            (tenant_id, document_id),
        )
        row = await cursor.fetchone()
        return KnowledgeDocumentResponse.model_validate(row) if row is not None else None


async def write_document(
    pool: AsyncConnectionPool | None,
    clerk_user_id: str,
    tenant_id: UUID,
    document_id: UUID,
    fields: dict[str, str | bool | None],
) -> tuple[str, KnowledgeDocumentResponse | None]:
    """Commit a document patch and audit event through the restricted function.

    Args:
        pool: Shared restricted runtime pool.
        clerk_user_id: Subject from the verified Clerk token.
        tenant_id: Workspace selected in the URL and rechecked by PostgreSQL.
        document_id: Document selected in the URL.
        fields: Validated JSON-compatible editable fields.

    Returns:
        Authorization outcome and projected document if successful.

    Raises:
        InvalidDocumentPatch: PostgreSQL rejected the supplied editable fields.
        DocumentWriteUnavailable: The database write or projected response failed.
    """
    if pool is None:
        raise DocumentWriteUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection, connection.transaction():
            await connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            cursor = await connection.execute(
                """
                SELECT outcome, document
                FROM app_authorization.write_knowledge_document(%s, %s, %s, %s)
                """,
                (clerk_user_id, tenant_id, document_id, Jsonb(fields)),
            )
            row = await cursor.fetchone()
            if row is None:
                raise DocumentWriteUnavailable
            outcome, data = row
            document = KnowledgeDocumentResponse.model_validate(data) if data is not None else None
    except InvalidParameterValue:
        raise InvalidDocumentPatch from None
    except (Error, TimeoutError, ValidationError):
        raise DocumentWriteUnavailable from None

    # Return only after the transaction context commits the row and its audit event.
    return outcome, document
