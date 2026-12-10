import asyncio
from uuid import UUID

from psycopg import Error
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from app.schemas.knowledge_documents import KnowledgeDocumentResponse


class DocumentRegistrationUnavailable(Exception):
    """Registration failed before its transaction could commit."""


class DocumentRegistrationUncertain(Exception):
    """Registration may have committed before the database response was lost."""


async def register_document(
    pool: AsyncConnectionPool | None,
    clerk_user_id: str,
    tenant_id: UUID,
    document_id: UUID,
    fields: dict[str, str | int | None],
) -> tuple[str, KnowledgeDocumentResponse | None]:
    """Commit a file registration and audit entry through the restricted SQL function.

    Args:
        pool: Shared restricted runtime connection pool.
        clerk_user_id: Subject from the verified Clerk token.
        tenant_id: Workspace selected by the caller and independently rechecked in SQL.
        document_id: Server-derived UUID scoped to the tenant, actor, and retry key.
        fields: Validated display metadata, object metadata, and request fingerprint.

    Returns:
        The committed outcome and safe document projection when applicable.

    Raises:
        DocumentRegistrationUnavailable: Registration could not reach commit.
        DocumentRegistrationUncertain: Commit acknowledgement could not be confirmed.
    """
    if pool is None:
        raise DocumentRegistrationUnavailable

    commit_started = False
    try:
        async with asyncio.timeout(5), pool.connection() as connection, connection.transaction():
            await connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            await connection.execute("SET LOCAL statement_timeout = '4s'")
            cursor = await connection.execute(
                """
                SELECT outcome, document
                FROM app_authorization.register_knowledge_document(%s, %s, %s, %s)
                """,
                (clerk_user_id, tenant_id, document_id, Jsonb(fields)),
            )
            row = await cursor.fetchone()
            if row is None:
                raise DocumentRegistrationUnavailable
            outcome, data = row
            document = KnowledgeDocumentResponse.model_validate(data) if data is not None else None

            # The transaction context sends COMMIT on normal exit. Once that starts,
            # loss of the acknowledgement must not trigger deletion of a referenced object.
            commit_started = True
    except (Error, TimeoutError, ValidationError):
        if commit_started:
            raise DocumentRegistrationUncertain from None
        raise DocumentRegistrationUnavailable from None

    return outcome, document
