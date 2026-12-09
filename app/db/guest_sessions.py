from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from psycopg import AsyncConnection


@dataclass(frozen=True)
class GuestSession:
    """Verified guest context for use inside the database transaction.

    Attributes:
        session_id: Internal session identifier.
        tenant_id: Verified tenant owning the session.
        customer_id: Optional tenant-scoped customer profile.
        store_slug: Current public slug of the verified tenant.
        expires_at: Fixed credential deadline.
    """

    session_id: UUID
    tenant_id: UUID
    customer_id: UUID | None
    store_slug: str
    expires_at: datetime


async def create_session(connection: AsyncConnection, slug: str, token_hash: str) -> GuestSession | None:
    """Insert an anonymous session and return its internal context.

    Args:
        connection: Restricted connection in the request transaction.
        slug: Public storefront selector.
        token_hash: SHA-256 digest of a newly generated server token.

    Returns:
        The new session, or None when the storefront is unavailable.
    """
    cursor = await connection.execute(
        "SELECT * FROM app_authorization.create_guest_session(%s, %s)", (slug, token_hash),
    )
    row = await cursor.fetchone()
    return GuestSession(*row) if row else None


async def access_session(
    connection: AsyncConnection, token_hash: str, slug: str | None = None, *, revoke: bool = False,
) -> GuestSession | None:
    """Lock and inspect a valid guest session, optionally revoking it.

    Args:
        connection: Restricted connection in the request transaction.
        token_hash: SHA-256 digest of the cookie.
        slug: Expected storefront, required when revoking. A lookup can return
            another storefront's context for conflict handling, without touching it.
        revoke: Whether to revoke the session for the expected storefront.

    Returns:
        Verified context, or None when the operation cannot use the session.
    """
    cursor = await connection.execute(
        "SELECT * FROM app_authorization.access_guest_session(%s, %s, %s)", (token_hash, slug, revoke),
    )
    row = await cursor.fetchone()
    return GuestSession(*row) if row else None
