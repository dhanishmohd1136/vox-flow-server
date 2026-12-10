from uuid import UUID

from psycopg import AsyncConnection
from psycopg.types.json import Jsonb

from app.db.guest_sessions import GuestSession
from app.schemas.orders import QuoteClaims


async def quote_guest_order(
    connection: AsyncConnection, session: GuestSession, product_ids: list[UUID],
) -> object:
    """Read only active products for the verified guest's tenant.

    Args:
        connection: Restricted connection in the guest request transaction.
        session: Verified tenant and guest session context.
        product_ids: Requested product selectors.

    Returns:
        The database result envelope containing product snapshots or an error code.
    """
    cursor = await connection.execute(
        "SELECT app_authorization.quote_guest_order(%s, %s, %s::uuid[])",
        (session.tenant_id, session.session_id, product_ids),
    )
    row = await cursor.fetchone()
    return row[0] if row else None


async def confirm_guest_order(
    connection: AsyncConnection, session: GuestSession, key: UUID, claims: QuoteClaims, digest: str,
) -> object:
    """Submit authenticated terms to the restricted transaction function.

    Args:
        connection: Restricted connection in the guest request transaction.
        session: Verified tenant and guest session context.
        key: Tenant-wide retry key whose replay requires the original guest.
        claims: Authenticated quote details.
        digest: SHA-256 digest of the exact quote credential.

    Returns:
        The database result envelope containing the order or an error code.
    """
    cursor = await connection.execute(
        "SELECT app_authorization.confirm_guest_order(%s, %s, %s, %s, %s)",
        (session.tenant_id, session.session_id, key, Jsonb(claims.model_dump(mode="json")), digest),
    )
    row = await cursor.fetchone()
    return row[0] if row else None
