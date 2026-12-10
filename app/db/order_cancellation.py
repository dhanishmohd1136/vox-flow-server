from datetime import datetime
from uuid import UUID

from psycopg import AsyncConnection

from app.db.guest_sessions import GuestSession
from app.schemas.order_cancellation import StaffCancellationRequest
from app.schemas.order_tracking import OrderStatus


async def preview_guest_order_cancellation(
    connection: AsyncConnection, session: GuestSession, order_id: UUID,
) -> object:
    """Read the pending order's cancellation eligibility for its original guest.

    Args:
        connection: Restricted connection shared with guest authentication.
        session: Verified tenant and guest session used to scope the lookup.
        order_id: Order selected by the guest.

    Returns:
        Database result envelope with the eligible order number or an error code.
    """
    query = await connection.execute(
        "SELECT app_authorization.preview_guest_order_cancellation(%s, %s, %s)",
        (session.tenant_id, session.session_id, order_id),
    )
    row = await query.fetchone()
    return row[0] if row else None


async def cancel_guest_order(
    connection: AsyncConnection, session: GuestSession, order_id: UUID, key: UUID,
    expected_status: OrderStatus, proof_expiry: datetime, proof_digest: str, reason: str,
) -> object:
    """Execute the guest cancellation using server-verified proof metadata.

    Args:
        connection: Restricted transaction shared with guest authentication.
        session: Verified tenant and original guest session.
        order_id: Order matched by the authenticated preview.
        key: UUID used for an exact cancellation retry.
        expected_status: Last reviewed status, checked under the order lock.
        proof_expiry: Deadline checked only for a new cancellation after replay lookup.
        proof_digest: SHA-256 of the canonical opaque credential.
        reason: Validated and normalized cancellation reason.

    Returns:
        Database result envelope with the cancellation receipt or an error code.
    """
    query = await connection.execute(
        "SELECT app_authorization.cancel_guest_order(%s, %s, %s, %s, %s, %s, %s, %s)",
        (session.tenant_id, session.session_id, order_id, key, expected_status, proof_expiry, proof_digest, reason),
    )
    row = await query.fetchone()
    return row[0] if row else None


async def cancel_staff_order(
    connection: AsyncConnection, clerk_user_id: str, tenant_id: UUID,
    order_id: UUID, key: UUID, request: StaffCancellationRequest,
) -> object:
    """Execute cancellation and let PostgreSQL re-check staff authorization.

    Args:
        connection: Restricted write transaction.
        clerk_user_id: Clerk subject verified before opening the transaction.
        tenant_id: Workspace selected by the request.
        order_id: Order selected within that workspace.
        key: UUID used for an exact cancellation retry.
        request: Expected order status and normalized reason.

    Returns:
        Database result envelope with the cancellation receipt or an error code.
    """
    query = await connection.execute(
        "SELECT app_authorization.cancel_staff_order(%s, %s, %s, %s, %s, %s)",
        (clerk_user_id, tenant_id, order_id, key, request.expected_status, request.reason),
    )
    row = await query.fetchone()
    return row[0] if row else None
