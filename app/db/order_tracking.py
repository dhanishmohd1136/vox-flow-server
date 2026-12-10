from datetime import datetime
from typing import Any
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from app.db.guest_sessions import GuestSession
from app.schemas.order_tracking import (
    OrderHistoryEntry,
    OrderListFilters,
    OrderStatusResult,
    OrderStatusUpdate,
    OrderSummary,
)

OrderPosition = tuple[datetime, UUID]


class OrderStatusUnavailable(Exception):
    """Signal a failed order status transaction without exposing database details."""


async def list_guest_orders(
    connection: AsyncConnection, session: GuestSession, before: OrderPosition | None, fetch_count: int,
) -> object:
    """Fetch an original guest's bounded page via the restricted guest function.

    Args:
        connection: Restricted connection shared with guest verification.
        session: Verified guest session and tenant.
        before: Exclusive creation timestamp and UUID of the previous page's last order.
        fetch_count: Response page size plus the row used to detect more results.

    Returns:
        Database result envelope with the guest's order summaries or an error code.
    """
    before_time, before_id = before or (None, None)
    query = await connection.execute(
        "SELECT app_authorization.list_guest_orders(%s, %s, %s, %s, %s)",
        (session.tenant_id, session.session_id, before_time, before_id, fetch_count),
    )
    row = await query.fetchone()
    return row[0] if row else None


async def get_guest_order(connection: AsyncConnection, session: GuestSession, order_id: UUID) -> object:
    """Read one order through the original guest's restricted function.

    Args:
        connection: Restricted connection shared with guest verification.
        session: Verified guest session and tenant.
        order_id: Order UUID selected by the guest.

    Returns:
        Database result envelope with the order snapshot or an error code.
    """
    query = await connection.execute(
        "SELECT app_authorization.get_guest_order(%s, %s, %s)",
        (session.tenant_id, session.session_id, order_id),
    )
    row = await query.fetchone()
    return row[0] if row else None


async def list_staff_orders(
    connection: AsyncConnection, tenant_id: UUID, filters: OrderListFilters, before: OrderPosition | None,
) -> list[OrderSummary]:
    """Query a summary page under the already-verified staff tenant context.

    Args:
        connection: Read-only transaction with staff RLS context.
        tenant_id: Verified workspace UUID.
        filters: Validated summary filters and page size.
        before: Exclusive creation timestamp and UUID of the previous page's last order.

    Returns:
        Matching orders, with one extra row when another page exists.
    """
    before_time, before_id = before or (None, None)
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT o.id, o.order_number, o.status, 'simulated_cod' AS payment_method, o.payment_status,
                   o.currency, o.total_amount::text AS total, o.created_at, o.updated_at,
                   (SELECT count(*) FROM public.order_items AS i
                    WHERE i.tenant_id = o.tenant_id AND i.order_id = o.id) AS item_count
            FROM public.orders AS o
            WHERE o.tenant_id = %(tenant_id)s
              AND (%(number)s::text IS NULL OR o.order_number = %(number)s)
              AND (%(status)s::text IS NULL OR o.status = %(status)s)
              AND (%(payment)s::text IS NULL OR o.payment_status = %(payment)s)
              AND (%(from)s::timestamptz IS NULL OR o.created_at >= %(from)s)
              AND (%(to)s::timestamptz IS NULL OR o.created_at < %(to)s)
              AND (%(before_time)s::timestamptz IS NULL OR (o.created_at, o.id) < (%(before_time)s, %(before_id)s))
            ORDER BY o.created_at DESC, o.id DESC
            LIMIT %(limit)s
            """,
            {
                "tenant_id": tenant_id, "number": filters.order_number, "status": filters.status,
                "payment": filters.payment_status, "from": filters.created_from, "to": filters.created_to,
                "before_time": before_time, "before_id": before_id, "limit": filters.limit + 1,
            },
        )
        return [OrderSummary.model_validate(row) for row in await cursor.fetchall()]


async def get_staff_order(
    connection: AsyncConnection, tenant_id: UUID, order_id: UUID, include_delivery: bool,
) -> dict[str, Any] | None:
    """Read the order and original item snapshots for a verified workspace.

    Args:
        connection: Read-only transaction with staff RLS context.
        tenant_id: Verified workspace UUID.
        order_id: Order selected by the caller.
        include_delivery: True only for a verified owner or admin.

    Returns:
        Staff order data with the role-appropriate fields, or None when inaccessible.
    """
    # Both parts are server constants. The ordinary staff query never reads the address column.
    delivery_column = ", shipping_address AS delivery" if include_delivery else ""
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            f"""
            SELECT id, order_number, status, 'simulated_cod' AS payment_method, payment_status, currency,
                   subtotal::text, shipping_fee::text, discount_amount::text, total_amount::text AS total,
                   created_at, updated_at, source,
                   CASE WHEN jsonb_typeof(customer_snapshot->'full_name') = 'string'
                        THEN left(customer_snapshot->>'full_name', 150) END AS customer_name
                   {delivery_column}
            FROM public.orders
            WHERE tenant_id = %s AND id = %s
            """,
            (tenant_id, order_id),
        )
        order = await cursor.fetchone()
        if order is None:
            return None
        await cursor.execute(
            """
            SELECT product_id, product_name AS name, product_sku AS sku, quantity, unit_price::text, line_total::text
            FROM public.order_items
            WHERE tenant_id = %s AND order_id = %s
            ORDER BY product_id
            """,
            (tenant_id, order_id),
        )
        order["items"] = await cursor.fetchall()
        return order


async def list_staff_order_history(
    connection: AsyncConnection, tenant_id: UUID, order_id: UUID, after: OrderPosition | None, fetch_count: int,
) -> list[OrderHistoryEntry] | None:
    """Read a chronological history page for one verified workspace order.

    Args:
        connection: Read-only transaction with staff RLS context.
        tenant_id: Verified workspace UUID.
        order_id: Order selected by the caller.
        after: Exclusive timestamp and UUID of the previous page's last entry.
        fetch_count: Response page size plus the row used to detect more results.

    Returns:
        History entries or None when the order is inaccessible.
    """
    parent = await connection.execute(
        "SELECT 1 FROM public.orders WHERE tenant_id = %s AND id = %s", (tenant_id, order_id),
    )
    if await parent.fetchone() is None:
        return None
    after_time, after_id = after or (None, None)
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, previous_status, new_status, changed_by_type, reason, created_at
            FROM public.order_status_history
            WHERE tenant_id = %s AND order_id = %s
              AND (%s::timestamptz IS NULL OR (created_at, id) > (%s, %s))
            ORDER BY created_at, id
            LIMIT %s
            """,
            (tenant_id, order_id, after_time, after_time, after_id, fetch_count),
        )
        return [OrderHistoryEntry.model_validate(row) for row in await cursor.fetchall()]


async def update_order_status(
    pool: AsyncConnectionPool | None, clerk_user_id: str, tenant_id: UUID, order_id: UUID, body: OrderStatusUpdate,
) -> tuple[str, OrderStatusResult | None]:
    """Perform a restricted status change and finish committing before returning.

    Args:
        pool: Shared pool running under the restricted backend role.
        clerk_user_id: Clerk subject verified before opening the transaction.
        tenant_id: Workspace selected by the caller and rechecked by PostgreSQL.
        order_id: Selected order checked within the workspace.
        body: Expected status, requested forward status, and optional reason.

    Returns:
        The database outcome and a validated status result on success.

    Raises:
        OrderStatusUnavailable: The connection, transaction or expected result failed.
    """
    if pool is None:
        raise OrderStatusUnavailable
    try:
        async with pool.connection() as connection, connection.transaction():
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            query = await connection.execute(
                "SELECT app_authorization.update_order_status(%s, %s, %s, %s, %s, %s)",
                (clerk_user_id, tenant_id, order_id, body.expected_status, body.status, body.reason or None),
            )
            row = await query.fetchone()
            result = row[0] if row else None
            if not isinstance(result, dict) or not isinstance(result.get("code"), str):
                raise OrderStatusUnavailable
            code = result["code"]
            if code == "OK":
                return code, OrderStatusResult.model_validate(result.get("order"))
            return code, None
    except (Error, TimeoutError, ValidationError):
        raise OrderStatusUnavailable from None
