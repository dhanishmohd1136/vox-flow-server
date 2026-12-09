import asyncio
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from app.schemas.inventory import (
    InventoryAdjustmentCreate,
    InventoryMovementResponse,
    InventoryResponse,
    MovementType,
    StockStatus,
)

# Stock availability is independent of the product's active flag.
STOCK_COLUMNS = """
    p.id AS product_id, p.name, p.sku, p.category_id, c.name AS category_name,
    p.stock_quantity, p.low_stock_threshold, p.is_active, p.created_at, p.updated_at,
    CASE
        WHEN p.stock_quantity = 0 THEN 'out_of_stock'
        WHEN p.stock_quantity <= p.low_stock_threshold THEN 'low_stock'
        ELSE 'in_stock'
    END AS inventory_status
"""


class InventoryWriteUnavailable(Exception):
    """Signal a database or response failure without exposing underlying details."""


async def list_inventory(
    connection: AsyncConnection,
    tenant_id: UUID,
    search: str | None,
    category_id: UUID | None,
    is_active: bool | None,
    stock_status: StockStatus | None,
    after: UUID | None,
    limit: int,
) -> list[InventoryResponse]:
    """Read bounded inventory rows matching tenant, search, filters and cursor.

    The connection already has staff context. Search matches literal substrings
    in names, SKUs and slugs. The UUID order is independent of stock changes.
    """
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            f"""
            SELECT * FROM (
                SELECT {STOCK_COLUMNS}
                FROM public.products AS p
                LEFT JOIN public.categories AS c
                    ON c.tenant_id = p.tenant_id AND c.id = p.category_id
                WHERE p.tenant_id = %s
                  AND (%s::uuid IS NULL OR p.category_id = %s)
                  AND (%s::boolean IS NULL OR p.is_active = %s)
                  AND (%s::text IS NULL OR strpos(lower(p.name), lower(%s)) > 0
                                       OR strpos(lower(p.sku), lower(%s)) > 0
                                       OR strpos(lower(p.slug), lower(%s)) > 0)
                  AND (%s::uuid IS NULL OR p.id > %s)
            ) AS inventory
            WHERE (%s::text IS NULL OR inventory_status = %s)
            ORDER BY product_id
            LIMIT %s
            """,
            (tenant_id, category_id, category_id, is_active, is_active,
             search, search, search, search, after, after, stock_status, stock_status, limit),
        )
        return [InventoryResponse.model_validate(row) for row in await cursor.fetchall()]


async def get_inventory(
    connection: AsyncConnection, tenant_id: UUID, product_id: UUID,
) -> InventoryResponse | None:
    """Return one stock record for the tenant and product, or None if unavailable."""
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            f"""
            SELECT {STOCK_COLUMNS}
            FROM public.products AS p
            LEFT JOIN public.categories AS c ON c.tenant_id = p.tenant_id AND c.id = p.category_id
            WHERE p.tenant_id = %s AND p.id = %s
            """,
            (tenant_id, product_id),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return InventoryResponse.model_validate(row)


async def list_movements(
    connection: AsyncConnection, tenant_id: UUID, product_id: UUID,
    movement_type: MovementType | None, after: UUID | None, limit: int,
) -> list[InventoryMovementResponse]:
    """Return a tenant-scoped UUID page of recorded movements for one product."""
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, tenant_id, product_id, order_id, movement_type, quantity_change,
                   stock_before, stock_after, performed_by, reason, created_at
            FROM public.inventory_movements
            WHERE tenant_id = %s AND product_id = %s
              AND (%s::text IS NULL OR movement_type = %s)
              AND (%s::uuid IS NULL OR id > %s)
            ORDER BY id
            LIMIT %s
            """,
            (tenant_id, product_id, movement_type, movement_type, after, after, limit),
        )
        return [InventoryMovementResponse.model_validate(row) for row in await cursor.fetchall()]


async def adjust_inventory(
    pool: AsyncConnectionPool | None, clerk_user_id: str, tenant_id: UUID,
    product_id: UUID, adjustment: InventoryAdjustmentCreate, key: UUID,
) -> tuple[str, InventoryMovementResponse | None]:
    """Commit the restricted inventory function and return its outcome and movement.

    Args:
        pool: Shared pool for the restricted runtime login.
        clerk_user_id: Verified Clerk subject used to recheck staff authorization.
        tenant_id: Requested workspace.
        product_id: Requested product.
        adjustment: Validated delta, type, and normalized reason.
        key: Client-generated replay key.

    Returns:
        Database outcome and the original or newly committed movement, if any.

    Raises:
        InventoryWriteUnavailable: The transaction or expected result failed.
    """
    if pool is None:
        raise InventoryWriteUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection:
            await connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            cursor = await connection.execute(
                "SELECT outcome, movement FROM app_authorization.adjust_inventory(%s, %s, %s, %s, %s, %s, %s)",
                (clerk_user_id, tenant_id, product_id, adjustment.movement_type,
                 adjustment.quantity_delta, adjustment.reason, key),
            )
            row = await cursor.fetchone()
            if row is None:
                raise InventoryWriteUnavailable
            outcome, data = row
            movement = None
            if outcome in ("ok", "replay"):
                movement = InventoryMovementResponse.model_validate(data)
    except (Error, TimeoutError, ValidationError):
        raise InventoryWriteUnavailable from None

    return outcome, movement
