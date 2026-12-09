import asyncio
from decimal import Decimal
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from pydantic import JsonValue

from app.schemas.products import ProductResponse


class ProductConflict(Exception):
    """Identify the unique product field already used in this workspace."""


class ProductWriteUnavailable(Exception):
    """The product transaction could not complete."""


async def list_products(
    connection: AsyncConnection,
    tenant_id: UUID,
    search: str | None,
    is_active: bool | None,
    category_id: UUID | None,
    min_price: Decimal | None,
    max_price: Decimal | None,
    after: UUID | None,
    limit: int,
) -> list[ProductResponse]:
    """Read an ordered page under the authorized tenant scope.

    Args:
        connection: Tenant-scoped read transaction.
        tenant_id: Authorized tenant UUID.
        search: Optional literal name, slug, or SKU search.
        is_active: Optional exact status filter.
        category_id: Optional category filter within the selected tenant.
        min_price: Optional inclusive lower price bound.
        max_price: Optional inclusive upper price bound.
        after: Last product UUID from the preceding page.
        limit: Maximum number of matching rows to fetch.

    Returns:
        Matching tenant products in UUID order.
    """
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT * FROM public.products
            WHERE tenant_id = %s
              AND (%s::boolean IS NULL OR is_active = %s)
              AND (%s::uuid IS NULL OR category_id = %s)
              AND (%s::numeric IS NULL OR price >= %s)
              AND (%s::numeric IS NULL OR price <= %s)
              AND (%s::text IS NULL OR strpos(lower(name), lower(%s)) > 0
                                   OR strpos(lower(slug), lower(%s)) > 0
                                   OR strpos(lower(sku), lower(%s)) > 0)
              AND (%s::uuid IS NULL OR id > %s)
            ORDER BY id
            LIMIT %s
            """,
            (
                tenant_id, is_active, is_active, category_id, category_id,
                min_price, min_price, max_price, max_price,
                search, search, search, search, after, after, limit,
            ),
        )
        return [ProductResponse.model_validate(row) for row in await cursor.fetchall()]


async def get_product(
    connection: AsyncConnection, tenant_id: UUID, product_id: UUID,
) -> ProductResponse | None:
    """Read a specific product under the authorized workspace scope.

    Args:
        connection: Authorized read transaction with tenant RLS context.
        tenant_id: Workspace verified by the API.
        product_id: Product UUID selected by the caller.

    Returns:
        The visible product, or None when no row matches.

    Raises:
        psycopg.Error: PostgreSQL could not complete the read.
    """
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT * FROM public.products
            WHERE tenant_id = %s AND id = %s
            """,
            (tenant_id, product_id),
        )
        row = await cursor.fetchone()
        return ProductResponse.model_validate(row) if row is not None else None


async def write_product(
    pool: AsyncConnectionPool | None,
    clerk_user_id: str,
    tenant_id: UUID,
    product_id: UUID | None,
    fields: dict[str, JsonValue],
) -> tuple[str, ProductResponse | None]:
    """Commit a product change through the restricted database function.

    Args:
        pool: Shared restricted runtime pool.
        clerk_user_id: Subject from the verified Clerk token.
        tenant_id: Workspace selected by the caller and verified in PostgreSQL.
        product_id: Existing product UUID, or None for creation.
        fields: Validated, JSON-compatible editable fields.

    Returns:
        Database authorization outcome and the committed product when successful.

    Raises:
        ProductConflict: A tenant SKU or slug constraint rejected the write.
        ProductWriteUnavailable: The database operation could not complete.
    """
    if pool is None:
        raise ProductWriteUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection:
            await connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            cursor = await connection.execute(
                """
                SELECT outcome, product
                FROM app_authorization.write_product(%s, %s, %s, %s)
                """,
                (clerk_user_id, tenant_id, product_id, Jsonb(fields)),
            )
            row = await cursor.fetchone()
            if row is None:
                raise ProductWriteUnavailable
            outcome, data = row
            product = ProductResponse.model_validate(data) if data is not None else None
    except UniqueViolation as error:
        if error.diag.table_name == "products":
            if error.diag.constraint_name == "unique_product_slug":
                raise ProductConflict("slug") from None
            if error.diag.constraint_name == "unique_product_sku":
                raise ProductConflict("sku") from None
        raise ProductWriteUnavailable from None
    except (Error, TimeoutError):
        raise ProductWriteUnavailable from None

    # The connection context has committed before the route receives the row.
    return outcome, product
