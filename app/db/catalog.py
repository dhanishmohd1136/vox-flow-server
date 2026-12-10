from uuid import UUID

from psycopg import AsyncConnection
from psycopg.rows import dict_row

from app.schemas.catalog import PublicCategory, PublicProduct


async def public_store_exists(connection: AsyncConnection, store_slug: str) -> bool:
    """Check whether the public storefront is active.

    Args:
        connection: Restricted connection in the catalog read transaction.
        store_slug: Public tenant slug.

    Returns:
        Whether the slug resolves to an active storefront.
    """
    cursor = await connection.execute(
        "SELECT app_authorization.public_store_exists(%s)", (store_slug,),
    )
    row = await cursor.fetchone()
    return bool(row and row[0])


async def list_public_categories(
    connection: AsyncConnection, store_slug: str, cursor: UUID | None, limit: int,
) -> list[PublicCategory]:
    """Read projected active categories scoped to one public storefront.

    Args:
        connection: Restricted connection in the catalog read transaction.
        store_slug: Public tenant slug.
        cursor: Exclusive category UUID lower bound, if supplied.
        limit: Number of rows to fetch including the continuation probe.

    Returns:
        Categories in ascending UUID order.
    """
    async with connection.cursor(row_factory=dict_row) as query:
        await query.execute(
            "SELECT * FROM app_authorization.list_public_categories(%s, %s, %s)",
            (store_slug, cursor, limit),
        )
        return [PublicCategory.model_validate(row) for row in await query.fetchall()]


async def list_public_products(
    connection: AsyncConnection,
    store_slug: str,
    *,
    product_id: UUID | None = None,
    category_id: UUID | None = None,
    search: str | None = None,
    cursor: UUID | None = None,
    limit: int,
) -> list[PublicProduct]:
    """Read projected active products scoped to one public storefront.

    Args:
        connection: Restricted connection in the catalog read transaction.
        store_slug: Public tenant slug.
        product_id: Exact product UUID when retrieving details.
        category_id: Optional active category filter.
        search: Optional literal search term.
        cursor: Exclusive product UUID lower bound, if supplied.
        limit: Maximum rows to fetch including the continuation probe.

    Returns:
        Products in ascending UUID order.
    """
    async with connection.cursor(row_factory=dict_row) as query:
        await query.execute(
            "SELECT * FROM app_authorization.list_public_products(%s, %s, %s, %s, %s, %s)",
            (store_slug, product_id, category_id, search, cursor, limit),
        )
        return [PublicProduct.model_validate(row) for row in await query.fetchall()]
