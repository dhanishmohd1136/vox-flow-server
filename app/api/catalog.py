from collections.abc import AsyncIterator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from psycopg import AsyncConnection, Error

from app.api.auth import AuthError
from app.api.private_validation import PrivateValidationRoute
from app.db import catalog
from app.schemas.catalog import PublicCategoryPage, PublicProduct, PublicProductPage

router = APIRouter(
    prefix="/api/v1",
    tags=["public catalog"],
    route_class=PrivateValidationRoute,
    responses={
        400: {"description": "Authorization header is unsupported here"},
        404: {"description": "Storefront or product is unavailable"},
        503: {"description": "Public catalog is temporarily unavailable"},
    },
)
StoreSlug = Annotated[str, Query(min_length=1, max_length=100, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
PageSize = Annotated[int, Query(ge=1, le=100)]


async def catalog_transaction(request: Request, response: Response) -> AsyncIterator[AsyncConnection]:
    """Open a restricted catalog snapshot without using caller credentials.

    Args:
        request: Credential-free request used to reach the runtime pool.
        response: Response that will carry the no-store policy.

    Yields:
        A connection in a bounded read-only transaction.

    Raises:
        AuthError: An Authorization header is present or the database is unavailable.
    """
    if "authorization" in request.headers:
        raise AuthError(400, "UNSUPPORTED_AUTHORIZATION", "Use the workspace catalog for staff requests")
    pool = request.app.state.database_pool
    if pool is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Public catalog is temporarily unavailable")

    try:
        async with pool.connection() as connection, connection.transaction():
            # A list's storefront check and rows must come from the same snapshot.
            await connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            response.headers["Cache-Control"] = "no-store"
            yield connection
    except (Error, TimeoutError):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Public catalog is temporarily unavailable") from None


CatalogConnection = Annotated[AsyncConnection, Depends(catalog_transaction, scope="function")]


@router.get("/categories")
async def public_categories(
    connection: CatalogConnection,
    store_slug: StoreSlug,
    cursor: UUID | None = None,
    limit: PageSize = 20,
) -> PublicCategoryPage:
    """List active categories for the requested storefront.

    Args:
        connection: Restricted read transaction.
        store_slug: Public storefront selector.
        cursor: Last category UUID from the previous page.
        limit: Maximum categories to return.

    Returns:
        A page of public categories.

    Raises:
        AuthError: The storefront is unavailable.
    """
    if not await catalog.public_store_exists(connection, store_slug):
        raise AuthError(404, "NOT_FOUND", "Storefront not found")
    categories = await catalog.list_public_categories(connection, store_slug, cursor, limit + 1)
    next_cursor = categories[limit - 1].id if len(categories) > limit else None
    return PublicCategoryPage(items=categories[:limit], next_cursor=next_cursor)


@router.get("/products")
async def public_products(
    connection: CatalogConnection,
    store_slug: StoreSlug,
    q: Annotated[str | None, Query(max_length=255, pattern=r"^[^\x00]*$")] = None,
    category_id: UUID | None = None,
    cursor: UUID | None = None,
    limit: PageSize = 20,
) -> PublicProductPage:
    """List active products using optional search and category filters.

    Args:
        connection: Restricted read transaction.
        store_slug: Public storefront selector.
        q: Optional literal search term.
        category_id: Optional active category filter.
        cursor: Last product UUID from the previous page.
        limit: Maximum products to return.

    Returns:
        A page of public products, with current availability.

    Raises:
        AuthError: The storefront is unavailable.
    """
    if not await catalog.public_store_exists(connection, store_slug):
        raise AuthError(404, "NOT_FOUND", "Storefront not found")
    search = q.strip() or None if q is not None else None
    products = await catalog.list_public_products(
        connection, store_slug, category_id=category_id, search=search, cursor=cursor, limit=limit + 1,
    )
    next_cursor = products[limit - 1].id if len(products) > limit else None
    return PublicProductPage(items=products[:limit], next_cursor=next_cursor)


@router.get("/products/{product_id}")
async def public_product_detail(
    connection: CatalogConnection, store_slug: StoreSlug, product_id: UUID,
) -> PublicProduct:
    """Read one active product from the specified storefront.

    Args:
        connection: Restricted read transaction.
        store_slug: Public storefront selector.
        product_id: Exact product UUID.

    Returns:
        The product's public projection and current availability.

    Raises:
        AuthError: The storefront or product is unavailable.
    """
    products = await catalog.list_public_products(connection, store_slug, product_id=product_id, limit=1)
    if not products:
        raise AuthError(404, "NOT_FOUND", "Product not found")
    return products[0]
