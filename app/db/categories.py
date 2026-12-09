import asyncio
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from app.schemas.categories import CategoryResponse


class CategorySlugTaken(Exception):
    """The selected workspace already uses that category slug."""


class CategoryWriteUnavailable(Exception):
    """The category transaction could not complete."""


async def list_categories(
    connection: AsyncConnection,
    tenant_id: UUID,
    search: str | None,
    is_active: bool | None,
    after: tuple[int, UUID] | None,
    limit: int,
) -> list[CategoryResponse]:
    """Read one ordered slice of categories under the scoped read role.

    Args:
        connection: Authorized read transaction with tenant RLS context.
        tenant_id: Workspace whose categories are requested.
        search: Optional literal substring of the name or slug.
        is_active: Optional status filter.
        after: Optional display order and UUID of the last returned row.
        limit: Maximum number of rows to fetch.

    Returns:
        Matching categories in display order with UUID as a tie breaker.

    Raises:
        psycopg.Error: PostgreSQL could not read the page.
    """
    order, category_id = after if after is not None else (None, None)
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, tenant_id, name, slug, description, image_url, display_order,
                   is_active, created_at, updated_at
            FROM public.categories
            WHERE tenant_id = %s
              AND (%s::boolean IS NULL OR is_active = %s)
              AND (%s::text IS NULL OR strpos(lower(name), lower(%s)) > 0
                                   OR strpos(lower(slug), lower(%s)) > 0)
              AND (%s::integer IS NULL OR (display_order, id) > (%s, %s))
            ORDER BY display_order, id
            LIMIT %s
            """,
            (tenant_id, is_active, is_active, search, search, search, order, order, category_id, limit),
        )
        return [CategoryResponse.model_validate(row) for row in await cursor.fetchall()]


async def get_category(
    connection: AsyncConnection, tenant_id: UUID, category_id: UUID,
) -> CategoryResponse | None:
    """Read a specific category under the authorized workspace scope.

    Args:
        connection: Authorized read transaction with tenant RLS context.
        tenant_id: Workspace verified by the API.
        category_id: Category UUID selected by the caller.

    Returns:
        The visible category, or None when no row matches.

    Raises:
        psycopg.Error: PostgreSQL could not complete the read.
    """
    async with connection.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            """
            SELECT id, tenant_id, name, slug, description, image_url, display_order,
                   is_active, created_at, updated_at
            FROM public.categories
            WHERE tenant_id = %s AND id = %s
            """,
            (tenant_id, category_id),
        )
        row = await cursor.fetchone()
        return CategoryResponse.model_validate(row) if row is not None else None


async def write_category(
    pool: AsyncConnectionPool | None,
    clerk_user_id: str,
    tenant_id: UUID,
    category_id: UUID | None,
    fields: dict[str, str | int | bool | None],
) -> tuple[str, CategoryResponse | None]:
    """Commit a category change through the restricted database function.

    Args:
        pool: Shared restricted runtime pool.
        clerk_user_id: Subject from the verified Clerk token.
        tenant_id: Workspace selected by the caller and verified in PostgreSQL.
        category_id: Existing category UUID, or None for creation.
        fields: Validated, JSON-compatible editable fields.

    Returns:
        Database authorization outcome and the committed category when successful.

    Raises:
        CategorySlugTaken: The tenant slug constraint rejected the write.
        CategoryWriteUnavailable: The database operation could not complete.
    """
    if pool is None:
        raise CategoryWriteUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection:
            await connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            cursor = await connection.execute(
                """
                SELECT outcome, category
                FROM app_authorization.write_category(%s, %s, %s, %s)
                """,
                (clerk_user_id, tenant_id, category_id, Jsonb(fields)),
            )
            row = await cursor.fetchone()
            if row is None:
                raise CategoryWriteUnavailable
            outcome, data = row
            category = CategoryResponse.model_validate(data) if data is not None else None
    except UniqueViolation as error:
        if error.diag.table_name == "categories" and error.diag.constraint_name == "unique_category_slug":
            raise CategorySlugTaken from None
        raise CategoryWriteUnavailable from None
    except (Error, TimeoutError):
        raise CategoryWriteUnavailable from None

    # The connection context has committed before the route receives the row.
    return outcome, category
