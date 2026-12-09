import asyncio
from uuid import UUID

from psycopg import AsyncConnection, Error
from psycopg.errors import UniqueViolation
from psycopg_pool import AsyncConnectionPool

from app.schemas.tenants import MemberRole, TenantMembership, TenantSummary


async def resolve_internal_user(connection: AsyncConnection, clerk_user_id: str) -> UUID | None:
    """Find the active database account for a verified Clerk user.

    Args:
        connection (AsyncConnection): Database connection for this request.
        clerk_user_id (str): User ID from the verified Clerk token.

    Returns:
        UUID | None: Active account ID, or None when no account matches.

    Raises:
        psycopg.Error: PostgreSQL could not resolve the account.
    """
    # The runtime login can call this function before it has any tenant scope.
    cursor = await connection.execute(
        "SELECT app_authorization.resolve_active_user(%s)",
        (clerk_user_id,),
    )
    row = await cursor.fetchone()
    if row is None:
        return None
    (user_id,) = row
    return user_id


async def resolve_membership_role(
    connection: AsyncConnection, clerk_user_id: str, tenant_id: UUID,
) -> MemberRole | None:
    """Look up the role when the user, tenant, and membership are active.

    Args:
        connection (AsyncConnection): Database connection for this request.
        clerk_user_id (str): User ID from the verified Clerk token.
        tenant_id (UUID): Tenant selected by the caller.

    Returns:
        MemberRole | None: Stored role, or None if access cannot be confirmed.

    Raises:
        psycopg.Error: PostgreSQL could not resolve the membership.
        ValueError: The stored role is not a recognized membership role.
    """
    cursor = await connection.execute(
        "SELECT app_authorization.resolve_active_membership(%s, %s)",
        (clerk_user_id, tenant_id),
    )
    row = await cursor.fetchone()
    if row is None or row[0] is None:
        return None

    return MemberRole(row[0])


async def list_active_memberships(
    connection: AsyncConnection, clerk_user_id: str,
) -> list[TenantMembership]:
    """Load the verified caller's active tenant memberships.

    Args:
        connection (AsyncConnection): Database connection for this request.
        clerk_user_id (str): User ID from the verified Clerk token.

    Returns:
        list[TenantMembership]: Matching memberships ordered by slug and tenant ID.

    Raises:
        psycopg.Error: PostgreSQL could not list the memberships.
        ValueError: PostgreSQL returned values that do not fit the membership model.
    """
    cursor = await connection.execute(
        """
        SELECT tenant_id, name, slug, role
        FROM app_authorization.list_active_tenants(%s)
        ORDER BY slug, tenant_id
        """,
        (clerk_user_id,),
    )
    rows = await cursor.fetchall()
    memberships = []
    for tenant_id, name, slug, role in rows:
        tenant = TenantSummary(id=tenant_id, name=name, slug=slug)
        memberships.append(TenantMembership(tenant=tenant, role=role))
    return memberships


async def read_tenant(connection: AsyncConnection, tenant_id: UUID) -> TenantSummary | None:
    """Read tenant details under the row-level security policy.

    Args:
        connection (AsyncConnection): Connection with verified tenant scope.
        tenant_id (UUID): Tenant to read.

    Returns:
        TenantSummary | None: Visible tenant details, or None if no row is visible.

    Raises:
        psycopg.Error: PostgreSQL could not read the tenant.
        ValueError: PostgreSQL returned values that do not fit the tenant model.
    """
    # The ID selects a row. PostgreSQL's RLS policy still controls visibility.
    cursor = await connection.execute(
        "SELECT id, name, slug FROM public.tenants WHERE id = %s",
        (tenant_id,),
    )
    row = await cursor.fetchone()
    if row is None:
        return None
    stored_tenant_id, name, slug = row
    return TenantSummary(id=stored_tenant_id, name=name, slug=slug)


class TenantSlugTaken(Exception):
    """The requested tenant slug is already in use."""


class TenantCreationUnavailable(Exception):
    """The workspace creation transaction could not complete."""


async def create_tenant(
    pool: AsyncConnectionPool | None, clerk_user_id: str, name: str, slug: str,
) -> UUID | None:
    """Create a workspace and its dependent rows for the verified account.

    Args:
        pool (AsyncConnectionPool | None): Shared restricted runtime pool.
        clerk_user_id (str): Subject of the verified Clerk token.
        name (str): Validated and trimmed business name.
        slug (str): Validated workspace identifier.

    Returns:
        UUID | None: Committed tenant ID, or None if the account is not active.

    Raises:
        TenantSlugTaken: PostgreSQL rejected a duplicate workspace slug.
        TenantCreationUnavailable: The database write or commit failed.
    """
    if pool is None:
        raise TenantCreationUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT app_authorization.create_tenant(%s, %s, %s)",
                (clerk_user_id, name, slug),
            )
            row = await cursor.fetchone()
    except UniqueViolation as error:
        if error.diag.table_name == "tenants" and error.diag.constraint_name == "tenants_slug_key":
            raise TenantSlugTaken from None
        raise TenantCreationUnavailable from None
    except (Error, TimeoutError):
        raise TenantCreationUnavailable from None

    # The pool connection commits when its context exits successfully.
    return row[0] if row is not None else None
