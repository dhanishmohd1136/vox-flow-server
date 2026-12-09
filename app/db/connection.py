import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Self
from uuid import UUID

from psycopg import AsyncConnection, Error, OperationalError, ProgrammingError
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.pq import TransactionStatus
from psycopg.rows import TupleRow
from psycopg_pool import AsyncConnectionPool

from app.core.config import Settings

logger = logging.getLogger(__name__)
RUNTIME_ROLE = "voxflow_backend"


class _PoolConnection(AsyncConnection[TupleRow]):
    """Keep psycopg's connection behavior and redact errors before the pool logs them.

    The pool creates connections through this class's connect method, including
    during background retries. Query results still use psycopg's default tuple rows.
    """

    @classmethod
    async def connect(cls, conninfo: str = "", **kwargs: Any) -> Self:
        """Open a pooled connection and leave private details out of errors.

        Args:
            conninfo (str): PostgreSQL connection settings.
            **kwargs (Any): Additional settings supplied by the pool.

        Returns:
            Self: An open connection of this class.

        Raises:
            OperationalError: PostgreSQL could not open the connection.
        """
        try:
            return await super().connect(conninfo, **kwargs)
        except (Error, OSError, ValueError) as error:
            # psycopg_pool logs connection errors during background retries.
            raise OperationalError(
                f"PostgreSQL connection failed ({type(error).__name__})"
            ) from None


async def _restart_pool_growth(pool: AsyncConnectionPool[_PoolConnection]) -> None:
    """Recheck an open pool after repeated failures to add a connection.

    Args:
        pool (AsyncConnectionPool): Pool that ran out of reconnect attempts.
    """
    # Timed-out waiters can fill the queue and block growth from subsequent requests.
    if not pool.closed:
        await pool.check()


async def _check_runtime_login(connection: _PoolConnection) -> None:
    """Confirm that the connection uses the restricted runtime login.

    Args:
        connection (_PoolConnection): Newly opened connection to validate.

    Raises:
        OperationalError: The login or its assigned role has unsafe permissions.
    """
    # Require an explicit role switch for tenant reads. Neither role may bypass RLS
    # or have privileges that let it administer the database or other roles.
    async with connection.transaction():
        cursor = await connection.execute(
            """
            SELECT
                session_user = %s AND current_user = session_user
                AND login_role.rolcanlogin
                AND NOT (
                    login_role.rolsuper OR login_role.rolcreatedb OR login_role.rolcreaterole
                    OR login_role.rolreplication OR login_role.rolbypassrls OR login_role.rolinherit
                )
                AND pg_catalog.pg_has_role(session_user, 'voxflow_app', 'SET')
                AND NOT pg_catalog.pg_has_role(session_user, 'voxflow_app', 'USAGE')
                AND EXISTS (
                    SELECT 1
                    FROM pg_catalog.pg_roles AS staff_role
                    WHERE staff_role.rolname = 'voxflow_app'
                        AND NOT (
                            staff_role.rolcanlogin OR staff_role.rolsuper OR staff_role.rolcreatedb
                            OR staff_role.rolcreaterole OR staff_role.rolreplication
                            OR staff_role.rolbypassrls OR staff_role.rolinherit
                        )
                )
            FROM pg_catalog.pg_roles AS login_role
            WHERE login_role.rolname = session_user
            """,
            (RUNTIME_ROLE,),
        )
        role_check = await cursor.fetchone()
        if role_check != (True,):
            raise OperationalError("PostgreSQL runtime role does not satisfy the access policy")


def _runtime_conninfo() -> str | None:
    """Read and validate the PostgreSQL connection string before opening the pool.

    Returns:
        str | None: Connection string with a timeout for the restricted login,
            or None when no usable string is configured. The string is private.

    Raises:
        ValueError: The application settings failed validation.
    """
    database_url = Settings().database_url
    if database_url is None:
        return None

    configured_url = database_url.get_secret_value().strip()
    if not configured_url:
        return None

    try:
        conninfo = make_conninfo(configured_url, connect_timeout=2)
        login_user = conninfo_to_dict(conninfo).get("user")
    except (ProgrammingError, ValueError):
        logger.warning("DATABASE_URL is invalid")
        return None

    # Reject administrator credentials before the pool opens a connection.
    if login_user != RUNTIME_ROLE:
        logger.warning("DATABASE_URL must use the restricted runtime login")
        return None

    return conninfo


@asynccontextmanager
async def database_pool() -> AsyncIterator[AsyncConnectionPool[_PoolConnection] | None]:
    """Manage the pool that lets requests reuse restricted database connections.

    Yields:
        AsyncConnectionPool | None: Open pool, or None when configuration is invalid or missing.

    Raises:
        ValueError: The application settings failed validation.
    """
    conninfo = _runtime_conninfo()
    if conninfo is None:
        yield None
        return

    async with AsyncConnectionPool(
        conninfo=conninfo,
        connection_class=_PoolConnection,
        configure=_check_runtime_login,
        min_size=0,
        max_size=5,
        max_waiting=10,
        timeout=3,
        reconnect_timeout=10,
        reconnect_failed=_restart_pool_growth,
        open=False,
    ) as pool:
        yield pool


@asynccontextmanager
async def staff_transaction(
    pool: AsyncConnectionPool[_PoolConnection],
    *,
    user_id: UUID,
    tenant_id: UUID,
) -> AsyncIterator[_PoolConnection]:
    """Open a transaction for a previously verified user and tenant.

    Args:
        pool (AsyncConnectionPool): Pool that provides the connection.
        user_id (UUID): Verified internal account ID.
        tenant_id (UUID): Tenant ID verified against membership.

    Yields:
        _PoolConnection: Connection with staff row-level security settings.

    Raises:
        TypeError: User or tenant ID is not a UUID.
        RuntimeError: The connection has no active transaction.
        psycopg.Error: PostgreSQL could not start or complete the transaction.
    """
    async with pool.connection() as connection, connection.transaction():
        await apply_staff_context(connection, user_id=user_id, tenant_id=tenant_id)
        yield connection


async def apply_staff_context(
    connection: AsyncConnection,
    *,
    user_id: UUID,
    tenant_id: UUID,
) -> None:
    """Set the database role and verified IDs until the transaction ends.

    Args:
        connection (AsyncConnection): Connection with an open transaction.
        user_id (UUID): Verified internal account ID.
        tenant_id (UUID): Tenant ID verified against membership.

    Raises:
        TypeError: User or tenant ID is not a UUID.
        RuntimeError: The connection has no active transaction.
        psycopg.Error: PostgreSQL refused to set the role or context.
    """
    if not isinstance(user_id, UUID) or not isinstance(tenant_id, UUID):
        raise TypeError("Staff database context requires internal UUIDs")
    if connection.info.transaction_status != TransactionStatus.INTRANS:
        raise RuntimeError("Staff database context requires an active transaction")

    # PostgreSQL clears SET LOCAL ROLE and set_config(..., true) at commit or rollback.
    # This keeps the next request from inheriting the previous request's tenant access.
    await connection.execute("SET LOCAL ROLE voxflow_app")
    await connection.execute(
        "SELECT pg_catalog.set_config('app.user_id', %s, true), "
        "pg_catalog.set_config('app.tenant_id', %s, true)",
        (str(user_id), str(tenant_id)),
    )


async def database_is_ready(pool: AsyncConnectionPool[_PoolConnection] | None) -> bool:
    """Check a pooled connection with a short query.

    Args:
        pool (AsyncConnectionPool | None): Shared pool, if configured.

    Returns:
        bool: Whether the pool can successfully query PostgreSQL.
    """
    if pool is None:
        return False

    try:
        async with asyncio.timeout(3), pool.connection() as connection:
            cursor = await connection.execute("SELECT 1")
            result = await cursor.fetchone()
            return result == (1,)
    except (Error, TimeoutError) as error:
        logger.info("PostgreSQL readiness probe failed (%s)", type(error).__name__)
        return False
