import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Self
from uuid import UUID

from psycopg import AsyncConnection, Error, OperationalError, ProgrammingError
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import TupleRow
from psycopg_pool import AsyncConnectionPool

from app.core.config import Settings

logger = logging.getLogger(__name__)
RUNTIME_ROLE = "voxflow_backend"


class _PoolConnection(AsyncConnection[TupleRow]):
    @classmethod
    async def connect(cls, conninfo: str = "", **kwargs: Any) -> Self:
        try:
            return await super().connect(conninfo, **kwargs)
        except (Error, OSError, ValueError) as error:
            # psycopg_pool logs connection errors during background retries.
            raise OperationalError(
                f"PostgreSQL connection failed ({type(error).__name__})"
            ) from None


async def _restart_pool_growth(pool: AsyncConnectionPool[_PoolConnection]) -> None:
    # Timed-out waiters can fill the queue and block growth from subsequent requests.
    if not pool.closed:
        await pool.check()


async def _check_runtime_login(connection: _PoolConnection) -> None:
    async with connection.transaction():
        cursor = await connection.execute(
            """
            SELECT session_user = %s AND current_user = session_user
                AND rolcanlogin AND NOT (
                    rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
                    OR rolbypassrls OR rolinherit
                )
                AND pg_catalog.pg_has_role(session_user, 'voxflow_app', 'SET')
                AND NOT pg_catalog.pg_has_role(session_user, 'voxflow_app', 'USAGE')
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_roles AS app_role
                    WHERE app_role.rolname = 'voxflow_app'
                      AND NOT (app_role.rolcanlogin OR app_role.rolsuper
                           OR app_role.rolcreatedb OR app_role.rolcreaterole
                           OR app_role.rolreplication OR app_role.rolbypassrls
                           OR app_role.rolinherit)
                )
            FROM pg_catalog.pg_roles WHERE rolname = session_user
            """,
            (RUNTIME_ROLE,),
        )
        if await cursor.fetchone() != (True,):
            raise OperationalError("PostgreSQL runtime role does not satisfy the access policy")


@asynccontextmanager
async def database_pool() -> AsyncIterator[AsyncConnectionPool[_PoolConnection] | None]:
    database_url = Settings().database_url
    conninfo = database_url.get_secret_value().strip() if database_url else ""
    if conninfo:
        try:
            conninfo = make_conninfo(conninfo, connect_timeout=2)
            if conninfo_to_dict(conninfo).get("user") != RUNTIME_ROLE:
                logger.warning("DATABASE_URL must use the restricted runtime login")
                conninfo = ""
        except (ProgrammingError, ValueError):
            logger.warning("DATABASE_URL is invalid")
            conninfo = ""

    if not conninfo:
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
    """Open an RLS-scoped transaction using internal UUIDs resolved by trusted server code."""
    if not isinstance(user_id, UUID) or not isinstance(tenant_id, UUID):
        raise TypeError("Staff database context requires internal UUIDs")

    async with pool.connection() as connection, connection.transaction():
        await connection.execute("SET LOCAL ROLE voxflow_app")
        await connection.execute(
            "SELECT pg_catalog.set_config('app.user_id', %s, true), "
            "pg_catalog.set_config('app.tenant_id', %s, true)",
            (str(user_id), str(tenant_id)),
        )
        yield connection


async def database_is_ready(pool: AsyncConnectionPool[_PoolConnection] | None) -> bool:
    if pool is None:
        return False

    try:
        async with asyncio.timeout(3), pool.connection() as connection:
            cursor = await connection.execute("SELECT 1")
            return await cursor.fetchone() == (1,)
    except (Error, TimeoutError) as error:
        logger.info("PostgreSQL readiness probe failed (%s)", type(error).__name__)
        return False
