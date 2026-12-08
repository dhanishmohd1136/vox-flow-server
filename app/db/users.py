import asyncio
from uuid import UUID

from psycopg import Error
from psycopg_pool import AsyncConnectionPool


class UserProvisioningUnavailable(Exception):
    pass


async def sync_clerk_user(
    pool: AsyncConnectionPool | None, clerk_user_id: str, email: str, full_name: str | None,
) -> UUID | None:
    """Synchronize a verified profile through the runtime login's single provisioning function."""
    if pool is None:
        raise UserProvisioningUnavailable

    try:
        async with asyncio.timeout(5), pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT app_provisioning.sync_clerk_user(%s, %s, %s)",
                (clerk_user_id, email, full_name),
            )
            result = await cursor.fetchone()
    except (Error, TimeoutError):
        raise UserProvisioningUnavailable from None

    return result[0] if result is not None else None
