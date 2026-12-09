import asyncio
from uuid import UUID

from psycopg import Error
from psycopg_pool import AsyncConnectionPool


class UserProvisioningUnavailable(Exception):
    """The database could not synchronize a verified Clerk account."""


async def sync_clerk_user(
    pool: AsyncConnectionPool | None,
    clerk_user_id: str,
    email: str,
    full_name: str | None,
) -> UUID | None:
    """Save verified profile data using the restricted database function.

    Args:
        pool (AsyncConnectionPool | None): Shared connection pool, if configured.
        clerk_user_id (str): User ID from a verified Clerk session.
        email (str): Verified primary email from Clerk.
        full_name (str | None): Optional display name from Clerk.

    Returns:
        UUID | None: Internal account ID, or None for a disabled account.

    Raises:
        UserProvisioningUnavailable: The pool is missing or the write could not commit.
    """
    if pool is None:
        raise UserProvisioningUnavailable

    try:
        # The restricted login can call the provisioning function without table write access.
        async with asyncio.timeout(5), pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT app_provisioning.sync_clerk_user(%s, %s, %s)",
                (clerk_user_id, email, full_name),
            )
            row = await cursor.fetchone()
    except (Error, TimeoutError):
        raise UserProvisioningUnavailable from None

    # Leaving the connection block commits the write before we report the result.
    if row is None:
        return None
    (user_id,) = row
    return user_id
