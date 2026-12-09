from collections.abc import AsyncIterator
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from psycopg import AsyncConnection, Error

from app.api.auth import AuthError, ClerkIdentity, require_clerk_identity
from app.db.connection import apply_staff_context
from app.db.tenant_authorization import resolve_internal_user, resolve_membership_role
from app.schemas.tenants import MemberRole

VerifiedClerkIdentity = Annotated[ClerkIdentity, Depends(require_clerk_identity)]


async def authorization_transaction(
    request: Request, _identity: VerifiedClerkIdentity,
) -> AsyncIterator[AsyncConnection]:
    """Share one read-only database snapshot across checks and the route.

    Args:
        request (Request): Request used to reach the shared connection pool.
        _identity (ClerkIdentity): Verified identity required before opening the transaction.

    Yields:
        AsyncConnection: Database connection reserved for this request.

    Raises:
        AuthError: The database connection or transaction is unavailable.
    """
    pool = request.app.state.database_pool
    if pool is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Tenant authorization is temporarily unavailable")

    try:
        async with pool.connection() as connection, connection.transaction():
            # All lookups in this request see the same account and membership state.
            await connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            yield connection
    except (Error, TimeoutError):
        raise AuthError(
            503, "SERVICE_UNAVAILABLE", "Tenant authorization is temporarily unavailable",
        ) from None


# FastAPI reuses this connection for the account check and the route.
# Function scope closes the transaction before the response is sent.
AuthorizationConnection = Annotated[
    AsyncConnection, Depends(authorization_transaction, scope="function"),
]


async def require_internal_user(
    identity: VerifiedClerkIdentity, connection: AuthorizationConnection,
) -> UUID:
    """Resolve the verified Clerk user to an active database account.

    Args:
        identity (ClerkIdentity): Verified external Clerk identity.
        connection (AsyncConnection): Database connection for this request.

    Returns:
        UUID: Active account ID from PostgreSQL.

    Raises:
        AuthError: No active internal account matches the Clerk user.
    """
    user_id = await resolve_internal_user(connection, identity.clerk_user_id)
    if user_id is None:
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    return user_id


InternalUserId = Annotated[UUID, Depends(require_internal_user)]


def tenant_not_found() -> AuthError:
    """Use the same response when tenant access cannot be confirmed.

    Returns:
        AuthError: A 404 error without information about the tenant's existence.
    """
    return AuthError(404, "NOT_FOUND", "Tenant not found")


async def authorize_tenant(
    connection: AsyncConnection,
    clerk_user_id: str,
    user_id: UUID,
    tenant_id: UUID,
    allowed_roles: tuple[MemberRole, ...],
) -> MemberRole:
    """Check the stored membership role and set the transaction's tenant scope.

    Args:
        connection (AsyncConnection): Connection shared by the request checks and read.
        clerk_user_id (str): External account ID from the verified Clerk token.
        user_id (UUID): Active internal account ID resolved in the same transaction.
        tenant_id (UUID): Tenant selected in the URL.
        allowed_roles (tuple[MemberRole, ...]): Roles the server allows for this operation.

    Returns:
        MemberRole: The caller's stored membership role.

    Raises:
        AuthError: The active membership is missing or its role is forbidden.
        psycopg.Error: The membership query or scope setup failed.
    """
    # The URL only selects a tenant. The stored membership determines access.
    role = await resolve_membership_role(connection, clerk_user_id, tenant_id)
    if role is None:
        raise tenant_not_found()
    if role not in allowed_roles:
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")

    # Set RLS context only after both identity and membership have been checked.
    await apply_staff_context(connection, user_id=user_id, tenant_id=tenant_id)
    return role
