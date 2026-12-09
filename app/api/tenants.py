from uuid import UUID

from fastapi import APIRouter, Request, Response

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
    tenant_not_found,
)
from app.db.tenant_authorization import (
    TenantCreationUnavailable,
    TenantSlugTaken,
    create_tenant,
    list_active_memberships,
    read_tenant,
)
from app.schemas.tenants import (
    MemberRole,
    TenantCreate,
    TenantMembership,
    TenantMembershipList,
    TenantSummary,
)

router = APIRouter(
    prefix="/api/v1/tenants",
    tags=["tenants"],
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "An active internal user account is required"},
        503: {"description": "Tenant authorization is temporarily unavailable"},
    },
)


@router.post(
    "",
    status_code=201,
    responses={409: {"description": "The workspace slug is already in use"}},
)
async def create_workspace(
    body: TenantCreate, request: Request, response: Response, identity: VerifiedClerkIdentity,
) -> TenantMembership:
    """Create a workspace for the active account behind the verified Clerk token.

    Args:
        body (TenantCreate): Validated business name and slug.
        request (Request): Request giving access to the runtime database pool.
        response (Response): Response whose cache settings are updated.
        identity (ClerkIdentity): Existing dependency's verified Clerk subject.

    Returns:
        TenantMembership: Committed workspace details and the owner role.

    Raises:
        AuthError: The account is inactive or missing, the slug is taken,
            or the workspace could not be created.
    """
    # The database resolves and locks the account in the same transaction as the writes.
    try:
        tenant_id = await create_tenant(
            request.app.state.database_pool, identity.clerk_user_id, body.name, body.slug,
        )
    except TenantSlugTaken:
        raise AuthError(409, "SLUG_TAKEN", "This business slug is already in use") from None
    except TenantCreationUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Workspace creation is temporarily unavailable") from None

    if tenant_id is None:
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")

    response.headers["Cache-Control"] = "no-store"
    tenant = TenantSummary(id=tenant_id, name=body.name, slug=body.slug)
    return TenantMembership(tenant=tenant, role=MemberRole.OWNER)


@router.get("/me")
async def my_tenants(
    response: Response,
    identity: VerifiedClerkIdentity,
    _user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> TenantMembershipList:
    """List the caller's active tenant memberships.

    Args:
        response (Response): Response whose cache settings are updated.
        identity (ClerkIdentity): Verified external Clerk identity.
        _user_id (UUID): Active account ID required before listing memberships.
        connection (AsyncConnection): Database connection for this request.

    Returns:
        TenantMembershipList: Active memberships, possibly empty.
    """
    memberships = await list_active_memberships(connection, identity.clerk_user_id)
    response.headers["Cache-Control"] = "no-store"
    return TenantMembershipList(memberships=memberships)


@router.get("/{tenant_id}", responses={404: {"description": "Tenant not found"}})
async def tenant_detail(
    tenant_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> TenantMembership:
    """Read the selected tenant using the verified membership.

    Args:
        tenant_id (UUID): Tenant selected in the URL.
        response (Response): Response whose cache settings are updated.
        identity (ClerkIdentity): Verified external Clerk identity.
        user_id (UUID): Active internal account ID required before checking membership.
        connection (AsyncConnection): Database connection shared with the account check.

    Returns:
        TenantMembership: Tenant details and the caller's membership role.

    Raises:
        AuthError: The membership is missing, the role is forbidden, or the tenant is hidden.
    """
    allowed_roles = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)
    role = await authorize_tenant(
        connection, identity.clerk_user_id, user_id, tenant_id, allowed_roles,
    )
    tenant = await read_tenant(connection, tenant_id)
    if tenant is None:
        raise tenant_not_found()
    response.headers["Cache-Control"] = "no-store"
    return TenantMembership(tenant=tenant, role=role)
