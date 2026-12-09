from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
    tenant_not_found,
)
from app.api.private_validation import PrivateValidationRoute
from app.db import inventory
from app.schemas.inventory import (
    InventoryAdjustmentCreate,
    InventoryListResponse,
    InventoryMovementListResponse,
    InventoryMovementResponse,
    InventoryResponse,
    MovementType,
    StockStatus,
)
from app.schemas.tenants import MemberRole

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/inventory",
    tags=["inventory"],
    route_class=PrivateValidationRoute,
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "Account or membership lacks permission"},
        404: {"description": "Workspace or product is unavailable"},
        503: {"description": "Inventory service is temporarily unavailable"},
    },
)
READ_ROLES = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)


@router.get("")
async def list_workspace_inventory(
    tenant_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
    q: Annotated[str | None, Query(max_length=255, pattern=r"^[^\x00]*$")] = None,
    category_id: UUID | None = None,
    is_active: bool | None = None,
    stock_status: StockStatus | None = None,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> InventoryListResponse:
    """Return a bounded stock page for verified staff with optional search and filters.

    The URL selects the workspace. The identity, internal user and connection
    come from the authorization dependencies. The response is private.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, READ_ROLES)
    search = q.strip() if q else None
    items = await inventory.list_inventory(
        connection, tenant_id, search or None, category_id, is_active, stock_status, cursor, limit + 1,
    )
    next_cursor = items[limit - 1].product_id if len(items) > limit else None
    response.headers["Cache-Control"] = "no-store"
    return InventoryListResponse(items=items[:limit], next_cursor=next_cursor)


@router.get("/{product_id}")
async def workspace_inventory_detail(
    tenant_id: UUID, product_id: UUID, response: Response,
    identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection,
) -> InventoryResponse:
    """Return current stock for a product in the staff member's verified workspace.

    Raises:
        AuthError: The workspace or product cannot be accessed.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, READ_ROLES)
    item = await inventory.get_inventory(connection, tenant_id, product_id)
    if item is None:
        raise AuthError(404, "NOT_FOUND", "Product not found")
    response.headers["Cache-Control"] = "no-store"
    return item


@router.get("/{product_id}/movements")
async def workspace_inventory_movements(
    tenant_id: UUID, product_id: UUID, response: Response,
    identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection,
    movement_type: MovementType | None = None,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> InventoryMovementListResponse:
    """Return verified product history filtered by type and paged by movement UUID.

    Raises:
        AuthError: The workspace or product cannot be accessed.
    """
    await workspace_inventory_detail(tenant_id, product_id, response, identity, user_id, connection)
    items = await inventory.list_movements(connection, tenant_id, product_id, movement_type, cursor, limit + 1)
    next_cursor = items[limit - 1].id if len(items) > limit else None
    return InventoryMovementListResponse(items=items[:limit], next_cursor=next_cursor)


@router.post(
    "/{product_id}/adjustments",
    status_code=201,
    responses={
        200: {"model": InventoryMovementResponse, "description": "Original committed movement returned on replay"},
        409: {"description": "Replay payload conflict or resulting stock is out of range"},
    },
)
async def adjust_workspace_inventory(
    tenant_id: UUID, product_id: UUID, body: InventoryAdjustmentCreate, request: Request,
    response: Response, identity: VerifiedClerkIdentity,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
) -> InventoryMovementResponse:
    """Return a committed manual adjustment or its exact replay.

    Args:
        tenant_id: Workspace selected in the URL.
        product_id: Product selected in the URL.
        body: Validated manual adjustment.
        request: Application request with the restricted connection pool.
        response: Response for the cache policy and replay status.
        identity: Verified Clerk identity from the authentication dependency.
        idempotency_key: Stable client key for this logical request.

    Returns:
        The movement with its recorded balances, even if stock has since changed.

    Raises:
        AuthError: Authorization, stock, idempotency or database checks failed.
    """
    try:
        outcome, movement = await inventory.adjust_inventory(
            request.app.state.database_pool, identity.clerk_user_id, tenant_id, product_id,
            body, idempotency_key,
        )
    except inventory.InventoryWriteUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Inventory adjustment is temporarily unavailable") from None

    if outcome == "inactive_user":
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    if outcome == "tenant_missing":
        raise tenant_not_found()
    if outcome == "role_denied":
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")
    if outcome == "product_missing":
        raise AuthError(404, "NOT_FOUND", "Product not found")
    if outcome == "idempotency_conflict":
        raise AuthError(409, "IDEMPOTENCY_CONFLICT", "This key was already used for a different adjustment")
    if outcome == "stock_underflow":
        raise AuthError(409, "STOCK_UNDERFLOW", "The adjustment would make stock negative")
    if outcome == "stock_overflow":
        raise AuthError(409, "STOCK_OVERFLOW", "The adjustment would exceed the maximum stock")
    if movement is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Inventory adjustment is temporarily unavailable")
    if outcome == "replay":
        response.status_code = 200
    response.headers["Cache-Control"] = "no-store"
    return movement
