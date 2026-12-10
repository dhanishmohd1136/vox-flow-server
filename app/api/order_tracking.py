from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import TypeAdapter, ValidationError

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
)
from app.api.private_validation import PrivateValidationRoute
from app.core.guest_auth import (
    SECURE_COOKIE,
    GuestConnection,
    VerifiedGuest,
    require_guest_cookie_proof,
)
from app.db import order_tracking
from app.schemas.order_tracking import (
    GuestOrderDetail,
    OrderHistoryPage,
    OrderListFilters,
    OrderPagination,
    OrderStatusResult,
    OrderStatusUpdate,
    OrderSummary,
    OrderSummaryPage,
    StaffOrderDetail,
    StaffOrderDetailWithDelivery,
)
from app.schemas.orders import OrderError, OrderValidationError
from app.schemas.tenants import MemberRole
from app.services.order_tracking import (
    check_tracking_outcome,
    decode_order_cursor,
    delivery_snapshot,
    next_order_cursor,
    order_cursor_scope,
)

TRACKING_ERRORS = {
    401: {"model": OrderError, "description": "Missing, invalid or expired credentials"},
    404: {"model": OrderError, "description": "Order or workspace unavailable"},
    422: {"model": OrderValidationError, "description": "Invalid request fields"},
    503: {"model": OrderError, "description": "Order tracking is temporarily unavailable"},
}
CURSOR_ERROR = {400: {"model": OrderError, "description": "Invalid cursor for the requested page"}}
GUEST_COOKIE_PARAMETER = {
    "parameters": [{
        "name": SECURE_COOKIE,
        "in": "cookie",
        "required": True,
        "schema": {"type": "string"},
        "description": "Host-only guest cookie. Explicit loopback HTTP mode uses voxflow_guest_local.",
    }, {
        "name": "X-CSRF-Token",
        "in": "header",
        "required": False,
        "schema": {"type": "string"},
        "description": "When supplied, binds the read to the caller's expected guest session.",
    }],
}
READ_ROLES = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)
DELIVERY_ROLES = (MemberRole.OWNER, MemberRole.ADMIN)
ORDER_SUMMARIES = TypeAdapter(list[OrderSummary])


def verify_optional_guest_read_proof(request: Request) -> None:
    """Bind a storefront order read to the cookie the caller expects.

    Args:
        request: Guest read, optionally carrying the storefront session proof.

    Raises:
        AuthError: The supplied proof does not match the request's cookie.
    """
    # A different tab may replace the HttpOnly cookie after the UI selects a session.
    if "x-csrf-token" in request.headers:
        require_guest_cookie_proof(request)


guest_router = APIRouter(
    prefix="/api/v1/orders",
    tags=["guest orders"],
    route_class=PrivateValidationRoute,
    responses={**TRACKING_ERRORS, 403: {"model": OrderError, "description": "Invalid supplied guest proof"}},
)
staff_router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/orders",
    tags=["staff orders"],
    route_class=PrivateValidationRoute,
    responses={**TRACKING_ERRORS, 403: {"model": OrderError, "description": "Account or membership lacks permission"}},
)


@guest_router.get("", responses=CURSOR_ERROR, openapi_extra=GUEST_COOKIE_PARAMETER)
async def list_guest_orders(
    response: Response, session: VerifiedGuest, connection: GuestConnection, page: Annotated[OrderPagination, Query()],
    _proof: Annotated[None, Depends(verify_optional_guest_read_proof)],
) -> OrderSummaryPage:
    """Return current order summaries for the verified original guest session.

    Args:
        response: HTTP response carrying the private cache directive.
        session: Verified tenant and guest session.
        connection: Restricted connection shared with authentication.
        page: Validated continuation and page size.
        _proof: Verification of optional storefront proof.

    Returns:
        Newest-first order summaries scoped to this session.

    Raises:
        AuthError: The page cursor or a restricted database result is invalid.
    """
    scope = order_cursor_scope("guest-orders", session.tenant_id, session.session_id)
    before = decode_order_cursor(page.cursor, scope)
    result = await order_tracking.list_guest_orders(connection, session, before, page.limit + 1)
    if not isinstance(result, dict):
        check_tracking_outcome(None)
    check_tracking_outcome(result.get("code"))
    try:
        items = ORDER_SUMMARIES.validate_python(result.get("items"))
    except ValidationError:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable") from None
    response.headers["Cache-Control"] = "no-store"
    return OrderSummaryPage(items=items[:page.limit], next_cursor=next_order_cursor(items, page.limit, scope))


@guest_router.get("/{order_id}", openapi_extra=GUEST_COOKIE_PARAMETER)
async def guest_order_detail(
    order_id: UUID, response: Response, session: VerifiedGuest, connection: GuestConnection,
    _proof: Annotated[None, Depends(verify_optional_guest_read_proof)],
) -> GuestOrderDetail:
    """Return the current order and saved snapshots to its original guest.

    Args:
        order_id: Untrusted order UUID scoped by PostgreSQL to the verified guest.
        response: HTTP response carrying the private cache directive.
        session: Verified tenant and guest session.
        connection: Restricted connection shared with authentication.
        _proof: Verification of optional storefront proof.

    Returns:
        Current status and private commercial and delivery snapshots.

    Raises:
        AuthError: The order is unavailable under this guest session or the read failed.
    """
    result = await order_tracking.get_guest_order(connection, session, order_id)
    if not isinstance(result, dict):
        check_tracking_outcome(None)
    check_tracking_outcome(result.get("code"))
    order = result.get("order")
    if not isinstance(order, dict):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable")
    order["delivery"] = delivery_snapshot(order.get("delivery"))
    try:
        detail = GuestOrderDetail.model_validate(order)
    except ValidationError:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable") from None
    response.headers["Cache-Control"] = "no-store"
    return detail


@staff_router.get("", responses=CURSOR_ERROR)
async def list_workspace_orders(
    tenant_id: UUID, response: Response, identity: VerifiedClerkIdentity, user_id: InternalUserId,
    connection: AuthorizationConnection, filters: Annotated[OrderListFilters, Query()],
) -> OrderSummaryPage:
    """Page through the verified workspace's orders and apply staff filters.

    Args:
        tenant_id: Workspace selected in the URL.
        response: HTTP response carrying the private cache directive.
        identity: Staff identity verified by Clerk.
        user_id: Active internal staff ID in the shared transaction.
        connection: Read-only transaction with scoped authorization.
        filters: Validated exact filters, time boundaries and continuation.

    Returns:
        Newest-first workspace order summaries with personal fields excluded.

    Raises:
        AuthError: The workspace is inaccessible or the continuation cursor is invalid.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, READ_ROLES)
    selection = filters.model_dump(mode="json", exclude={"cursor", "limit"})
    scope = order_cursor_scope("staff-orders", tenant_id, user_id, selection)
    before = decode_order_cursor(filters.cursor, scope)
    items = await order_tracking.list_staff_orders(connection, tenant_id, filters, before)
    response.headers["Cache-Control"] = "no-store"
    return OrderSummaryPage(items=items[:filters.limit], next_cursor=next_order_cursor(items, filters.limit, scope))


@staff_router.get("/{order_id}")
async def workspace_order_detail(
    tenant_id: UUID, order_id: UUID, response: Response, identity: VerifiedClerkIdentity, user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> StaffOrderDetailWithDelivery | StaffOrderDetail:
    """Return order and customer snapshots with role-specific address visibility.

    Args:
        tenant_id: Workspace selected in the URL.
        order_id: Order selected in the URL within that workspace.
        response: HTTP response carrying the private cache directive.
        identity: Staff identity verified by Clerk.
        user_id: Active internal staff ID in the shared transaction.
        connection: Read-only transaction with scoped authorization.

    Returns:
        Workspace order details and the delivery address for owners and admins.

    Raises:
        AuthError: The workspace or order is inaccessible.
    """
    role = await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, READ_ROLES)
    include_delivery = role in DELIVERY_ROLES
    order = await order_tracking.get_staff_order(connection, tenant_id, order_id, include_delivery)
    if order is None:
        raise AuthError(404, "NOT_FOUND", "Order not found")
    response.headers["Cache-Control"] = "no-store"
    if include_delivery:
        order["delivery"] = delivery_snapshot(order.get("delivery"))
        return StaffOrderDetailWithDelivery.model_validate(order)
    return StaffOrderDetail.model_validate(order)


@staff_router.get("/{order_id}/history", responses=CURSOR_ERROR)
async def workspace_order_history(
    tenant_id: UUID, order_id: UUID, response: Response, identity: VerifiedClerkIdentity, user_id: InternalUserId,
    connection: AuthorizationConnection, page: Annotated[OrderPagination, Query()],
) -> OrderHistoryPage:
    """Return a private chronological page of committed order status changes.

    Args:
        tenant_id: Workspace selected in the URL.
        order_id: Order selected in the URL within that workspace.
        response: HTTP response carrying the private cache directive.
        identity: Staff identity verified by Clerk.
        user_id: Active internal staff ID in the shared transaction.
        connection: Read-only transaction with scoped authorization.
        page: Validated continuation and page size.

    Returns:
        Status history excluding actor IDs and internal metadata.

    Raises:
        AuthError: The workspace, order or continuation cursor is inaccessible.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, READ_ROLES)
    scope = order_cursor_scope("staff-order-history", tenant_id, user_id, str(order_id))
    after = decode_order_cursor(page.cursor, scope)
    items = await order_tracking.list_staff_order_history(connection, tenant_id, order_id, after, page.limit + 1)
    if items is None:
        raise AuthError(404, "NOT_FOUND", "Order not found")
    response.headers["Cache-Control"] = "no-store"
    return OrderHistoryPage(items=items[:page.limit], next_cursor=next_order_cursor(items, page.limit, scope))


@staff_router.patch("/{order_id}/status", responses={409: {"model": OrderError, "description": "Status conflict"}})
async def update_workspace_order_status(
    tenant_id: UUID, order_id: UUID, body: OrderStatusUpdate, request: Request, response: Response,
    identity: VerifiedClerkIdentity,
) -> OrderStatusResult:
    """Commit an owner or admin's forward fulfillment change and its history.

    Args:
        tenant_id: Workspace selected in the URL.
        order_id: Order selected within that workspace.
        body: Expected and requested order status with optional reason.
        request: Request used to obtain the restricted database pool.
        response: HTTP response carrying the private cache directive.
        identity: Staff identity verified by Clerk before a write transaction opens.

    Returns:
        The committed order status and modification timestamp.

    Raises:
        AuthError: Permission, order state or database checks failed.
    """
    try:
        code, order = await order_tracking.update_order_status(
            request.app.state.database_pool, identity.clerk_user_id, tenant_id, order_id, body,
        )
    except order_tracking.OrderStatusUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable") from None
    check_tracking_outcome(code)
    if order is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable")
    response.headers["Cache-Control"] = "no-store"
    return order
