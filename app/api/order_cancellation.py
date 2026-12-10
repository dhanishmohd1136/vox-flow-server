
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response

from app.api.auth import AuthError
from app.api.authorization import VerifiedClerkIdentity
from app.api.orders import GUEST_REQUEST_PARAMETERS, IdempotencyKey, QuoteCipher
from app.api.private_validation import PrivateValidationRoute
from app.core.guest_auth import GuestConnection, VerifiedGuest
from app.schemas.order_cancellation import (
    CancellationPreview,
    CancellationReceipt,
    GuestCancellationRequest,
    StaffCancellationRequest,
)
from app.schemas.orders import OrderError, OrderValidationError
from app.services.order_cancellation import (
    build_cancellation_preview,
    commit_guest_cancellation,
    commit_staff_cancellation,
)

CANCELLATION_RESPONSES = {
    401: {"model": OrderError, "description": "Missing, invalid or expired credentials"},
    404: {"model": OrderError, "description": "Order or workspace unavailable"},
    409: {"model": OrderError, "description": "Order, payment, inventory, confirmation or retry conflict"},
    422: {"model": OrderValidationError | OrderError, "description": "Invalid request or confirmation proof"},
    503: {"model": OrderError, "description": "Order cancellation is temporarily unavailable"},
}
guest_router = APIRouter(
    prefix="/api/v1/orders/{order_id}/cancel",
    tags=["guest orders"],
    route_class=PrivateValidationRoute,
    responses={
        **CANCELLATION_RESPONSES,
        403: {"model": OrderError, "description": "Invalid origin or CSRF proof"},
    },
)
staff_router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/orders/{order_id}/cancel",
    tags=["staff orders"],
    route_class=PrivateValidationRoute,
    responses={
        **CANCELLATION_RESPONSES,
        403: {"model": OrderError, "description": "Account or membership lacks permission"},
    },
)


async def require_cancellation_key(request: Request, key: IdempotencyKey) -> UUID:
    """Reject ambiguous duplicate retry headers before a cancellation runs.

    Args:
        request: Request carrying the retry header.
        key: UUID validated by FastAPI.

    Returns:
        The single retry key.

    Raises:
        AuthError: Multiple retry headers were supplied.
    """
    if len(request.headers.getlist("idempotency-key")) != 1:
        raise AuthError(422, "VALIDATION_ERROR", "Provide exactly one Idempotency-Key header")
    return key


CancellationKey = Annotated[UUID, Depends(require_cancellation_key)]


@guest_router.post("/preview", openapi_extra=GUEST_REQUEST_PARAMETERS)
async def preview_guest_cancellation(
    order_id: UUID, response: Response, session: VerifiedGuest, connection: GuestConnection, cipher: QuoteCipher,
) -> CancellationPreview:
    """Return an eligible pending order's cancellation action for review.

    Args:
        order_id: Candidate order within the original guest session.
        response: HTTP response carrying the private cache directive.
        session: Guest authenticated with cookie, origin and CSRF proof.
        connection: Restricted transaction shared with guest authentication.
        cipher: Order-specific Fernet cipher from application configuration.

    Returns:
        The verified cancellation preview and its opaque credential.
    """
    preview = await build_cancellation_preview(connection, session, order_id, cipher)
    response.headers["Cache-Control"] = "no-store"
    return preview


@guest_router.post("", openapi_extra=GUEST_REQUEST_PARAMETERS)
async def confirm_guest_cancellation(
    order_id: UUID, body: GuestCancellationRequest, response: Response, session: VerifiedGuest,
    connection: GuestConnection, cipher: QuoteCipher, key: CancellationKey,
) -> CancellationReceipt:
    """Cancel the exact pending order previously shown to the original guest.

    Args:
        order_id: Order selected and bound by the proof.
        body: Expected order status, opaque confirmation proof and cancellation reason.
        response: HTTP response carrying the private cache directive.
        session: Guest authenticated with cookie, origin and CSRF proof.
        connection: Function-scoped transaction that commits before HTTP success.
        cipher: Order-specific cipher used to authenticate the preview.
        key: Single UUID for an exact retry.

    Returns:
        Committed cancellation receipt or the original receipt on replay.
    """
    receipt = await commit_guest_cancellation(connection, session, order_id, key, body, cipher)
    response.headers["Cache-Control"] = "no-store"
    return receipt


@staff_router.post("")
async def cancel_workspace_order(
    tenant_id: UUID, order_id: UUID, body: StaffCancellationRequest, request: Request,
    response: Response, identity: VerifiedClerkIdentity, key: CancellationKey,
) -> CancellationReceipt:
    """Cancel a workspace order after PostgreSQL verifies owner or admin access.

    Args:
        tenant_id: Workspace selected in the URL.
        order_id: Order selected within this workspace.
        body: Expected status and cancellation reason.
        request: Request used to obtain the restricted connection pool.
        response: HTTP response carrying the private cache directive.
        identity: Staff identity verified with Clerk before database access.
        key: Single UUID for an exact retry.

    Returns:
        The committed receipt or matching authorized replay.
    """
    receipt = await commit_staff_cancellation(
        request.app.state.database_pool, identity.clerk_user_id, tenant_id, order_id, key, body,
    )
    response.headers["Cache-Control"] = "no-store"
    return receipt
