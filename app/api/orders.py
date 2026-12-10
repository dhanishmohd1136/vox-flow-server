from typing import Annotated
from uuid import UUID

from cryptography.fernet import Fernet
from fastapi import APIRouter, Depends, Header, Request, Response

from app.api.auth import AuthError
from app.api.private_validation import PrivateValidationRoute
from app.core.guest_auth import SECURE_COOKIE, GuestConnection, VerifiedGuest
from app.schemas.orders import (
    OrderConfirmationRequest,
    OrderError,
    OrderQuote,
    OrderQuoteRequest,
    OrderResponse,
    OrderValidationError,
)
from app.services.orders import build_order_quote, commit_order_confirmation

GUEST_REQUEST_PARAMETERS = {
    "parameters": [
        {
            "name": SECURE_COOKIE,
            "in": "cookie",
            "required": True,
            "schema": {"type": "string"},
            "description": "Host-only guest cookie. Explicit loopback HTTP mode uses voxflow_guest_local.",
        },
        {
            "name": "Origin",
            "in": "header",
            "required": True,
            "schema": {"type": "string"},
            "description": "One configured storefront origin.",
        },
        {
            "name": "X-CSRF-Token",
            "in": "header",
            "required": True,
            "schema": {"type": "string"},
            "description": "Proof returned by the current guest session endpoint.",
        },
    ],
}

router = APIRouter(
    prefix="/api/v1/orders",
    tags=["guest orders"],
    route_class=PrivateValidationRoute,
    responses={
        401: {"model": OrderError, "description": "Guest session is unavailable"},
        403: {"model": OrderError, "description": "Invalid origin or CSRF proof"},
        409: {"model": OrderError, "description": "Insufficient stock or order conflict"},
        422: {
            "model": OrderValidationError | OrderError,
            "description": "Invalid request fields or rejected order terms or confirmation",
        },
        503: {"model": OrderError, "description": "Order service unavailable"},
    },
)


def require_quote_cipher(request: Request) -> Fernet:
    """Return the configured order cipher or report an unavailable order service.

    Args:
        request: Request with the app's independent order cipher.

    Returns:
        The authenticated encryption cipher for order quote credentials.

    Raises:
        AuthError: The quote key was missing or invalid at startup.
    """
    cipher = request.app.state.order_quote_cipher
    if cipher is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order service is temporarily unavailable")
    return cipher


QuoteCipher = Annotated[Fernet, Depends(require_quote_cipher)]
IdempotencyKey = Annotated[UUID, Header(alias="Idempotency-Key")]


@router.post(
    "/quote",
    responses={404: {"model": OrderError, "description": "One or more products are unavailable"}},
    openapi_extra=GUEST_REQUEST_PARAMETERS,
)
async def quote_order(
    response: Response, body: OrderQuoteRequest, session: VerifiedGuest, connection: GuestConnection,
    cipher: QuoteCipher,
) -> OrderQuote:
    """Quote authoritative prices using the tenant from the authenticated guest session.

    Args:
        response: Browser response marked private.
        body: Validated cart and delivery details.
        session: Guest verified from the cookie and CSRF proof.
        connection: Restricted connection shared with guest verification.
        cipher: Order-specific authenticated encryption dependency.

    Returns:
        Exact quoted terms and an opaque confirmation credential.
    """
    response.headers["Cache-Control"] = "no-store"
    return await build_order_quote(connection, session, body, cipher)


@router.post(
    "/confirm",
    status_code=201,
    openapi_extra=GUEST_REQUEST_PARAMETERS,
    responses={
        200: {"model": OrderResponse, "description": "Matching committed order replay"},
        404: {"model": OrderError, "description": "Associated customer is unavailable"},
    },
)
async def confirm_order(
    request: Request, response: Response, body: OrderConfirmationRequest, session: VerifiedGuest,
    connection: GuestConnection, cipher: QuoteCipher, idempotency_key: IdempotencyKey,
) -> OrderResponse:
    """Commit the exact confirmed order or return a matching prior commitment.

    Args:
        request: Browser request carrying one idempotency key.
        response: Browser response delivered after transaction exit.
        body: Opaque confirmation credential.
        session: Guest verified from the cookie and CSRF proof.
        connection: Shared restricted transaction.
        cipher: Order-specific authenticated encryption dependency.
        idempotency_key: UUID identifying an exact retry within the guest session.

    Returns:
        Public order snapshot with success status distinguishing creation and replay.

    Raises:
        AuthError: The request supplied ambiguous idempotency keys.
    """
    if len(request.headers.getlist("idempotency-key")) != 1:
        raise AuthError(422, "VALIDATION_ERROR", "Provide exactly one Idempotency-Key header")
    order, replayed = await commit_order_confirmation(
        connection, session, idempotency_key, body.confirmation_token, cipher,
    )
    response.headers["Cache-Control"] = "no-store"
    if replayed:
        response.status_code = 200
    return order
