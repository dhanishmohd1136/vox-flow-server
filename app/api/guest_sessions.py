import math
import secrets
from collections import deque
from datetime import UTC, datetime
from time import monotonic
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request, Response

from app.api.auth import AuthError, auth_error_response
from app.api.private_validation import PrivateValidationRoute
from app.core.guest_auth import (
    SECURE_COOKIE,
    GuestAuthError,
    GuestConnection,
    VerifiedGuest,
    clear_guest_cookie,
    cookie_name,
    cookie_token,
    csrf_token,
    require_guest_origin,
    token_hash,
)
from app.db.guest_sessions import access_session, create_session
from app.schemas.guest_sessions import GuestSessionCreate, GuestSessionResponse

router = APIRouter(
    prefix="/api/v1/guest-sessions",
    tags=["guest sessions"],
    route_class=PrivateValidationRoute,
    responses={503: {"description": "Guest session service unavailable"}},
)
ISSUANCE_LIMIT = 60
ISSUANCE_WINDOW = 60


def issuance_retry_after(attempts: deque[float]) -> int | None:
    """Reserve an issuance attempt within the current API worker's budget.

    Args:
        attempts: App lifespan's recent attempt times, ordered oldest first.

    Returns:
        Retry delay in seconds when limited, or None to proceed.
    """
    now = monotonic()
    # This runs without awaits on the worker's event loop. The deque is bounded
    # by the limit and has no per-client keys or forwarded header dependencies.
    while attempts and attempts[0] <= now - ISSUANCE_WINDOW:
        attempts.popleft()
    if len(attempts) >= ISSUANCE_LIMIT:
        return math.ceil(attempts[0] + ISSUANCE_WINDOW - now)
    attempts.append(now)
    return None


def require_guest_initialization(
    request: Request,
    initialization: Annotated[list[str] | None, Header(alias="X-Guest-Session-Init")] = None,
) -> None:
    """Check browser initialization proof before acquiring a database connection.

    Args:
        request: Browser request with its origin and media type.
        initialization: Values of the non-simple browser initialization header.

    Raises:
        AuthError: The origin, media type or initialization proof is invalid.
    """
    require_guest_origin(request)
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if initialization != ["1"] or media_type != "application/json":
        raise AuthError(403, "CSRF_INVALID", "Guest initialization requires a JSON request and initialization header")


@router.post(
    "", status_code=201, response_model=GuestSessionResponse,
    dependencies=[Depends(require_guest_initialization)],
    responses={
        200: {"model": GuestSessionResponse, "description": "Existing session reused"},
        403: {"description": "Invalid initialization proof"},
        404: {"description": "Storefront unavailable"},
        409: {"description": "Active session belongs to another storefront"},
        429: {"description": "Guest session issuance budget exceeded"},
    },
)
async def initialize_guest_session(
    request: Request, response: Response, body: GuestSessionCreate, connection: GuestConnection,
) -> GuestSessionResponse | Response:
    """Resume a same-store session or issue a fresh server-generated credential.

    Args:
        request: Browser request with origin and optional existing guest cookie.
        response: Response to attach cache controls and a new cookie.
        body: Storefront selector.
        connection: Request-scoped runtime database transaction.

    Returns:
        Public session metadata, or a private rate-limit response.

    Raises:
        AuthError: The storefront is unavailable or a valid cookie is tied to another store.
    """
    response.headers["Cache-Control"] = "no-store"
    existing_token = cookie_token(request)
    if existing_token:
        existing = await access_session(connection, token_hash(existing_token), body.store_slug)
        if existing:
            if existing.store_slug != body.store_slug:
                raise AuthError(409, "GUEST_STORE_CONFLICT", "An active guest session belongs to another storefront")
            response.status_code = 200
            return GuestSessionResponse(
                store_slug=existing.store_slug, expires_at=existing.expires_at, csrf_token=csrf_token(existing_token),
            )

    retry_after = issuance_retry_after(request.app.state.guest_issuance_attempts)
    if retry_after is not None:
        error = AuthError(429, "RATE_LIMITED", "Guest session issuance limit reached")
        limited = await auth_error_response(request, error)
        limited.headers["Retry-After"] = str(retry_after)
        return limited

    new_token = secrets.token_urlsafe(32)
    session = await create_session(connection, body.store_slug, token_hash(new_token))
    if session is None:
        raise AuthError(404, "NOT_FOUND", "Storefront not found")

    name = cookie_name(request)
    max_age = max(0, int((session.expires_at - datetime.now(UTC)).total_seconds()))
    response.set_cookie(
        name, new_token, max_age=max_age, expires=session.expires_at, path="/",
        secure=name == SECURE_COOKIE, httponly=True, samesite="lax",
    )
    return GuestSessionResponse(
        store_slug=session.store_slug, expires_at=session.expires_at, csrf_token=csrf_token(new_token),
    )


@router.get("/current", responses={401: {"description": "Missing or invalid guest session"}})
async def current_guest_session(
    request: Request, response: Response, session: VerifiedGuest,
) -> GuestSessionResponse:
    """Return metadata and CSRF proof for the authenticated guest cookie.

    Args:
        request: Request carrying the verified credential.
        response: Response that will be marked private.
        session: Locked, verified guest context.

    Returns:
        Public session metadata and CSRF proof.
    """
    response.headers["Cache-Control"] = "no-store"
    return GuestSessionResponse(
        store_slug=session.store_slug, expires_at=session.expires_at,
        csrf_token=csrf_token(request.cookies[cookie_name(request)]),
    )


@router.delete(
    "/current", status_code=204,
    responses={401: {"description": "Missing or invalid guest session"}, 403: {"description": "Invalid CSRF proof"}},
)
async def revoke_guest_session(
    request: Request, response: Response, session: VerifiedGuest, connection: GuestConnection,
) -> None:
    """Revoke the session verified in this transaction and expire its cookie.

    Args:
        request: Request carrying the verified credential and CSRF proof.
        response: Response that will expire the cookie after commit.
        session: Locked, verified guest context.
        connection: Same transaction used by the authentication dependency.

    Raises:
        GuestAuthError: The credential expired before revocation.
    """
    token = request.cookies[cookie_name(request)]
    revoked = await access_session(connection, token_hash(token), session.store_slug, revoke=True)
    if revoked is None:
        raise GuestAuthError(401, "SESSION_EXPIRED", "Guest session is unavailable")
    response.headers["Cache-Control"] = "no-store"
    clear_guest_cookie(request, response)
