import hashlib
import hmac
import re
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from psycopg import AsyncConnection, Error

from app.api.auth import AuthError, auth_error_response
from app.db.guest_sessions import GuestSession, access_session

TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
SECURE_COOKIE = "__Host-voxflow_guest"
LOCAL_COOKIE = "voxflow_guest_local"


class GuestAuthError(AuthError):
    """Represent an invalid guest credential that should be cleared."""


def cookie_name(request: Request) -> str:
    """Choose the secure cookie, or the explicitly enabled loopback HTTP cookie.

    Args:
        request: Request with API URL and guest configuration.

    Returns:
        Name of the cookie for this transport.
    """
    settings = request.app.state.guest_settings
    if (
        settings.guest_allow_insecure_local
        and request.url.scheme == "http"
        and request.url.hostname in LOOPBACK_HOSTS
    ):
        return LOCAL_COOKIE
    return SECURE_COOKIE


def cookie_token(request: Request) -> str | None:
    """Read the expected cookie and discard credentials in an invalid format.

    Args:
        request: Request carrying the guest cookie.

    Returns:
        URL-safe credential, or None if absent or malformed.
    """
    token = request.cookies.get(cookie_name(request))
    if token and TOKEN_FORMAT.fullmatch(token):
        return token
    return None


def token_hash(token: str) -> str:
    """Hash an opaque guest token for database storage and matching.

    Args:
        token: Valid server-issued credential.

    Returns:
        Lowercase SHA-256 hex digest.
    """
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def csrf_token(token: str) -> str:
    """Derive a separate proof using a domain prefix and the secret cookie.

    Args:
        token: Valid server-issued credential.

    Returns:
        URL-safe proof that cannot be derived from the database digest alone.
    """
    return hashlib.sha256(f"voxflow-guest-csrf-v1:{token}".encode("ascii")).hexdigest()


def require_guest_origin(request: Request) -> None:
    """Require exactly one explicitly configured browser origin.

    Args:
        request: Unsafe browser request.

    Raises:
        AuthError: Origin is absent, duplicated, or untrusted.
    """
    origins = request.headers.getlist("origin")
    if len(origins) != 1 or origins[0] not in request.app.state.guest_settings.guest_trusted_origins:
        raise AuthError(403, "CSRF_INVALID", "Guest request origin is not allowed")


def require_guest_csrf(request: Request) -> None:
    """Verify the origin and the proof derived from the authenticated cookie.

    Args:
        request: Unsafe request with a verified guest session.

    Raises:
        AuthError: Origin or session-bound proof is invalid.
    """
    require_guest_origin(request)
    require_guest_cookie_proof(request)


def require_guest_cookie_proof(request: Request) -> None:
    """Check that the supplied proof matches the request's HttpOnly cookie.

    Args:
        request: Request carrying the guest cookie and expected session proof.

    Raises:
        AuthError: The proof is missing, malformed, or for a different session.
    """
    token = cookie_token(request)
    proofs = request.headers.getlist("x-csrf-token")
    if (
        token is None
        or len(proofs) != 1
        or not re.fullmatch(r"[a-f0-9]{64}", proofs[0])
        or not hmac.compare_digest(proofs[0], csrf_token(token))
    ):
        raise AuthError(403, "CSRF_INVALID", "Guest CSRF proof is invalid")


def clear_guest_cookie(request: Request, response: Response) -> None:
    """Expire the current transport's guest cookie on the API host.

    Args:
        request: Request used to select the cookie.
        response: Response that will carry the expiration.
    """
    name = cookie_name(request)
    response.delete_cookie(name, path="/", secure=name == SECURE_COOKIE, httponly=True, samesite="lax")


async def guest_auth_error_response(request: Request, error: GuestAuthError) -> JSONResponse:
    """Use the shared error envelope and clear the stale guest cookie.

    Args:
        request: Request whose guest cookie was invalid.
        error: Safe guest authentication error.

    Returns:
        Private 401 response with a cookie deletion and without a Bearer challenge.
    """
    response = await auth_error_response(request, error)
    del response.headers["WWW-Authenticate"]
    clear_guest_cookie(request, response)
    return response


async def guest_transaction(request: Request) -> AsyncIterator[AsyncConnection]:
    """Use a restricted connection and commit before FastAPI sends the response.

    Args:
        request: Request with access to the runtime pool.

    Yields:
        Connection with an open transaction and bounded statement duration.

    Raises:
        AuthError: The database connection or transaction is unavailable.
    """
    pool = request.app.state.database_pool
    if pool is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Guest session service is temporarily unavailable")
    try:
        async with pool.connection() as connection, connection.transaction():
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            yield connection
    except (Error, TimeoutError):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Guest session service is temporarily unavailable") from None


GuestConnection = Annotated[AsyncConnection, Depends(guest_transaction, scope="function")]


async def require_guest_session(request: Request, connection: GuestConnection) -> GuestSession:
    """Authenticate the cookie and carry the verified context to the handler.

    Args:
        request: Current request. Tenant-scoped routes may use a tenant_slug
            path parameter, which must match the authenticated storefront.
        connection: Shared transaction that locks the session through the handler.

    Returns:
        Verified internal context, independent of Clerk identity.

    Raises:
        GuestAuthError: Guest credential is missing or no longer valid.
        AuthError: Storefront scope mismatches, or the unsafe request fails CSRF.
    """
    token = cookie_token(request)
    if token is None:
        raise GuestAuthError(401, "AUTH_REQUIRED", "A valid guest session is required")
    slug = request.path_params.get("tenant_slug")
    session = await access_session(connection, token_hash(token), slug)
    if session is None:
        raise GuestAuthError(401, "SESSION_EXPIRED", "Guest session is unavailable")
    if slug is not None and session.store_slug != slug:
        raise AuthError(404, "NOT_FOUND", "Guest session not found")
    # An authentication failure rolls back the activity update in this transaction.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        require_guest_csrf(request)
    return session


VerifiedGuest = Annotated[GuestSession, Depends(require_guest_session)]
