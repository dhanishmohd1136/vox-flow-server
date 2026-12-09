from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError
from pydantic import BaseModel

from app.core.clerk import ClerkUnavailable
from app.core.clerk_profile import (
    ClerkProfileRejected,
    ClerkProfileUnavailable,
    fetch_clerk_profile,
)
from app.db.users import UserProvisioningUnavailable, sync_clerk_user

router = APIRouter(tags=["authentication"])
bearer = HTTPBearer(auto_error=False, bearerFormat="JWT")


class ClerkIdentity(BaseModel):
    """Verified identity from Clerk, before any database lookup.

    Attributes:
        clerk_user_id (str): User ID from the signed Clerk session.
    """
    clerk_user_id: str


class SyncedUser(ClerkIdentity):
    """Identity returned after the account is synchronized with PostgreSQL.

    Attributes:
        user_id (UUID): Internal account ID assigned by PostgreSQL.
    """
    user_id: UUID


class AuthError(Exception):
    """Authentication or authorization failure safe to send to the caller.

    Attributes:
        status (int): HTTP status code.
        code (str): Stable error code for the frontend.
        message (str): Public error message.
    """

    def __init__(self, status: int, code: str, message: str) -> None:
        """Store the public details of an authentication error.

        Args:
            status (int): HTTP status code.
            code (str): Stable error code for the frontend.
            message (str): Public error message without private details.
        """
        self.status = status
        self.code = code
        self.message = message


async def auth_error_response(_request: Request, error: AuthError) -> JSONResponse:
    """Turn an authentication error into an HTTP response.

    Args:
        _request (Request): Current request supplied by FastAPI.
        error (AuthError): Public error details.

    Returns:
        JSONResponse: Error response with a request ID and cache controls.
    """
    headers = {"Cache-Control": "no-store"}
    if error.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    body = {
        "code": error.code,
        "message": error.message,
        "request_id": str(uuid4()),
    }
    return JSONResponse(
        body,
        status_code=error.status,
        headers=headers,
    )


def require_clerk_identity(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> ClerkIdentity:
    """Verify a Clerk bearer token before using the user ID.

    Args:
        request (Request): Request with headers and access to the Clerk verifier.
        credentials (HTTPAuthorizationCredentials | None): Parsed bearer credentials.

    Returns:
        ClerkIdentity: Verified external Clerk identity.

    Raises:
        AuthError: Credentials are missing, expired, invalid, or unavailable to verify.
    """
    # Multiple Authorization headers make it ambiguous which token to verify.
    authorization_headers = request.headers.getlist("authorization")
    if credentials is None or len(authorization_headers) != 1:
        raise AuthError(401, "AUTH_REQUIRED", "A valid Bearer token is required")

    # FastAPI runs this synchronous dependency in a thread. PyJWT may need
    # to fetch signing keys, so verification should stay off the event loop.
    verifier = request.app.state.clerk_verifier
    token = credentials.credentials
    try:
        clerk_user_id = verifier.verify(token)
    except ExpiredSignatureError:
        raise AuthError(401, "SESSION_EXPIRED", "The session has expired") from None
    except InvalidTokenError:
        raise AuthError(401, "AUTH_REQUIRED", "A valid Bearer token is required") from None
    except ClerkUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Authentication is temporarily unavailable") from None

    return ClerkIdentity(clerk_user_id=clerk_user_id)


@router.get(
    "/auth/me",
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        503: {"description": "Authentication unavailable"},
    },
)
async def auth_me(
    identity: Annotated[ClerkIdentity, Depends(require_clerk_identity)],
    response: Response,
) -> ClerkIdentity:
    """Return the verified Clerk identity for the current session.

    Args:
        identity (ClerkIdentity): Identity supplied by the Clerk dependency.
        response (Response): Response whose cache settings are updated.

    Returns:
        ClerkIdentity: The Clerk user ID from the verified session.
    """
    response.headers["Cache-Control"] = "no-store"
    return identity


@router.post(
    "/auth/sync",
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "Disabled account or unavailable verified profile"},
        503: {"description": "User synchronization unavailable"},
    },
)
async def auth_sync(
    request: Request,
    response: Response,
    identity: Annotated[ClerkIdentity, Depends(require_clerk_identity)],
) -> SyncedUser:
    """Create or refresh the internal account for a verified Clerk user.

    Args:
        request (Request): Request used to reach the Clerk key and database pool.
        response (Response): Response whose cache settings are updated.
        identity (ClerkIdentity): Identity supplied by the Clerk dependency.

    Returns:
        SyncedUser: Verified external ID and internal database ID.

    Raises:
        AuthError: The account cannot be provisioned or a required service is unavailable.
    """
    clerk_user_id = identity.clerk_user_id
    secret_key = request.app.state.clerk_secret_key

    # Load the verified primary email from Clerk before asking PostgreSQL to save it.
    try:
        profile = await fetch_clerk_profile(clerk_user_id, secret_key)
        user_id = await sync_clerk_user(
            request.app.state.database_pool,
            clerk_user_id,
            profile.email,
            profile.full_name,
        )
    except ClerkProfileRejected:
        raise AuthError(403, "VERIFIED_PROFILE_REQUIRED", "A verified Clerk profile is required") from None
    except (ClerkProfileUnavailable, UserProvisioningUnavailable):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "User synchronization is temporarily unavailable") from None

    # The provisioning function returns no ID when the account is disabled.
    if user_id is None:
        raise AuthError(403, "USER_DISABLED", "This internal user account is disabled")
    response.headers["Cache-Control"] = "no-store"
    return SyncedUser(clerk_user_id=clerk_user_id, user_id=user_id)
