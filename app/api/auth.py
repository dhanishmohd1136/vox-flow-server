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
    clerk_user_id: str


class SyncedUser(ClerkIdentity):
    user_id: UUID


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status = status
        self.code = code
        self.message = message


async def auth_error_response(_request: Request, error: AuthError) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if error.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(
        {"code": error.code, "message": error.message, "request_id": str(uuid4())},
        status_code=error.status,
        headers=headers,
    )


def require_clerk_identity(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> ClerkIdentity:
    if credentials is None or len(request.headers.getlist("authorization")) != 1:
        raise AuthError(401, "AUTH_REQUIRED", "A valid Bearer token is required")

    try:
        subject = request.app.state.clerk_verifier.verify(credentials.credentials)
    except ExpiredSignatureError:
        raise AuthError(401, "SESSION_EXPIRED", "The session has expired") from None
    except InvalidTokenError:
        raise AuthError(401, "AUTH_REQUIRED", "A valid Bearer token is required") from None
    except ClerkUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Authentication is temporarily unavailable") from None

    return ClerkIdentity(clerk_user_id=subject)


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
    try:
        profile = await fetch_clerk_profile(identity.clerk_user_id, request.app.state.clerk_secret_key)
        user_id = await sync_clerk_user(
            request.app.state.database_pool, identity.clerk_user_id, profile.email, profile.full_name,
        )
    except ClerkProfileRejected:
        raise AuthError(403, "VERIFIED_PROFILE_REQUIRED", "A verified Clerk profile is required") from None
    except (ClerkProfileUnavailable, UserProvisioningUnavailable):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "User synchronization is temporarily unavailable") from None

    if user_id is None:
        raise AuthError(403, "USER_DISABLED", "This internal user account is disabled")
    response.headers["Cache-Control"] = "no-store"
    return SyncedUser(clerk_user_id=identity.clerk_user_id, user_id=user_id)
