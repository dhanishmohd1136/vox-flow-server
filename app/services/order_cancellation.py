import base64
import hashlib
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from cryptography.fernet import Fernet, InvalidToken
from psycopg import AsyncConnection, Error
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from app.api.auth import AuthError
from app.core.guest_auth import GuestAuthError
from app.db import order_cancellation
from app.db.guest_sessions import GuestSession
from app.schemas.order_cancellation import (
    CancellationClaims,
    CancellationPreview,
    CancellationReceipt,
    GuestCancellationRequest,
    StaffCancellationRequest,
)

CANCELLATION_LIFETIME = timedelta(minutes=5)
CANCELLATION_ERRORS = {
    "CANCELLATION_INVALID": (422, "The cancellation confirmation token is invalid"),
    "CANCELLATION_STALE": (409, "The cancellation preview expired. Request a new preview"),
    "IDEMPOTENCY_CONFLICT": (409, "This cancellation key or proof was already used"),
    "NOT_FOUND": (404, "Order not found"),
    "PERMISSION_DENIED": (403, "This membership role lacks permission"),
    "STATUS_CONFLICT": (409, "The order status changed or does not allow cancellation"),
    "UNSUPPORTED_PAYMENT_STATE": (409, "The order payment state does not allow cancellation"),
    "RESTORATION_UNAVAILABLE": (409, "The order inventory cannot be safely restored"),
    "STOCK_OVERFLOW": (409, "Restoring stock would exceed the supported stock quantity"),
}


def checked_cancellation_result(result: object) -> dict:
    """Return an OK envelope or raise a private error from the known outcome.

    Args:
        result: JSON returned by a restricted cancellation function.

    Returns:
        An envelope whose code indicates success.

    Raises:
        GuestAuthError: The original guest session is no longer usable.
        AuthError: The operation failed or PostgreSQL returned unexpected data.
    """
    if isinstance(result, dict):
        code = result.get("code")
        if code == "OK":
            return result
        if code == "SESSION_EXPIRED":
            raise GuestAuthError(401, code, "Guest session is unavailable")
        if isinstance(code, str) and code in CANCELLATION_ERRORS:
            status, message = CANCELLATION_ERRORS[code]
            raise AuthError(status, code, message)
    raise AuthError(503, "SERVICE_UNAVAILABLE", "Order cancellation is temporarily unavailable")


async def build_cancellation_preview(
    connection: AsyncConnection, session: GuestSession, order_id: UUID, cipher: Fernet,
) -> CancellationPreview:
    """Authorize a guest preview and issue its exact action credential.

    Args:
        connection: Restricted transaction from guest authentication.
        session: Verified original guest session.
        order_id: Selected order to check for ownership and eligibility.
        cipher: Order-specific Fernet cipher.

    Returns:
        An eligible preview without making any order or stock changes.

    Raises:
        AuthError: The order is inaccessible, ineligible or unavailable.
    """
    result = checked_cancellation_result(
        await order_cancellation.preview_guest_order_cancellation(connection, session, order_id),
    )
    order_number = result.get("order_number")
    if not isinstance(order_number, str) or not order_number:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order cancellation is temporarily unavailable")

    expires_at = min(datetime.now(UTC) + CANCELLATION_LIFETIME, session.expires_at)
    claims = CancellationClaims(
        version=1,
        purpose="cancel_order",
        preview_id=uuid4(),
        tenant_id=session.tenant_id,
        guest_session_id=session.session_id,
        order_id=order_id,
        status="pending",
        expires_at=expires_at,
    )
    token = cipher.encrypt(claims.model_dump_json().encode()).decode("ascii")
    return CancellationPreview(
        order_id=order_id,
        order_number=order_number,
        status="pending",
        action="cancel",
        expires_at=expires_at,
        confirmation_token=token,
    )


def read_cancellation_claims(
    confirmation_token: str, cipher: Fernet, session: GuestSession, order_id: UUID,
) -> CancellationClaims:
    """Authenticate the exact cancellation scope before reaching the database.

    Args:
        confirmation_token: Credential from the displayed preview.
        cipher: Order-specific Fernet cipher.
        session: Verified original guest session.
        order_id: Order in the confirmation request URL.

    Returns:
        Authenticated, action-specific claims for the PostgreSQL transaction.

    Raises:
        AuthError: The token is invalid or the order is outside its verified scope.
    """
    status, message = CANCELLATION_ERRORS["CANCELLATION_INVALID"]
    try:
        token = confirmation_token.encode("ascii")
        decoded = base64.b64decode(token, altchars=b"-_", validate=True)
        # The digest identifies this exact credential. Require its canonical encoding.
        if base64.urlsafe_b64encode(decoded) != token:
            raise InvalidToken
        # PostgreSQL checks expiry after authorized replay. A valid exact retry may
        # need the authenticated claims even after the original preview has expired.
        claims = CancellationClaims.model_validate_json(cipher.decrypt(token))
    except (InvalidToken, ValueError):
        raise AuthError(status, "CANCELLATION_INVALID", message) from None

    if (
        claims.tenant_id != session.tenant_id
        or claims.guest_session_id != session.session_id
        or claims.order_id != order_id
    ):
        raise AuthError(404, "NOT_FOUND", "Order not found")
    return claims


def cancellation_receipt(result: object) -> CancellationReceipt:
    """Validate a committed receipt shape before the caller leaves its transaction.

    Args:
        result: JSON envelope returned by the restricted cancellation function.

    Returns:
        Original cancellation result suitable for a successful response or retry.

    Raises:
        AuthError: The cancellation was rejected or the receipt is malformed.
    """
    outcome = checked_cancellation_result(result)
    try:
        return CancellationReceipt.model_validate(outcome.get("cancellation"))
    except ValidationError:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order cancellation is temporarily unavailable") from None


async def commit_guest_cancellation(
    connection: AsyncConnection, session: GuestSession, order_id: UUID, key: UUID,
    request: GuestCancellationRequest, cipher: Fernet,
) -> CancellationReceipt:
    """Run the exact confirmed guest action under the caller's active transaction.

    Args:
        connection: Restricted connection shared with verified guest auth. The
            entry point must commit this transaction before returning success.
        session: Verified tenant and original guest session.
        order_id: Order selected by the guest.
        key: UUID for exact cancellation replay.
        request: Validated expected status, confirmation proof and normalized reason.
        cipher: Order-specific Fernet cipher.

    Returns:
        Receipt authenticated by the current operation, including on exact replay.

    Raises:
        AuthError: Proof, scope, status, stock restoration or retry checks failed.
    """
    claims = read_cancellation_claims(request.confirmation_token, cipher, session, order_id)
    proof_digest = hashlib.sha256(request.confirmation_token.encode("ascii")).hexdigest()
    # PostgreSQL checks the supplied status when matching a retry and only allows
    # pending for a new guest cancellation. The signed claims also require pending.
    result = await order_cancellation.cancel_guest_order(
        connection, session, order_id, key, request.expected_status, claims.expires_at, proof_digest, request.reason,
    )
    return cancellation_receipt(result)


async def commit_staff_cancellation(
    pool: AsyncConnectionPool | None, clerk_user_id: str, tenant_id: UUID, order_id: UUID,
    key: UUID, request: StaffCancellationRequest,
) -> CancellationReceipt:
    """Run and commit the authorized staff cancellation transaction.

    Args:
        pool: Connection pool for the restricted backend login.
        clerk_user_id: Verified Clerk subject.
        tenant_id: Workspace selected by the caller and checked again in PostgreSQL.
        order_id: Order selected within the workspace.
        key: UUID for exact staff cancellation replay.
        request: Expected order status and normalized reason.

    Returns:
        The original receipt after the transaction has exited successfully.

    Raises:
        AuthError: Staff authorization, status, restoration, replay or database checks failed.
    """
    if pool is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order cancellation is temporarily unavailable")
    try:
        async with pool.connection() as connection, connection.transaction():
            await connection.execute("SET LOCAL statement_timeout = '5s'")
            result = await order_cancellation.cancel_staff_order(
                connection, clerk_user_id, tenant_id, order_id, key, request,
            )
            return cancellation_receipt(result)
    except (Error, TimeoutError):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order cancellation is temporarily unavailable") from None
