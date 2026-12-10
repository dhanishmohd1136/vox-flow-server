from base64 import b64decode, urlsafe_b64encode
from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import sha256
from json import dumps
from uuid import UUID

from pydantic import ValidationError

from app.api.auth import AuthError
from app.core.guest_auth import GuestAuthError
from app.db.order_tracking import OrderPosition
from app.schemas.order_tracking import OrderHistoryEntry, OrderSummary
from app.schemas.orders import Delivery


def order_cursor_scope(route: str, tenant_id: UUID, principal: UUID, selection: object = None) -> str:
    """Compute the paging scope independent of database authorization.

    Args:
        route: Distinct name of the list or history endpoint.
        tenant_id: Verified workspace selected by the caller.
        principal: Verified original guest session or internal staff ID.
        selection: Active filters or selected order UUID as JSON-serializable data.

    Returns:
        A scope fingerprint with no directly encoded tenant, guest or filter values.
    """
    context = dumps([route, str(tenant_id), str(principal), selection], sort_keys=True, separators=(",", ":"))
    return sha256(context.encode()).hexdigest()


def decode_order_cursor(cursor: str | None, scope: str) -> OrderPosition | None:
    """Read the keyset position and check it matches the requested page scope.

    Args:
        cursor: Opaque continuation string supplied by the request.
        scope: Fingerprint derived from the current verified context.

    Returns:
        Timestamp and UUID at the page boundary, or None for the first page.

    Raises:
        AuthError: The cursor is malformed or belongs to another selection.
    """
    if cursor is None:
        return None
    try:
        padding = "=" * (-len(cursor) % 4)
        decoded = b64decode(cursor + padding, altchars=b"-_", validate=True).decode("ascii")
        cursor_scope, timestamp, row_id = decoded.split("|")
        position = datetime.fromisoformat(timestamp)
        if cursor_scope == scope and position.utcoffset() is not None:
            return position.astimezone(UTC), UUID(row_id)
    except (OverflowError, ValueError):
        pass
    raise AuthError(400, "INVALID_CURSOR", "Invalid order cursor")


def next_order_cursor(
    items: Sequence[OrderSummary | OrderHistoryEntry], limit: int, scope: str,
) -> str | None:
    """Encode the last returned timestamp and UUID if a further row exists.

    Args:
        items: Ordered rows including any extra row fetched to detect continuation.
        limit: Maximum number of rows returned to the caller.
        scope: Fingerprint of the route, verified context and current selection.

    Returns:
        Continuation token or None on the last page.
    """
    if len(items) <= limit:
        return None
    last_item = items[limit - 1]
    timestamp = last_item.created_at.astimezone(UTC).isoformat()
    payload = f"{scope}|{timestamp}|{last_item.id}"
    return urlsafe_b64encode(payload.encode("ascii")).decode("ascii").rstrip("=")


def delivery_snapshot(value: object) -> Delivery | None:
    """Project allowed delivery fields and handle absent or legacy addresses.

    Args:
        value: The stored order address object returned from PostgreSQL.

    Returns:
        A typed delivery address, or None if the legacy data is incomplete or invalid.
    """
    if not isinstance(value, dict):
        return None
    fields = {key: value[key] for key in Delivery.model_fields if key in value}
    try:
        return Delivery.model_validate(fields)
    except ValidationError:
        return None


def check_tracking_outcome(code: object) -> None:
    """Translate database authorization and transition outcomes to private errors.

    Args:
        code: Outcome code from a restricted order function.

    Raises:
        GuestAuthError: The original guest session is no longer authorized.
        AuthError: The order is missing, the caller lacks permission, a transition
            conflicts with current state, or the database result is unavailable.
    """
    if code == "OK":
        return
    if code == "SESSION_EXPIRED":
        raise GuestAuthError(401, code, "Guest session is unavailable")
    if code == "NOT_FOUND":
        raise AuthError(404, code, "Order not found")
    if code == "PERMISSION_DENIED":
        raise AuthError(403, code, "This membership role lacks permission")
    if code == "STATUS_CONFLICT":
        raise AuthError(409, code, "The order status changed or the requested transition is unavailable")
    raise AuthError(503, "SERVICE_UNAVAILABLE", "Order tracking is temporarily unavailable")
