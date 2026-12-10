import base64
import hashlib
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import UUID, uuid4

from cryptography.fernet import Fernet, InvalidToken
from psycopg import AsyncConnection
from pydantic import SecretStr, ValidationError

from app.api.auth import AuthError
from app.core.guest_auth import GuestAuthError
from app.db.guest_sessions import GuestSession
from app.db.orders import confirm_guest_order, quote_guest_order
from app.schemas.orders import (
    OrderItemSnapshot,
    OrderQuote,
    OrderQuoteRequest,
    OrderResponse,
    QuoteClaims,
)

QUOTE_LIFETIME = timedelta(minutes=5)
MAX_ORDER_AMOUNT = Decimal("999999999999.99")
ORDER_ERRORS = {
    "QUOTE_INVALID": (422, "The confirmation token is invalid"),
    "QUOTE_STALE": (409, "The quote is no longer current. Request a new quote"),
    "INSUFFICIENT_STOCK": (409, "There is insufficient stock to fulfill this order"),
    "IDEMPOTENCY_CONFLICT": (409, "The confirmation or retry key was already used"),
    "NOT_FOUND": (404, "One or more products are unavailable"),
    "AMOUNT_LIMIT": (422, "The order exceeds the supported amount"),
}


def configure_quote_cipher(key: SecretStr | None) -> Fernet | None:
    """Build the independent order cipher once at application startup.

    Args:
        key: Order-specific Fernet key from private API configuration.

    Returns:
        The configured cipher, or None if ordering cannot be enabled.
    """
    if key is None:
        return None
    value = key.get_secret_value()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}=", value):
        return None
    try:
        return Fernet(value)
    except ValueError:
        return None


def checked_order_result(result: object) -> dict:
    """Return the successful result or map the database outcome to an API error.

    Args:
        result: JSON envelope from the restricted order function.

    Returns:
        Successful database result envelope.

    Raises:
        AuthError: A public order error or an unrecognized database result.
        GuestAuthError: The guest session is no longer usable.
    """
    if isinstance(result, dict):
        code = result.get("code")
        if code == "OK":
            return result
        if code == "SESSION_EXPIRED":
            raise GuestAuthError(401, code, "Guest session is unavailable")
        if isinstance(code, str) and code in ORDER_ERRORS:
            status, message = ORDER_ERRORS[code]
            raise AuthError(status, code, message)
    raise AuthError(503, "SERVICE_UNAVAILABLE", "Order service is temporarily unavailable")


async def build_order_quote(
    connection: AsyncConnection, session: GuestSession, request: OrderQuoteRequest, cipher: Fernet,
) -> OrderQuote:
    """Price requested quantities with live catalog data and encrypt the quoted terms.

    Args:
        connection: Restricted connection in the guest request transaction.
        session: Verified original guest session.
        request: Validated cart and destination.
        cipher: Independent secret used to authenticate and encrypt quote credentials.

    Returns:
        Public quoted terms and a credential suitable for explicit confirmation.

    Raises:
        AuthError: A product is unavailable, stock is insufficient or totals exceed the database range.
    """
    # Canonical product ordering keeps the displayed quote and stored snapshots
    # aligned even when clients submit the same cart in a different order.
    requested_items = sorted(request.items, key=lambda item: item.product_id)
    product_ids = [item.product_id for item in requested_items]
    result = checked_order_result(await quote_guest_order(connection, session, product_ids))
    items: list[OrderItemSnapshot] = []
    subtotal = Decimal("0.00")
    try:
        currency = result["currency"]
        if not isinstance(currency, str) or not currency:
            raise ValueError("Order currency is unavailable")
        products = {UUID(row["product_id"]): row for row in result["products"]}
        for requested_item in requested_items:
            product = products[requested_item.product_id]
            if product["currency"] != currency:
                status, message = ORDER_ERRORS["NOT_FOUND"]
                raise AuthError(status, "NOT_FOUND", message)
            if requested_item.quantity > product["stock_quantity"]:
                status, message = ORDER_ERRORS["INSUFFICIENT_STOCK"]
                raise AuthError(status, "INSUFFICIENT_STOCK", message)
            unit_price = Decimal(product["unit_price"])
            line_total = unit_price * requested_item.quantity
            subtotal += line_total
            items.append(
                OrderItemSnapshot(
                    product_id=requested_item.product_id,
                    name=product["name"],
                    sku=product["sku"],
                    quantity=requested_item.quantity,
                    unit_price=format(unit_price, ".2f"),
                    line_total=format(line_total, ".2f"),
                ),
            )
    except (ArithmeticError, KeyError, TypeError, ValueError):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order service is temporarily unavailable") from None

    if subtotal > MAX_ORDER_AMOUNT:
        status, message = ORDER_ERRORS["AMOUNT_LIMIT"]
        raise AuthError(status, "AMOUNT_LIMIT", message)

    claims = QuoteClaims(
        version=1,
        quote_id=uuid4(),
        tenant_id=session.tenant_id,
        guest_session_id=session.session_id,
        expires_at=min(datetime.now(UTC) + QUOTE_LIFETIME, session.expires_at),
        items=items,
        delivery=request.delivery,
        currency=currency,
        payment_method="simulated_cod",
        subtotal=format(subtotal, ".2f"),
        shipping_fee="0.00",
        discount_amount="0.00",
        total=format(subtotal, ".2f"),
    )
    confirmation_token = cipher.encrypt(claims.model_dump_json().encode("utf-8")).decode("ascii")
    return OrderQuote(
        **claims.model_dump(exclude={"version", "tenant_id", "guest_session_id"}),
        confirmation_token=confirmation_token,
    )


def read_quote_claims(confirmation_token: str, cipher: Fernet, session: GuestSession) -> QuoteClaims:
    """Authenticate the quote and bind it to the caller's verified session.

    Args:
        confirmation_token: Credential submitted after deliberate confirmation.
        cipher: Key used by the order service to encrypt quote claims.
        session: Verified original guest context.

    Returns:
        Authenticated claims for the database transaction.

    Raises:
        AuthError: The credential is malformed, unauthentic or out of scope.
    """
    status, message = ORDER_ERRORS["QUOTE_INVALID"]
    try:
        token_bytes = confirmation_token.encode("ascii")
        decoded = base64.b64decode(token_bytes, altchars=b"-_", validate=True)
        # The retry digest identifies the exact credential. Reject alternate
        # text encodings of the same authenticated payload.
        if base64.urlsafe_b64encode(decoded) != token_bytes:
            raise InvalidToken
        # The database checks expiry after locating any committed replay. Fernet
        # decryption here has no TTL so an exact committed retry can still work.
        plaintext = cipher.decrypt(token_bytes)
        claims = QuoteClaims.model_validate_json(plaintext)
    except (InvalidToken, ValueError):
        raise AuthError(status, "QUOTE_INVALID", message) from None
    if claims.tenant_id != session.tenant_id or claims.guest_session_id != session.session_id:
        raise AuthError(status, "QUOTE_INVALID", message)
    return claims


async def commit_order_confirmation(
    connection: AsyncConnection, session: GuestSession, key: UUID, token: str, cipher: Fernet,
) -> tuple[OrderResponse, bool]:
    """Validate the signed terms and execute the authorized order transaction.

    Args:
        connection: Restricted connection shared with guest authentication.
        session: Verified tenant and guest session.
        key: UUID used for safe retries of this exact action.
        token: Encrypted and authenticated quote sent by the guest.
        cipher: Key material for the order quote service.

    Returns:
        The order snapshot and whether it was already committed.

    Raises:
        AuthError: The quote, scope, product state or idempotency check failed.
    """
    claims = read_quote_claims(token, cipher, session)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    result = checked_order_result(await confirm_guest_order(connection, session, key, claims, digest))
    try:
        replayed = result["replayed"]
        if not isinstance(replayed, bool):
            raise TypeError("Invalid order replay flag")
        return OrderResponse.model_validate(result["order"]), replayed
    except (KeyError, TypeError, ValidationError):
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Order service is temporarily unavailable") from None
