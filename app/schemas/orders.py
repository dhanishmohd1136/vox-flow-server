from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

MAX_ORDER_ITEMS = 50
MAX_ITEM_QUANTITY = 100
Money = Annotated[str, StringConstraints(pattern=r"^[0-9]+\.[0-9]{2}$")]
ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
StreetText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
PostalCode = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=20)]


class OrderError(BaseModel):
    """Document the shared public error envelope returned by order routes.

    Attributes:
        code: Stable, machine-readable error code.
        message: Safe public description of the error.
        request_id: Unique identifier associated with the error.
    """

    code: str
    message: str
    request_id: UUID


class OrderFieldError(BaseModel):
    """Document validation details after submitted values have been removed.

    Attributes:
        loc: Location of the invalid field, including any array positions.
        msg: Safe validation message.
        type: Validation error category.
    """

    loc: list[str | int]
    msg: str
    type: str


class OrderValidationError(BaseModel):
    """Document the private validation response for malformed order requests.

    Attributes:
        detail: Redacted validation details for each invalid field.
    """

    detail: list[OrderFieldError]


class Delivery(BaseModel):
    """Normalized delivery address shown in the quote and stored on confirmation.

    Attributes:
        recipient_name: Name of the recipient.
        address_line_1: Primary street address.
        address_line_2: Optional secondary address line.
        city: Destination city.
        region: Destination state or region.
        postal_code: Destination postal code.
        country_code: Uppercase two-letter destination code.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    recipient_name: ShortText
    address_line_1: StreetText
    address_line_2: StreetText | None = None
    city: ShortText
    region: ShortText
    postal_code: PostalCode
    country_code: Annotated[str, StringConstraints(min_length=2, max_length=2, pattern=r"^[A-Z]{2}$")]

    @field_validator("country_code", mode="before")
    @classmethod
    def normalize_country_code(cls, value: object) -> object:
        """Trim and uppercase a supplied country code before schema validation.

        Args:
            value: Untrusted field value.

        Returns:
            Normalized text, or the original invalid type for validation.
        """
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("recipient_name", "address_line_1", "address_line_2", "city", "region", "postal_code")
    @classmethod
    def reject_control_characters(cls, value: str | None) -> str | None:
        """Reject multiline and control text in address fields.

        Args:
            value: Address component after trimming.

        Returns:
            The validated component.

        Raises:
            ValueError: The component contains control characters.
        """
        if value is not None and not value.isprintable():
            raise ValueError("Address fields must contain printable characters")
        return value


class OrderItemRequest(BaseModel):
    """Identify one requested product and an integer quantity.

    Attributes:
        product_id: Internal product ID used as a scoped selector.
        quantity: Number of units requested.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    product_id: UUID
    quantity: Annotated[int, Field(strict=True, ge=1, le=MAX_ITEM_QUANTITY)]


class OrderQuoteRequest(BaseModel):
    """Request an authoritative quote for a bounded cart.

    Attributes:
        items: Unique products and requested quantities.
        delivery: Address to display for confirmation.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    items: Annotated[list[OrderItemRequest], Field(min_length=1, max_length=MAX_ORDER_ITEMS)]
    delivery: Delivery

    @field_validator("items")
    @classmethod
    def require_unique_products(cls, items: list[OrderItemRequest]) -> list[OrderItemRequest]:
        """Reject duplicate product IDs instead of implicitly merging quantities.

        Args:
            items: Validated cart lines.

        Returns:
            The cart in submitted order.

        Raises:
            ValueError: One or more product IDs repeat.
        """
        if len({item.product_id for item in items}) != len(items):
            raise ValueError("Each product may appear only once")
        return items


class OrderConfirmationRequest(BaseModel):
    """Submit the opaque credential issued for the exact displayed quote.

    Attributes:
        confirmation_token: Encrypted and authenticated quote credential.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    confirmation_token: Annotated[str, StringConstraints(min_length=1, max_length=131072)] = Field(repr=False)


class OrderItemSnapshot(BaseModel):
    """Price and catalog snapshot for a single quoted or ordered line.

    Attributes:
        product_id: Product ID.
        name: Displayed product name.
        sku: Displayed item SKU.
        quantity: Number of units.
        unit_price: Decimal price per unit.
        line_total: Decimal price of this line.
    """

    product_id: UUID
    name: str
    sku: str
    quantity: int
    unit_price: Money
    line_total: Money


class OrderAmounts(BaseModel):
    """Common public order details and server-calculated decimal amounts.

    Attributes:
        items: Product and price snapshots.
        delivery: Delivery address.
        currency: Currency of all amounts.
        payment_method: Simulated cash-on-delivery payment method.
        subtotal: Sum of line totals.
        shipping_fee: Delivery charge.
        discount_amount: Total discount.
        total: Final amount due.
    """

    items: list[OrderItemSnapshot]
    delivery: Delivery
    currency: str
    payment_method: Literal["simulated_cod"]
    subtotal: Money
    shipping_fee: Money
    discount_amount: Money
    total: Money


class QuoteClaims(OrderAmounts):
    """Authenticated payload connecting the quote to its original guest scope.

    Attributes:
        version: Token payload version.
        quote_id: Server-generated quote ID.
        tenant_id: Tenant verified by the guest dependency.
        guest_session_id: Original session responsible for this quote.
        expires_at: Absolute confirmation deadline.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    version: Literal[1]
    quote_id: UUID
    tenant_id: UUID
    guest_session_id: UUID
    expires_at: datetime


class OrderQuote(OrderAmounts):
    """Public quote data and the separate credential for explicit confirmation.

    Attributes:
        quote_id: Server-generated quote ID.
        expires_at: Absolute confirmation deadline.
        confirmation_token: Credential for the confirmed mutation.
    """

    quote_id: UUID
    expires_at: datetime
    confirmation_token: str = Field(repr=False)


class OrderResponse(OrderAmounts):
    """Committed order and immutable line snapshots sent to the original guest.

    Attributes:
        id: Internal order ID.
        order_number: Customer-facing order reference.
        status: Order status recorded at creation.
        payment_status: Payment status recorded at creation.
        created_at: Order creation timestamp.
        updated_at: Order modification timestamp recorded at creation.
    """

    id: UUID
    order_number: str
    status: str
    payment_status: str
    created_at: datetime
    updated_at: datetime
