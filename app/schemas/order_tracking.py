from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.schemas.orders import Delivery, Money, OrderItemSnapshot

OrderStatus = Literal["pending", "confirmed", "processing", "shipped", "delivered", "cancelled"]
ForwardOrderStatus = Literal["confirmed", "processing", "shipped", "delivered"]
PaymentStatus = Literal["pending", "paid", "failed", "refunded", "cancelled"]
OrderNumber = Annotated[str, StringConstraints(min_length=1, max_length=50, pattern=r"^[^\x00]*$")]
StatusReason = Annotated[str, StringConstraints(strip_whitespace=True, max_length=300, pattern=r"^[^\x00]*$")]


class OrderPagination(BaseModel):
    """Accept the opaque continuation cursor and a bounded page size."""

    cursor: str | None = Field(default=None, max_length=256)
    limit: int = Field(default=20, ge=1, le=100)


class OrderListFilters(OrderPagination):
    """Filter a staff order page by exact values and a half-open date range."""

    order_number: OrderNumber | None = None
    status: OrderStatus | None = None
    payment_status: PaymentStatus | None = None
    created_from: AwareDatetime | None = None
    created_to: AwareDatetime | None = None

    @field_validator("created_from", "created_to", mode="before")
    @classmethod
    def parse_date_filter(cls, value: object) -> object:
        """Parse ISO date-times before Pydantic checks for a timezone.

        Args:
            value: Untrusted query parameter or an already parsed date-time.

        Returns:
            Date-time to validate, or an unchanged non-string value.

        Raises:
            ValueError: The input is not an ISO date-time string.
        """
        if isinstance(value, str):
            return datetime.fromisoformat(value)
        return value

    @model_validator(mode="after")
    def validate_date_range(self) -> "OrderListFilters":
        """Reject a range whose exclusive end is at or before its start.

        Returns:
            Validated filter fields.

        Raises:
            ValueError: Both date bounds were supplied in the wrong order.
        """
        if self.created_from is not None and self.created_to is not None and self.created_from >= self.created_to:
            raise ValueError("created_to must be after created_from")
        return self


class OrderSummary(BaseModel):
    """Expose current fulfillment and payment state without personal data."""

    id: UUID
    order_number: str
    status: OrderStatus
    payment_method: Literal["simulated_cod"]
    payment_status: PaymentStatus
    currency: str
    total: Money
    item_count: int
    created_at: datetime
    updated_at: datetime


class OrderSummaryPage(BaseModel):
    """Return a bounded list of orders and its optional continuation token."""

    items: list[OrderSummary]
    next_cursor: str | None


class TrackedOrder(BaseModel):
    """Expose current status with the immutable commercial and item snapshots."""

    id: UUID
    order_number: str
    status: OrderStatus
    payment_method: Literal["simulated_cod"]
    payment_status: PaymentStatus
    currency: str
    subtotal: Money
    shipping_fee: Money
    discount_amount: Money
    total: Money
    items: list[OrderItemSnapshot]
    created_at: datetime
    updated_at: datetime


class GuestOrderDetail(TrackedOrder):
    """Expose the original delivery snapshot to the verified owning session."""

    delivery: Delivery | None


class StaffOrderDetail(TrackedOrder):
    """Expose order source and the saved customer name to workspace staff."""

    source: Literal["ai", "website", "staff"]
    customer_name: str | None


class StaffOrderDetailWithDelivery(StaffOrderDetail):
    """Add the private delivery snapshot for workspace owners and admins."""

    delivery: Delivery | None


class OrderHistoryEntry(BaseModel):
    """Describe a committed change without exposing staff or guest identities."""

    id: UUID
    previous_status: OrderStatus | None
    new_status: OrderStatus
    changed_by_type: Literal["system", "ai", "staff", "customer"]
    reason: str | None
    created_at: datetime


class OrderHistoryPage(BaseModel):
    """Return a bounded chronological history page and its continuation token."""

    items: list[OrderHistoryEntry]
    next_cursor: str | None


class OrderStatusUpdate(BaseModel):
    """Request a forward transition from the staff member's last known status."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    expected_status: OrderStatus
    status: ForwardOrderStatus
    reason: StatusReason | None = None


class OrderStatusResult(BaseModel):
    """Return the order's committed status and modification timestamp."""

    id: UUID
    status: OrderStatus
    updated_at: datetime
