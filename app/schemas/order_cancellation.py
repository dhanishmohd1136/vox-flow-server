from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)

from app.schemas.order_tracking import OrderStatus

CancelableStatus = Literal["pending", "confirmed", "processing"]
CancellationReason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


class CancellationRequest(BaseModel):
    """Accept the last reviewed status and an explanation for a cancellation.

    Attributes:
        expected_status: Last reviewed order status, rechecked at cancellation.
        reason: Trimmed, printable text for the order history.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    expected_status: OrderStatus
    reason: CancellationReason

    @field_validator("reason")
    @classmethod
    def validate_printable_reason(cls, reason: str) -> str:
        """Keep control characters and multiline personal details out of history.

        Args:
            reason: Cancellation reason after trimming and length validation.

        Returns:
            The printable single-line explanation.

        Raises:
            ValueError: The reason contains a non-printable character.
        """
        if not reason.isprintable():
            raise ValueError("Reason must contain printable characters")
        return reason


class GuestCancellationRequest(CancellationRequest):
    """Confirm the exact guest cancellation that was previously shown.

    Attributes:
        confirmation_token: Opaque cancellation preview credential.
    """

    confirmation_token: Annotated[str, StringConstraints(min_length=1, max_length=4096)] = Field(repr=False)


class StaffCancellationRequest(CancellationRequest):
    """Cancel only from the status the authorized staff member confirmed."""


class CancellationClaims(BaseModel):
    """Bind a preview to one action, status, order and original session.

    Attributes:
        version: Token schema version.
        purpose: Distinguishes cancellation credentials from creation quotes.
        preview_id: Server-generated UUID for this preview.
        tenant_id: Tenant of the verified guest session.
        guest_session_id: Original session authorizing this action.
        order_id: Order selected by the guest and verified by PostgreSQL.
        status: Pending order status shown in the preview.
        expires_at: Absolute expiration for first use.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    version: Literal[1]
    purpose: Literal["cancel_order"]
    preview_id: UUID
    tenant_id: UUID
    guest_session_id: UUID
    order_id: UUID
    status: Literal["pending"]
    expires_at: AwareDatetime


class CancellationPreview(BaseModel):
    """Show the exact order cancellation that can be explicitly confirmed.

    Attributes:
        order_id: Verified ID of the pending order.
        order_number: Customer-facing order number.
        status: Order status observed at preview time.
        action: Action displayed for confirmation.
        expires_at: First-use confirmation deadline.
        confirmation_token: Opaque cancellation credential.
    """

    order_id: UUID
    order_number: str
    status: Literal["pending"]
    action: Literal["cancel"]
    expires_at: AwareDatetime
    confirmation_token: str = Field(repr=False)


class CancellationReceipt(BaseModel):
    """Return the original committed cancellation across exact retries.

    Attributes:
        id: Cancelled order ID.
        order_number: Customer-facing order number.
        previous_status: Order status immediately before cancellation.
        status: Terminal order status after cancellation.
        payment_method: Existing simulated cash-on-delivery method.
        payment_status: Terminal simulated payment status after cancellation.
        cancelled_at: Recorded cancellation timestamp.
    """

    id: UUID
    order_number: str
    previous_status: CancelableStatus
    status: Literal["cancelled"]
    payment_method: Literal["simulated_cod"]
    payment_status: Literal["cancelled"]
    cancelled_at: AwareDatetime
