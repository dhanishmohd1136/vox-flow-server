from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
)

StockStatus = Literal["out_of_stock", "low_stock", "in_stock"]
MovementType = Literal["restock", "adjustment", "sale", "cancellation", "return"]


class InventoryResponse(BaseModel):
    """Current stock and identifying product fields for an authorized workspace."""

    product_id: UUID
    name: str
    sku: str
    category_id: UUID | None
    category_name: str | None
    stock_quantity: int
    low_stock_threshold: int
    is_active: bool
    inventory_status: StockStatus
    created_at: datetime
    updated_at: datetime


class InventoryListResponse(BaseModel):
    """Provide a bounded stock page and the last returned UUID if more rows exist."""

    items: list[InventoryResponse]
    next_cursor: UUID | None


class InventoryAdjustmentCreate(BaseModel):
    """Accept only the manual movement type, signed quantity and trimmed reason."""

    model_config = ConfigDict(extra="forbid")

    movement_type: Literal["restock", "adjustment"]
    quantity_delta: int = Field(strict=True, ge=-2147483648, le=2147483647)
    reason: str = Field(min_length=1, max_length=1000, pattern=r"^[^\x00]*$")

    @field_validator("quantity_delta")
    @classmethod
    def validate_delta(cls, value: int, info: ValidationInfo) -> int:
        """Reject zero adjustments and enforce positive restocks.

        Args:
            value: Signed integer quantity.
            info: Pydantic context containing the validated movement type.

        Returns:
            The validated delta.

        Raises:
            ValueError: The delta violates the manual movement rules.
        """
        if value == 0:
            raise ValueError("Quantity change must be nonzero")
        if info.data.get("movement_type") == "restock" and value < 0:
            raise ValueError("Restock quantity must be positive")
        return value

    @field_validator("reason", mode="before")
    @classmethod
    def trim_reason(cls, value: object) -> object:
        """Trim a submitted string before length checks and replay comparison."""
        if isinstance(value, str):
            return value.strip()
        return value


class InventoryMovementResponse(BaseModel):
    """Expose historical balances while keeping internal metadata and keys private."""

    id: UUID
    tenant_id: UUID
    product_id: UUID
    order_id: UUID | None
    movement_type: MovementType
    quantity_delta: int = Field(validation_alias=AliasChoices("quantity_delta", "quantity_change"))
    stock_before: int
    stock_after: int
    performed_by: UUID | None
    reason: str | None
    created_at: datetime


class InventoryMovementListResponse(BaseModel):
    """Provide a bounded movement page and an optional UUID continuation cursor."""

    items: list[InventoryMovementResponse]
    next_cursor: UUID | None
