from datetime import datetime
from decimal import Decimal
from math import isfinite
from re import fullmatch
from typing import Annotated
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from app.schemas.categories import ActiveStatus, CategoryDescription, CategoryImageUrl

ProductName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255, pattern=r"^[^\x00]+$"),
]
ProductSlug = Annotated[
    str, StringConstraints(min_length=1, max_length=255, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$"),
]
ProductSku = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100, pattern=r"^[^\x00]+$"),
]
ProductCurrency = Annotated[str, StringConstraints(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")]
StockThreshold = Annotated[int, Field(strict=True, ge=0, le=2_147_483_647)]
PRICE_PATTERN = r"^[0-9]{1,10}(\.[0-9]{1,2})?$"


def parse_price(value: object) -> Decimal:
    """Parse a decimal string before a JSON number can lose precision.

    Args:
        value: Price text from the request body or query string.

    Returns:
        The exact decimal amount.

    Raises:
        ValueError: The value is not a nonnegative decimal string within the column's precision.
    """
    if not isinstance(value, str) or fullmatch(PRICE_PATTERN, value) is None:
        raise ValueError("Use a decimal string with up to ten whole digits and two decimal places")
    return Decimal(value)


ProductPrice = Annotated[
    Decimal,
    Field(ge=0, max_digits=12, decimal_places=2),
    BeforeValidator(parse_price, json_schema_input_type=Annotated[str, StringConstraints(pattern=PRICE_PATTERN)]),
]


def validate_attributes(attributes: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Reject JSON values that PostgreSQL cannot safely store.

    Args:
        attributes: Product metadata and its nested JSON values.

    Returns:
        The original JSON object.

    Raises:
        ValueError: A key or value contains unsupported characters or a nonfinite number.
    """
    pending = [attributes]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            if "\0" in value:
                raise ValueError("Attributes cannot contain NUL characters")
            value.encode("utf-8")
        elif isinstance(value, float) and not isfinite(value):
            raise ValueError("Attribute numbers must be finite")
    return attributes


ProductAttributes = Annotated[dict[str, JsonValue], AfterValidator(validate_attributes)]


class ProductCreate(BaseModel):
    """Describe catalog metadata for a new active product with zero initial stock."""

    model_config = ConfigDict(extra="forbid")

    name: ProductName
    slug: ProductSlug
    sku: ProductSku
    price: ProductPrice
    currency: ProductCurrency | SkipJsonSchema[None] = None
    category_id: UUID | None = None
    description: CategoryDescription | None = None
    image_url: CategoryImageUrl | None = None
    low_stock_threshold: StockThreshold = 5
    attributes: ProductAttributes = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_currency(self) -> "ProductCreate":
        """Return this request, rejecting explicit null in place of a currency code."""
        if "currency" in self.model_fields_set and self.currency is None:
            raise ValueError("currency cannot be null")
        return self


class ProductUpdate(BaseModel):
    """Describe a partial catalog edit without stock or currency changes."""

    model_config = ConfigDict(extra="forbid", json_schema_extra={"minProperties": 1})

    name: ProductName | SkipJsonSchema[None] = None
    slug: ProductSlug | SkipJsonSchema[None] = None
    sku: ProductSku | SkipJsonSchema[None] = None
    price: ProductPrice | SkipJsonSchema[None] = None
    category_id: UUID | None = None
    description: CategoryDescription | None = None
    image_url: CategoryImageUrl | None = None
    low_stock_threshold: StockThreshold | SkipJsonSchema[None] = None
    attributes: ProductAttributes | SkipJsonSchema[None] = None
    is_active: ActiveStatus | SkipJsonSchema[None] = None

    @model_validator(mode="after")
    def validate_patch(self) -> "ProductUpdate":
        """Return the patch, rejecting empty requests and nulls for required values."""
        if not self.model_fields_set:
            raise ValueError("Provide at least one product field")
        for field in self.model_fields_set - {"category_id", "description", "image_url"}:
            if getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class ProductResponse(BaseModel):
    """Return authorized product metadata with an exact money value and read-only stock."""

    id: UUID
    tenant_id: UUID
    category_id: UUID | None
    name: str
    slug: str
    sku: str
    description: str | None
    price: Decimal
    currency: str
    stock_quantity: int
    low_stock_threshold: int
    image_url: str | None
    attributes: dict[str, JsonValue]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ProductListResponse(BaseModel):
    """Return a page of matching products and the next UUID cursor when available."""

    items: list[ProductResponse]
    next_cursor: UUID | None
