from decimal import Decimal
from uuid import UUID

from pydantic import BaseModel


class PublicCategory(BaseModel):
    """Represent the public fields of an active storefront category."""

    id: UUID
    name: str
    description: str | None


class PublicProduct(BaseModel):
    """Represent a public product without internal identifiers or stock counts.

    Attributes:
        id: Product identifier to use in an order quote.
        category_id: Active category identifier when present.
        name: Product display name.
        description: Public product description.
        unit_price: Current price, serialized as an exact decimal string.
        currency: Three-letter currency code.
        is_available: Whether at least one unit is currently in stock.
    """

    id: UUID
    category_id: UUID | None
    name: str
    description: str | None
    unit_price: Decimal
    currency: str
    is_available: bool


class PublicCategoryPage(BaseModel):
    """Return categories and the continuation UUID for a storefront."""

    items: list[PublicCategory]
    next_cursor: UUID | None


class PublicProductPage(BaseModel):
    """Return products and the continuation UUID for a storefront."""

    items: list[PublicProduct]
    next_cursor: UUID | None
