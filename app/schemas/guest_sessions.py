from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class GuestSessionCreate(BaseModel):
    """Select a storefront for guest session initialization.

    Attributes:
        store_slug: Public identifier of the storefront.
    """

    model_config = ConfigDict(extra="forbid")
    store_slug: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")


class GuestSessionResponse(BaseModel):
    """Return storefront and expiry information plus the CSRF proof.

    Attributes:
        store_slug: Storefront to which the session belongs.
        expires_at: Absolute expiration time.
        csrf_token: Proof to send in X-CSRF-Token on unsafe requests.
    """

    store_slug: str
    expires_at: datetime
    csrf_token: str
