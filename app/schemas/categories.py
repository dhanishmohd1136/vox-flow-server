from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    StringConstraints,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

CategoryName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150, pattern=r"^[^\x00]+$"),
]
CategorySlug = Annotated[
    str, StringConstraints(min_length=1, max_length=150, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$"),
]
CategoryDescription = Annotated[str, StringConstraints(max_length=2000, pattern=r"^[^\x00]*$")]
DisplayOrder = Annotated[int, Field(strict=True, ge=0, le=2_147_483_647)]
ActiveStatus = Annotated[bool, Field(strict=True)]


def reject_url_credentials(url: HttpUrl) -> HttpUrl:
    """Validate that a category image URL contains no embedded credentials.

    Args:
        url: Parsed HTTP or HTTPS image URL.

    Returns:
        The validated URL.

    Raises:
        ValueError: The URL includes a username or password.
    """
    if url.username is not None or url.password is not None:
        raise ValueError("The image URL must not contain credentials")
    return url


CategoryImageUrl = Annotated[HttpUrl, AfterValidator(reject_url_credentials)]


class CategoryCreate(BaseModel):
    """Validate the editable fields for a new active category.

    Attributes:
        name: Trimmed business-facing category name.
        slug: Tenant-unique lowercase identifier.
        description: Optional category text.
        image_url: Optional HTTP(S) image URL stored as metadata.
        display_order: Nonnegative ordering value.
    """

    model_config = ConfigDict(extra="forbid")

    name: CategoryName
    slug: CategorySlug
    description: CategoryDescription | None = None
    image_url: CategoryImageUrl | None = None
    display_order: DisplayOrder = 0


class CategoryUpdate(BaseModel):
    """Validate a nonempty patch with explicit nulls only for nullable fields.

    Attributes:
        name: Replacement category name when supplied.
        slug: Replacement category slug when supplied.
        description: Replacement description or null to clear it.
        image_url: Replacement image URL or null to clear it.
        display_order: Replacement order when supplied.
        is_active: Explicit activation or deactivation flag.
    """

    model_config = ConfigDict(extra="forbid", json_schema_extra={"minProperties": 1})

    name: CategoryName | SkipJsonSchema[None] = None
    slug: CategorySlug | SkipJsonSchema[None] = None
    description: CategoryDescription | None = None
    image_url: CategoryImageUrl | None = None
    display_order: DisplayOrder | SkipJsonSchema[None] = None
    is_active: ActiveStatus | SkipJsonSchema[None] = None

    @model_validator(mode="after")
    def validate_patch(self) -> "CategoryUpdate":
        """Reject an empty patch or explicit null for a required database column.

        Returns:
            The validated patch, with supplied fields tracked by Pydantic.

        Raises:
            ValueError: The patch is empty or a nonnullable field is null.
        """
        if not self.model_fields_set:
            raise ValueError("Provide at least one category field")
        for field in ("name", "slug", "display_order", "is_active"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class CategoryResponse(BaseModel):
    """Return stored category metadata to an authorized staff account.

    Attributes:
        id: Database-generated category UUID.
        tenant_id: Workspace that owns the category.
        name: Stored category name.
        slug: Identifier unique within the workspace.
        description: Optional category text.
        image_url: Optional stored image URL.
        display_order: Nonnegative ordering value.
        is_active: Current category status.
        created_at: Database creation timestamp.
        updated_at: Timestamp of the last write.
    """

    id: UUID
    tenant_id: UUID
    name: str
    slug: str
    description: str | None
    image_url: str | None
    display_order: int
    is_active: bool
    created_at: datetime
    updated_at: datetime


class CategoryListResponse(BaseModel):
    """Return one sorted page of categories.

    Attributes:
        items: Categories matching the active filters.
        next_cursor: Continuation token or null when there are no more rows.
    """

    items: list[CategoryResponse]
    next_cursor: str | None
