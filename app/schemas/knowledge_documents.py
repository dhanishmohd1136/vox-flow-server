from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from pydantic.json_schema import SkipJsonSchema


class DocumentStatus(StrEnum):
    """Represent the ingestion states stored by PostgreSQL."""

    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


DocumentTitle = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=255, pattern=r"^[^\x00-\x1f\x7f-\x9f]+$",
    ),
]
DocumentDescription = Annotated[str, StringConstraints(max_length=2000, pattern=r"^[^\x00]*$")]
ActiveStatus = Annotated[bool, Field(strict=True)]


class KnowledgeDocumentUploadFields(BaseModel):
    """Validate the editable metadata provided alongside an original file.

    Attributes:
        title: Business-facing document title.
        description: Optional business-facing description.
    """

    model_config = ConfigDict(extra="forbid")

    title: DocumentTitle
    description: DocumentDescription | None = None


class KnowledgeDocumentUpdate(BaseModel):
    """Validate the editable fields of an existing document.

    Attributes:
        title: Optional replacement for the business-facing document title.
        description: Optional text or null to clear the current description.
        is_active: Optional visibility flag independent of ingestion status.
    """

    model_config = ConfigDict(extra="forbid", json_schema_extra={"minProperties": 1})

    title: DocumentTitle | SkipJsonSchema[None] = None
    description: DocumentDescription | None = None
    is_active: ActiveStatus | SkipJsonSchema[None] = None

    @model_validator(mode="after")
    def validate_patch(self) -> "KnowledgeDocumentUpdate":
        """Accept a nonempty patch and allow null only for the description.

        Returns:
            The validated patch with explicit fields tracked by Pydantic.

        Raises:
            ValueError: The patch is empty or includes null for a required column.
        """
        if not self.model_fields_set:
            raise ValueError("Provide at least one document field")
        for field in ("title", "is_active"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class KnowledgeDocumentResponse(BaseModel):
    """Return the management projection for an authorized owner or admin.

    Attributes:
        id: Document UUID.
        title: Business-facing title.
        description: Optional business-facing text.
        source_type: Type of the registered source.
        file_name: Original filename for a file source, when available.
        file_type: File media type, when available.
        file_size: File size in bytes, when available.
        status: Current ingestion state.
        is_active: Current activation flag.
        processed_at: Processing completion timestamp, when present.
        created_at: Database creation timestamp.
        updated_at: Timestamp of the last change.
    """

    id: UUID
    title: str
    description: str | None
    source_type: Literal["file", "url", "text"]
    file_name: str | None
    file_type: str | None
    file_size: int | None
    status: DocumentStatus
    is_active: bool
    processed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class KnowledgeDocumentPage(BaseModel):
    """Return one page of projected documents.

    Attributes:
        items: Documents matching the current filters.
        next_cursor: Continuation token or null at the end of the list.
    """

    items: list[KnowledgeDocumentResponse]
    next_cursor: str | None
