from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints


class MemberRole(StrEnum):
    """List the membership roles stored by the database."""
    OWNER = "owner"
    ADMIN = "admin"
    STAFF = "staff"


class TenantSummary(BaseModel):
    """Tenant information returned to an authorized caller.

    Attributes:
        id (UUID): Internal tenant ID.
        name (str): Business name.
        slug (str): URL-friendly name.
    """
    id: UUID
    name: str
    slug: str


class TenantMembership(BaseModel):
    """Tenant information and the caller's role in that tenant.

    Attributes:
        tenant (TenantSummary): Tenant shown to the caller.
        role (MemberRole): Caller role stored in the membership.
    """
    tenant: TenantSummary
    role: MemberRole


class TenantMembershipList(BaseModel):
    """Response containing any active memberships of the caller.

    Attributes:
        memberships (list[TenantMembership]): Active memberships, possibly empty.
    """
    memberships: list[TenantMembership]


class TenantCreate(BaseModel):
    """Validate the caller-supplied details for a new workspace.

    Attributes:
        name (str): Business name, trimmed before length validation.
        slug (str): Lowercase URL identifier with optional single hyphens.
    """

    model_config = ConfigDict(extra="forbid")

    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150, pattern=r"^[^\x00]+$"),
    ]
    slug: Annotated[
        str, StringConstraints(min_length=1, max_length=100, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$"),
    ]
