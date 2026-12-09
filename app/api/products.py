from collections.abc import Awaitable, Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from app.api.auth import AuthError
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
    tenant_not_found,
)
from app.db import products
from app.schemas.products import (
    ProductCreate,
    ProductListResponse,
    ProductPrice,
    ProductResponse,
    ProductUpdate,
)
from app.schemas.tenants import MemberRole


class ProductRoute(APIRoute):
    """Keep validation failures private without echoing submitted product metadata."""

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        """Wrap FastAPI's handler and preserve field locations in validation errors."""
        handle_request = super().get_route_handler()

        async def handle_product_request(request: Request) -> Response:
            """Return the normal response or a redacted 422 for an invalid request."""
            try:
                return await handle_request(request)
            except RequestValidationError as error:
                details = [
                    {"loc": item["loc"], "msg": item["msg"], "type": item["type"]}
                    for item in error.errors()
                ]
                return JSONResponse({"detail": details}, status_code=422, headers={"Cache-Control": "no-store"})

        return handle_product_request


router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/products",
    tags=["products"],
    route_class=ProductRoute,
    responses={
        401: {"description": "Invalid, missing or expired credentials"},
        403: {"description": "Account or membership lacks permission"},
        404: {"description": "Tenant or product is unavailable"},
        503: {"description": "Product service is temporarily unavailable"},
    },
)
PRODUCT_READ_ROLES = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)


@router.get("")
async def list_workspace_products(
    tenant_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
    q: Annotated[str | None, Query(max_length=255, pattern=r"^[^\x00]*$")] = None,
    is_active: bool | None = None,
    category_id: UUID | None = None,
    min_price: ProductPrice | None = None,
    max_price: ProductPrice | None = None,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> ProductListResponse:
    """List matching products after verifying workspace access.

    Args:
        tenant_id: Workspace from the URL.
        response: Response whose private cache policy is set.
        identity: Verified Clerk identity.
        user_id: Resolved active account UUID.
        connection: Transaction shared with authorization.
        q: Optional literal search across name, slug and SKU.
        is_active: Optional exact product status.
        category_id: Optional related category UUID.
        min_price: Inclusive lower bound.
        max_price: Inclusive upper bound.
        cursor: Last product UUID from the previous page.
        limit: Maximum number of returned products.

    Returns:
        Matching products and an optional continuation cursor.

    Raises:
        AuthError: Access was denied or the price bounds are inverted.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, PRODUCT_READ_ROLES)
    if min_price is not None and max_price is not None and min_price > max_price:
        raise AuthError(422, "INVALID_PRICE_RANGE", "Minimum price exceeds maximum price")
    search = None
    if q is not None:
        search = q.strip() or None
    items = await products.list_products(
        connection, tenant_id, search, is_active, category_id, min_price, max_price, cursor, limit + 1,
    )
    next_cursor = items[limit - 1].id if len(items) > limit else None
    response.headers["Cache-Control"] = "no-store"
    return ProductListResponse(items=items[:limit], next_cursor=next_cursor)


@router.get("/{product_id}")
async def workspace_product_detail(
    tenant_id: UUID,
    product_id: UUID,
    response: Response,
    identity: VerifiedClerkIdentity,
    user_id: InternalUserId,
    connection: AuthorizationConnection,
) -> ProductResponse:
    """Read an active or inactive product in the authorized workspace.

    Args:
        tenant_id: Workspace selected in the URL.
        product_id: Product selected in the URL.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.
        user_id: Resolved active account UUID.
        connection: Read transaction shared with authorization.

    Returns:
        The product visible in the selected workspace.

    Raises:
        AuthError: Workspace access failed or the product was not found.
    """
    await authorize_tenant(connection, identity.clerk_user_id, user_id, tenant_id, PRODUCT_READ_ROLES)
    product = await products.get_product(connection, tenant_id, product_id)
    if product is None:
        raise AuthError(404, "NOT_FOUND", "Product not found")
    response.headers["Cache-Control"] = "no-store"
    return product


async def save_workspace_product(
    tenant_id: UUID,
    product_id: UUID | None,
    body: ProductCreate | ProductUpdate,
    request: Request,
    response: Response,
    identity: VerifiedClerkIdentity,
) -> ProductResponse:
    """Submit a validated product write and translate its database outcome.

    Args:
        tenant_id: Workspace selected in the URL and checked during the write.
        product_id: Product to update, or None for creation.
        body: Validated create or patch fields.
        request: Request supplying the restricted connection pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed product.

    Raises:
        AuthError: Account, membership, product, slug or database checks failed.
    """
    try:
        outcome, product = await products.write_product(
            request.app.state.database_pool, identity.clerk_user_id, tenant_id, product_id,
            body.model_dump(mode="json", exclude_unset=True),
        )
    except products.ProductConflict as error:
        field = error.args[0]
        raise AuthError(409, f"DUPLICATE_{field.upper()}", f"This product {field} is already in use") from None
    except products.ProductWriteUnavailable:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Product write is temporarily unavailable") from None

    if outcome == "inactive_user":
        raise AuthError(403, "PERMISSION_DENIED", "An active internal user account is required")
    if outcome == "tenant_missing":
        raise tenant_not_found()
    if outcome == "role_denied":
        raise AuthError(403, "PERMISSION_DENIED", "This membership role lacks permission")
    if outcome == "product_missing":
        raise AuthError(404, "NOT_FOUND", "Product not found")
    if outcome == "category_unavailable":
        raise AuthError(422, "CATEGORY_UNAVAILABLE", "Select an active category in this workspace")
    if outcome == "currency_mismatch":
        raise AuthError(422, "CURRENCY_MISMATCH", "Use the workspace currency")
    if outcome == "invalid_price":
        raise AuthError(422, "INVALID_PRICE", "Enter a nonnegative price with at most two decimal places")
    if outcome != "ok" or product is None:
        raise AuthError(503, "SERVICE_UNAVAILABLE", "Product write is temporarily unavailable")

    response.headers["Cache-Control"] = "no-store"
    return product


@router.post("", status_code=201, responses={409: {"description": "Product SKU or slug already in use"}})
async def create_workspace_product(
    tenant_id: UUID, body: ProductCreate, request: Request, response: Response,
    identity: VerifiedClerkIdentity,
) -> ProductResponse:
    """Create an active product for a verified owner or admin.

    Args:
        tenant_id: Workspace selected in the URL.
        body: Validated product fields.
        request: Request supplying the database pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed product.

    Raises:
        AuthError: Write authorization failed or PostgreSQL rejected the write.
    """
    return await save_workspace_product(tenant_id, None, body, request, response, identity)


@router.patch("/{product_id}", responses={409: {"description": "Product SKU or slug already in use"}})
async def update_workspace_product(
    tenant_id: UUID, product_id: UUID, body: ProductUpdate, request: Request, response: Response,
    identity: VerifiedClerkIdentity,
) -> ProductResponse:
    """Update only the supplied product fields for a verified owner or admin.

    Args:
        tenant_id: Workspace selected in the URL.
        product_id: Product selected in the URL.
        body: Nonempty patch containing only editable fields.
        request: Request supplying the database pool.
        response: Response whose cache policy is set.
        identity: Verified Clerk identity.

    Returns:
        The committed product after applying the patch.

    Raises:
        AuthError: Write authorization failed or PostgreSQL rejected the write.
    """
    return await save_workspace_product(tenant_id, product_id, body, request, response, identity)
