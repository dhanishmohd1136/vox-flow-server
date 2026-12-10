from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth import AuthError, auth_error_response
from app.api.auth import router as auth_router
from app.api.catalog import router as catalog_router
from app.api.categories import router as categories_router
from app.api.guest_sessions import router as guest_sessions_router
from app.api.inventory import router as inventory_router
from app.api.knowledge_documents import router as knowledge_documents_router
from app.api.order_cancellation import guest_router as guest_order_cancellation_router
from app.api.order_cancellation import staff_router as staff_order_cancellation_router
from app.api.order_tracking import guest_router as guest_order_tracking_router
from app.api.order_tracking import staff_router as staff_order_tracking_router
from app.api.orders import router as orders_router
from app.api.products import router as products_router
from app.api.tenants import router as tenants_router
from app.core.clerk import ClerkVerifier
from app.core.config import Settings
from app.core.guest_auth import GuestAuthError, guest_auth_error_response
from app.db.connection import database_is_ready, database_pool
from app.services.orders import configure_quote_cipher
from app.services.tigris import configure_document_storage


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Set up authentication, order quotes, document storage and the database pool.

    Args:
        app (FastAPI): Application that will share these resources.

    Yields:
        None: Control returns to FastAPI while requests are served.
    """
    settings = Settings()
    app.state.clerk_verifier = ClerkVerifier(settings)
    app.state.clerk_secret_key = settings.clerk_secret_key
    app.state.guest_settings = settings
    app.state.guest_issuance_attempts = deque()
    app.state.order_quote_cipher = configure_quote_cipher(settings.order_quote_key)
    app.state.document_upload_max_bytes = settings.document_upload_max_bytes
    app.state.document_upload_attempts = deque()
    storage = configure_document_storage(settings)
    app.state.document_storage = storage
    try:
        async with database_pool() as pool:
            app.state.database_pool = pool
            yield
    finally:
        if storage is not None:
            storage.close()


app = FastAPI(title="VoxFlow AI", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=Settings().guest_trusted_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Idempotency-Key", "X-CSRF-Token", "X-Guest-Session-Init"],
    expose_headers=["Retry-After"],
)
app.add_exception_handler(AuthError, auth_error_response)
app.add_exception_handler(GuestAuthError, guest_auth_error_response)
app.include_router(auth_router)
app.include_router(tenants_router)
app.include_router(categories_router)
app.include_router(catalog_router)
app.include_router(products_router)
app.include_router(inventory_router)
app.include_router(knowledge_documents_router)
app.include_router(guest_sessions_router)
app.include_router(orders_router)
app.include_router(guest_order_tracking_router)
app.include_router(staff_order_tracking_router)
app.include_router(guest_order_cancellation_router)
app.include_router(staff_order_cancellation_router)


@app.get("/health", tags=["health"])
async def health() -> dict[str, Literal["healthy"]]:
    """Confirm the API process can respond.

    Returns:
        dict: The API health status.
    """
    return {"status": "healthy"}


@app.get(
    "/health/db",
    tags=["health"],
    responses={503: {"description": "Database unavailable"}},
)
async def database_health(
    request: Request,
) -> dict[str, Literal["healthy", "connected"]]:
    """Check that the API can query PostgreSQL.

    Args:
        request (Request): Request used to reach the shared connection pool.

    Returns:
        dict: The API and database health status.

    Raises:
        HTTPException: The database health check failed.
    """
    if not await database_is_ready(request.app.state.database_pool):
        raise HTTPException(status_code=503, detail="Database unavailable")

    return {"status": "healthy", "database": "connected"}
