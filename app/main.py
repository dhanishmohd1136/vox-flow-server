from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Request

from app.api.auth import AuthError, auth_error_response
from app.api.auth import router as auth_router
from app.api.categories import router as categories_router
from app.api.inventory import router as inventory_router
from app.api.products import router as products_router
from app.api.tenants import router as tenants_router
from app.core.clerk import ClerkVerifier
from app.core.config import Settings
from app.db.connection import database_is_ready, database_pool


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Set up Clerk and the database pool for the lifetime of the API.

    Args:
        app (FastAPI): Application that will share these resources.

    Yields:
        None: Control returns to FastAPI while requests are served.
    """
    settings = Settings()
    app.state.clerk_verifier = ClerkVerifier(settings)
    app.state.clerk_secret_key = settings.clerk_secret_key
    async with database_pool() as pool:
        app.state.database_pool = pool
        yield


app = FastAPI(title="VoxFlow AI", version="0.1.0", lifespan=lifespan)
app.add_exception_handler(AuthError, auth_error_response)
app.include_router(auth_router)
app.include_router(tenants_router)
app.include_router(categories_router)
app.include_router(products_router)
app.include_router(inventory_router)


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
