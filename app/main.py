from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Request

from app.api.auth import AuthError, auth_error_response
from app.api.auth import router as auth_router
from app.core.clerk import ClerkVerifier
from app.core.config import Settings
from app.db.connection import database_is_ready, database_pool


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = Settings()
    app.state.clerk_verifier = ClerkVerifier(settings)
    app.state.clerk_secret_key = settings.clerk_secret_key
    async with database_pool() as pool:
        app.state.database_pool = pool
        yield


app = FastAPI(title="VoxFlow AI", version="0.1.0", lifespan=lifespan)
app.add_exception_handler(AuthError, auth_error_response)
app.include_router(auth_router)


@app.get("/health", tags=["health"])
async def health() -> dict[str, Literal["healthy"]]:
    return {"status": "healthy"}


@app.get(
    "/health/db",
    tags=["health"],
    responses={503: {"description": "Database unavailable"}},
)
async def database_health(
    request: Request,
) -> dict[str, Literal["healthy", "connected"]]:
    if not await database_is_ready(request.app.state.database_pool):
        raise HTTPException(status_code=503, detail="Database unavailable")

    return {"status": "healthy", "database": "connected"}
