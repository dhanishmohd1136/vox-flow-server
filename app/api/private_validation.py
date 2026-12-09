from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute


class PrivateValidationRoute(APIRoute):
    """Keep validation failures private without echoing submitted values."""

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        """Wrap FastAPI's handler and preserve field locations in validation errors."""
        handle_request = super().get_route_handler()

        async def handle_private_request(request: Request) -> Response:
            """Return the normal response or a redacted 422 for an invalid request."""
            try:
                return await handle_request(request)
            except RequestValidationError as error:
                details = [
                    {"loc": item["loc"], "msg": item["msg"], "type": item["type"]}
                    for item in error.errors()
                ]
                return JSONResponse({"detail": details}, status_code=422, headers={"Cache-Control": "no-store"})

        return handle_private_request
