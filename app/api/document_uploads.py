import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Request
from pydantic import ValidationError
from python_multipart.multipart import parse_options_header
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

from app.api.auth import AuthError
from app.schemas.knowledge_documents import KnowledgeDocumentUploadFields

MULTIPART_OVERHEAD_BYTES = 16 * 1024
MAX_PART_HEADER_BYTES = 8 * 1024
MAX_FORM_FIELD_BYTES = 8 * 1024
UPLOAD_BODY_TIMEOUT_SECONDS = 30

# A manual body parser checks authorization before touching any multipart bytes.
# Describe that body explicitly because FastAPI does not build it from Form/File dependencies.
UPLOAD_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["file", "title"],
                    "properties": {
                        "file": {"type": "string", "format": "binary"},
                        "title": {"type": "string", "maxLength": 255, "minLength": 1},
                        "description": {"type": "string", "maxLength": 2000},
                    },
                },
            },
        },
    },
}


class DocumentMultipartParser(MultiPartParser):
    """Require a completed multipart stream with bounded total part headers.

    Attributes:
        finished: The parser saw the terminating multipart boundary.
        header_bytes: Combined part header bytes parsed from this request.
    """

    finished = False
    header_bytes = 0

    def on_header_field(self, data: bytes, start: int, end: int) -> None:
        """Count header name bytes before buffering them.

        Args:
            data: Incoming multipart chunk.
            start: Inclusive beginning of the header fragment.
            end: Exclusive end of the header fragment.
        """
        self.count_header_bytes(end - start)
        super().on_header_field(data, start, end)

    def on_header_value(self, data: bytes, start: int, end: int) -> None:
        """Count header value bytes before buffering them.

        Args:
            data: Incoming multipart chunk.
            start: Inclusive beginning of the value fragment.
            end: Exclusive end of the value fragment.
        """
        self.count_header_bytes(end - start)
        super().on_header_value(data, start, end)

    def count_header_bytes(self, size: int) -> None:
        """Bound bytes buffered in form field names and upload header values.

        Args:
            size: Bytes in the current part header fragment.

        Raises:
            MultiPartException: Total part headers exceed the server's limit.
        """
        self.header_bytes += size
        if self.header_bytes > MAX_PART_HEADER_BYTES:
            raise MultiPartException("Multipart headers are too large")

    def on_end(self) -> None:
        """Mark the multipart request complete when its closing delimiter is found."""
        self.finished = True


async def bounded_upload_stream(request: Request, max_bytes: int) -> AsyncIterator[bytes]:
    """Limit raw multipart bytes even if the request lacks a Content-Length header.

    Args:
        request: Request carrying the original and its upload metadata.
        max_bytes: Maximum total bytes for the original and form framing.

    Yields:
        Accepted chunks of the multipart body.

    Raises:
        AuthError: The request body exceeds the configured upload budget.
    """
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > max_bytes:
            raise AuthError(413, "DOCUMENT_TOO_LARGE", "Document exceeds the upload size limit")
        yield chunk


@asynccontextmanager
async def read_document_form(
    request: Request, file_limit: int,
) -> AsyncIterator[tuple[KnowledgeDocumentUploadFields, UploadFile]]:
    """Read one authorized upload with request, form and temporary storage limits.

    Args:
        request: Authenticated request with an unread multipart body.
        file_limit: Configured original file size limit, in bytes.

    Yields:
        Validated business metadata and the original file spooled by Starlette.

    Raises:
        AuthError: The body is unsupported, too large, timed out or malformed.
    """
    max_request_bytes = file_limit + MULTIPART_OVERHEAD_BYTES
    size_headers = request.headers.getlist("content-length")
    if size_headers:
        value = size_headers[0]
        if len(size_headers) != 1 or not value.isascii() or not value.isdecimal():
            raise AuthError(422, "INVALID_DOCUMENT_UPLOAD", "Invalid upload request size")
        if len(value) > 12 or int(value) > max_request_bytes:
            raise AuthError(413, "DOCUMENT_TOO_LARGE", "Document exceeds the upload size limit")

    type_headers = request.headers.getlist("content-type")
    if len(type_headers) != 1:
        raise AuthError(415, "UNSUPPORTED_DOCUMENT_TYPE", "A multipart upload is required")
    media_type, options = parse_options_header(type_headers[0])
    if media_type != b"multipart/form-data":
        raise AuthError(415, "UNSUPPORTED_DOCUMENT_TYPE", "A multipart upload is required")
    if options.get(b"charset", b"utf-8").lower() not in (b"utf-8", b"utf8"):
        raise AuthError(415, "UNSUPPORTED_DOCUMENT_TYPE", "Upload metadata must use UTF-8")
    boundary = options.get(b"boundary", b"")
    if (
        not 1 <= len(boundary) <= 70
        or any(byte < 32 or byte > 126 for byte in boundary)
        or boundary.endswith(b" ")
    ):
        raise AuthError(422, "INVALID_DOCUMENT_UPLOAD", "Invalid multipart upload boundary")

    parser = DocumentMultipartParser(
        request.headers,
        bounded_upload_stream(request, max_request_bytes),
        max_files=1,
        max_fields=2,
        max_part_size=MAX_FORM_FIELD_BYTES,
    )
    form: FormData | None = None
    try:
        try:
            async with asyncio.timeout(UPLOAD_BODY_TIMEOUT_SECONDS):
                form = await parser.parse()
            if not parser.finished:
                raise MultiPartException("Incomplete multipart body")
            values = dict(form.items())
            upload = values.pop("file", None)
            if len(form.multi_items()) != len(values) + 1 or not isinstance(upload, UploadFile):
                raise MultiPartException("One original file and distinct metadata fields are required")
            fields = KnowledgeDocumentUploadFields.model_validate(values)
        except (MultiPartException, ValidationError, ClientDisconnect):
            raise AuthError(422, "INVALID_DOCUMENT_UPLOAD", "Invalid multipart document upload") from None
        except TimeoutError:
            raise AuthError(408, "UPLOAD_TIMEOUT", "Document upload body timed out") from None

        yield fields, upload
    finally:
        if form is not None:
            await form.close()
