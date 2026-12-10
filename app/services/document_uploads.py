import asyncio
import codecs
import logging
import re
from dataclasses import dataclass
from hashlib import sha256
from json import dumps
from pathlib import PurePosixPath
from typing import BinaryIO
from unicodedata import category, normalize
from uuid import UUID, uuid4, uuid5
from zipfile import BadZipFile, ZipFile

from psycopg_pool import AsyncConnectionPool
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from app.db import knowledge_document_uploads
from app.schemas.knowledge_documents import (
    KnowledgeDocumentResponse,
    KnowledgeDocumentUploadFields,
)
from app.services.tigris import DocumentStorageUnavailable, TigrisDocumentStorage

LOGGER = logging.getLogger(__name__)
UPLOAD_NAMESPACE = UUID("1bf9d787-9313-4c8a-af97-4b74abf371b0")
READ_CHUNK_SIZE = 64 * 1024
DOCUMENT_MEDIA_TYPES = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".html": "text/html",
    ".txt": "text/plain",
}
OFFICE_MAIN_PARTS = {
    ".docx": "word/document.xml",
    ".pptx": "ppt/presentation.xml",
    ".xlsx": "xl/workbook.xml",
}
HTML_MARKUP = re.compile(
    r"<!doctype\s+html\b|<[a-z][a-z0-9-]{0,31}(?=[\s>/])",
    re.IGNORECASE,
)
UNSAFE_TEXT_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")


class InvalidDocumentFile(Exception):
    """The filename or actual file content is invalid."""


class UnsupportedDocumentType(Exception):
    """The extension or declared MIME type was outside the upload allowlist."""


class DocumentTooLarge(Exception):
    """The file or multipart request crossed its permitted size."""


@dataclass(frozen=True)
class ValidatedDocumentFile:
    """Hold original file metadata verified before storage.

    Attributes:
        filename: Normalized basename with an accepted extension.
        content_type: Canonical media type for the verified format.
        size: Actual file size measured from the original bytes.
        content_hash: SHA-256 hex digest of those original bytes.
    """

    filename: str
    content_type: str
    size: int
    content_hash: str


def validate_office_container(file: BinaryIO, extension: str) -> None:
    """Check the ZIP directory for the expected OOXML package layout.

    Args:
        file: Original OOXML file, positioned at the start.
        extension: Normalized Office extension from the upload allowlist.

    Raises:
        InvalidDocumentFile: The ZIP signature or expected entries are invalid.
    """
    if file.read(4) != b"PK\x03\x04":
        raise InvalidDocumentFile
    try:
        with ZipFile(file) as archive:
            names: set[str] = set()
            # Check directory entries only. No payload is opened or decompressed.
            for entry in archive.infolist():
                name = entry.orig_filename
                path = PurePosixPath(name)
                if (
                    name in names
                    or path.is_absolute()
                    or ".." in path.parts
                    or "\\" in name
                    or "\x00" in name
                    or entry.flag_bits & 1
                ):
                    raise InvalidDocumentFile
                names.add(name)
            required = {"[Content_Types].xml", OFFICE_MAIN_PARTS[extension]}
            if not required.issubset(names):
                raise InvalidDocumentFile
            if any(archive.getinfo(name).file_size == 0 for name in required):
                raise InvalidDocumentFile
    except (BadZipFile, NotImplementedError, UnicodeError, ValueError):
        raise InvalidDocumentFile from None


def validate_document_file(upload: UploadFile, limit: int) -> ValidatedDocumentFile:
    """Check filename, type, size and basic format without extracting content.

    Args:
        upload: Spooled file set apart by the multipart parser.
        limit: Configured maximum original file bytes.

    Returns:
        Verified file metadata. The original file is rewound for storage.

    Raises:
        InvalidDocumentFile: The basename, container signature or text is invalid.
        UnsupportedDocumentType: The extension or declared MIME type is invalid.
        DocumentTooLarge: The original is larger than the configured limit.
    """
    filename = normalize("NFC", upload.filename or "")
    if (
        not filename
        or len(filename.encode("utf-8")) > 255
        or filename != filename.strip()
        or filename.startswith(".")
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or any(category(character).startswith("C") for character in filename)
    ):
        raise InvalidDocumentFile
    extension = PurePosixPath(filename).suffix.lower()
    expected_type = DOCUMENT_MEDIA_TYPES.get(extension)
    content_type_headers = upload.headers.getlist("content-type")
    declared_type = (upload.content_type or "").split(";", 1)[0].strip().lower()
    if expected_type is None or declared_type != expected_type or len(content_type_headers) != 1:
        raise UnsupportedDocumentType

    if upload.size is not None and upload.size > limit:
        raise DocumentTooLarge

    file = upload.file
    file.seek(0)
    size = 0
    digest = sha256()
    has_text = False
    has_markup = False
    previous_text = ""
    decoder = None
    if extension in (".txt", ".html"):
        decoder = codecs.getincrementaldecoder("utf-8-sig")()
    while chunk := file.read(READ_CHUNK_SIZE):
        size += len(chunk)
        if size > limit:
            raise DocumentTooLarge
        digest.update(chunk)
        if decoder is not None:
            try:
                decoded = decoder.decode(chunk, final=False)
            except UnicodeError:
                raise InvalidDocumentFile from None
            if UNSAFE_TEXT_CONTROLS.search(decoded):
                raise InvalidDocumentFile
            has_text = has_text or bool(decoded.strip())
            if extension == ".html" and not has_markup:
                has_markup = HTML_MARKUP.search(previous_text + decoded) is not None
                previous_text = decoded[-64:]

    if size == 0:
        raise InvalidDocumentFile
    if decoder is not None:
        try:
            decoder.decode(b"", final=True)
        except UnicodeError:
            raise InvalidDocumentFile from None
        if not has_text or (extension == ".html" and not has_markup):
            raise InvalidDocumentFile

    file.seek(0)
    if extension == ".pdf":
        if not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]", file.read(10)):
            raise InvalidDocumentFile
        file.seek(max(0, size - 1024))
        if not file.read().rstrip(b"\x00\t\n\x0c\r ").endswith(b"%%EOF"):
            raise InvalidDocumentFile
    elif extension in OFFICE_MAIN_PARTS:
        validate_office_container(file, extension)

    file.seek(0)
    return ValidatedDocumentFile(filename, expected_type, size, digest.hexdigest())


def report_orphan(key: str, reason: str, version_id: str | None = None) -> None:
    """Record a possibly unreferenced original for operator reconciliation.

    Args:
        key: Generated key containing only the tenant, document and attempt UUIDs.
        reason: Stable reason for checking object and database state.
        version_id: Object version when the provider confirmed a versioned PUT.
    """
    LOGGER.error(
        "knowledge_document_possible_orphan reason=%s key=%s version_id=%s",
        reason, key, version_id,
    )


async def remove_unregistered_object(
    storage: TigrisDocumentStorage, key: str, version_id: str | None,
) -> None:
    """Compensate a confirmed PUT when its attempt did not register a row.

    Args:
        storage: Private object store for this upload.
        key: The current attempt's server-generated key.
        version_id: Exact version when the provider enabled versioning.
    """
    try:
        if version_id is None:
            await run_in_threadpool(storage.delete, key)
        else:
            await run_in_threadpool(storage.delete, key, version_id)
    except DocumentStorageUnavailable:
        report_orphan(key, "cleanup_failed", version_id)
    except asyncio.CancelledError:
        report_orphan(key, "cleanup_interrupted", version_id)
        raise


async def upload_document(
    pool: AsyncConnectionPool | None,
    storage: TigrisDocumentStorage,
    clerk_user_id: str,
    user_id: UUID,
    tenant_id: UUID,
    idempotency_key: UUID,
    fields: KnowledgeDocumentUploadFields,
    upload: UploadFile,
    file: ValidatedDocumentFile,
) -> tuple[str, KnowledgeDocumentResponse | None]:
    """Store one original and register its pending metadata under current authorization.

    Args:
        pool: Restricted backend database pool.
        storage: Tigris adapter.
        clerk_user_id: Subject from the verified Clerk session.
        user_id: Active internal account resolved by the API.
        tenant_id: Workspace verified for document management.
        idempotency_key: Client retry UUID scoped to the actor and workspace.
        fields: Validated title and description from the multipart request.
        upload: Spooled original positioned at its start.
        file: Verified metadata for that original.

    Returns:
        A transaction outcome and the projected document when committed.

    Raises:
        DocumentStorageUnavailable: The private store could not complete its PUT.
        DocumentRegistrationUnavailable: The write rolled back or could not start.
        DocumentRegistrationUncertain: The write may have committed.
    """
    document_id = uuid5(UPLOAD_NAMESPACE, f"{tenant_id}:{user_id}:{idempotency_key}")
    object_key = f"tenants/{tenant_id}/knowledge/documents/{document_id}/{uuid4()}"
    registration_fields = {
        "title": fields.title,
        "description": fields.description,
        "file_name": file.filename,
        "file_type": file.content_type,
        "file_size": file.size,
        "content_hash": file.content_hash,
    }
    fingerprint = dumps(registration_fields, sort_keys=True, separators=(",", ":")).encode()
    registration_fields["request_fingerprint"] = sha256(fingerprint).hexdigest()
    registration_fields["storage_key"] = object_key

    try:
        version_id = await run_in_threadpool(storage.put, object_key, upload.file, file.content_type, file.size)
    except DocumentStorageUnavailable as error:
        if error.uncertain:
            report_orphan(object_key, "storage_write_unconfirmed")
        raise
    except asyncio.CancelledError:
        report_orphan(object_key, "storage_write_interrupted")
        raise

    try:
        outcome, document = await knowledge_document_uploads.register_document(
            pool, clerk_user_id, tenant_id, document_id, registration_fields,
        )
    except knowledge_document_uploads.DocumentRegistrationUnavailable:
        await remove_unregistered_object(storage, object_key, version_id)
        raise
    except (knowledge_document_uploads.DocumentRegistrationUncertain, asyncio.CancelledError):
        # An unconfirmed commit can reference this object. Reconcile before deleting.
        report_orphan(object_key, "database_commit_unconfirmed", version_id)
        raise

    if outcome in ("replayed", "conflict", "inactive_user", "tenant_missing", "role_denied"):
        await remove_unregistered_object(storage, object_key, version_id)
    elif outcome != "created" or document is None:
        # An unexpected database result gives no proof that deletion is safe.
        report_orphan(object_key, "unexpected_registration_outcome", version_id)
        raise knowledge_document_uploads.DocumentRegistrationUncertain
    return outcome, document
