import asyncio
from hashlib import sha256
from io import BytesIO
from uuid import UUID, uuid4
from zipfile import ZipFile, ZipInfo

import pytest
from psycopg import sql

from app.main import app
from tests.integration.test_categories import category_scenario as category_fixture
from tests.integration.test_knowledge_documents import (
    DOCUMENT_FIELDS,
    assert_private_response,
    document_path,
)

pytestmark = [pytest.mark.integration, pytest.mark.security]
category_scenario = category_fixture
FILE = ("handbook.txt", b"Synthetic warranty terms.", "text/plain")
OOXML_MIME = "application/vnd.openxmlformats-officedocument."
PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n0\n%%EOF\n"


class RecordingStorage:
    """Simulate private conditional storage and record attempted operations."""

    def __init__(self):
        """Initialize a clean bucket and optional operation failures."""
        self.objects = {}
        self.put_keys = []
        self.delete_keys = []
        self.put_error = None
        self.delete_error = None

    def put(self, key, file, content_type, size):
        """Write one synthetic file and reject accidental overwrites."""
        self.put_keys.append(key)
        if self.put_error:
            raise self.put_error
        assert key not in self.objects
        content = file.read()
        assert size == len(content)
        self.objects[key] = (content, content_type)

    def delete(self, key):
        """Delete one previously written synthetic key."""
        self.delete_keys.append(key)
        if self.delete_error:
            raise self.delete_error
        assert key in self.objects
        del self.objects[key]


@pytest.fixture
def storage(category_scenario, monkeypatch):
    """Install the fake after the FastAPI lifespan initializes app state."""
    fake = RecordingStorage()
    monkeypatch.setattr(app.state, "document_storage", fake)
    return fake


def upload_path(tenant_id):
    """Return the multipart registration endpoint for a workspace."""
    return f"{document_path(tenant_id)}/registrations"


async def upload(scenario, role="owner", *, file=FILE, key=None, fields=None):
    """Submit a synthetic registration using the fixture API client."""
    return await scenario.client.post(
        upload_path(scenario.tenants[role]),
        headers={"Idempotency-Key": str(key or uuid4())},
        data={"title": "Synthetic handbook", "description": "Private fixture"} if fields is None else fields,
        files={"file": file},
    )


def office_package(main_part, *, extract_version=20):
    """Build a synthetic ZIP with the format's expected package markers."""
    output = BytesIO()
    with ZipFile(output, "w") as package:
        package.writestr("[Content_Types].xml", "<Types/>")
        package.writestr("_rels/.rels", "<Relationships/>")
        entry = ZipInfo(main_part)
        entry.extract_version = extract_version
        package.writestr(entry, "<fixture/>")
    return output.getvalue()


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_upload_requires_authentication_before_multipart_validation(client, headers):
    """Require a verified bearer identity even when multipart is invalid."""
    response = client.post(upload_path(uuid4()), headers=headers, content=b"invalid")
    assert_private_response(response, 401)
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "role,filename,content_type,contents",
    [
        ("owner", "policy.pdf", "application/pdf", PDF),
        ("owner", "policy.docx", OOXML_MIME + "wordprocessingml.document", office_package("word/document.xml")),
        ("owner", "policy.pptx", OOXML_MIME + "presentationml.presentation", office_package("ppt/presentation.xml")),
        ("owner", "policy.xlsx", OOXML_MIME + "spreadsheetml.sheet", office_package("xl/workbook.xml")),
        ("owner", "policy.html", "text/html", b"<!doctype html><html><p>Warranty</p></html>"),
        ("admin", FILE[0], FILE[2], FILE[1]),
    ],
)
async def test_upload_registers_private_original(category_scenario, storage, role, filename, content_type, contents):
    """Verify every format through HTTP, restricted SQL, fake storage and audit."""
    scenario = category_scenario
    tenant_id = scenario.tenants[role]
    response = await upload(scenario, role, file=(filename, contents, content_type))
    assert_private_response(response, 201)
    item = response.json()
    assert set(item) == DOCUMENT_FIELDS
    assert item["status"] == "pending" and item["is_active"] is True and item["processed_at"] is None
    assert (item["file_name"], item["file_type"], item["file_size"]) == (filename, content_type, len(contents))
    document_id = UUID(item["id"])
    result = await scenario.admin.execute(
        """
        SELECT tenant_id, uploaded_by, storage_key, content_hash, source_url
        FROM public.knowledge_documents WHERE id = %s
        """,
        (document_id,),
    )
    tenant, uploader, storage_key, digest, source_url = await result.fetchone()
    assert tenant == tenant_id and uploader == scenario.user
    assert digest == sha256(contents).hexdigest() and source_url is None
    assert str(tenant_id) in storage_key.split("/") and filename not in storage_key
    assert storage_key not in response.text and digest not in response.text
    assert storage.objects == {storage_key: (contents, content_type)}
    assert storage.delete_keys == []
    audit = await scenario.admin.execute(
        "SELECT action, actor_user_id, metadata FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s",
        (tenant_id, document_id),
    )
    [(action, actor, metadata)] = await audit.fetchall()
    assert action == "knowledge_document.register" and actor == scenario.user
    assert filename not in str(metadata) and storage_key not in str(metadata) and digest not in str(metadata)
    assert (await scenario.client.get(f"{document_path(tenant_id)}/{document_id}")).json() == item
    listing = await scenario.client.get(document_path(tenant_id), params={"status": "pending"})
    assert listing.json()["items"] == [item]
    other_role = "admin" if role == "owner" else "owner"
    denied = await scenario.client.get(f"{document_path(scenario.tenants[other_role])}/{document_id}")
    assert_private_response(denied, 404)


async def test_upload_rejects_denied_accounts_and_workspaces(category_scenario, storage):
    """Reject staff, revoked, inactive and unrelated workspace access before storage."""
    scenario = category_scenario
    for role, expected in (("staff", 403), ("revoked", 404), ("inactive", 404), ("foreign", 404)):
        assert_private_response(await upload(scenario, role), expected)
    await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.user,))
    assert_private_response(await upload(scenario), 403)
    assert storage.put_keys == [] and storage.delete_keys == []


@pytest.mark.parametrize(
    "file,expected",
    [
        (("invalid.exe", b"synthetic unsupported format", "application/octet-stream"), 415),
        (("invalid.txt", b"text", "application/pdf"), 415),
        (("invalid.pdf", b"Not a PDF", "application/pdf"), 422),
        (("invalid.pdf", b"%PDF-1.4\ntruncated", "application/pdf"), 422),
        (("invalid.docx", office_package("xl/workbook.xml"), OOXML_MIME + "wordprocessingml.document"), 422),
        (
            (
                "unsupported.docx",
                office_package("word/document.xml", extract_version=255),
                OOXML_MIME + "wordprocessingml.document",
            ),
            422,
        ),
        (("invalid.html", b"plain words", "text/html"), 422),
        (("invalid.txt", b"\x00\xff", "text/plain"), 422),
        (("empty.txt", b"", "text/plain"), 422),
        (("../private.txt", b"Fixture text", "text/plain"), 422),
    ],
)
async def test_upload_validates_format_and_basename(category_scenario, storage, file, expected):
    """Reject invalid files without committing storage, documents or audit."""
    response = await upload(category_scenario, file=file)
    assert_private_response(response, expected)
    assert file[0] not in response.text
    assert storage.put_keys == []


async def test_upload_rejects_spoofed_fields_and_oversized_stream(category_scenario, storage, monkeypatch):
    """Enforce actual byte limits and deny unknown upload metadata."""
    scenario = category_scenario
    forged = await upload(scenario, fields={"title": "Fixture", "storage_key": "private/not-authorized"})
    assert_private_response(forged, 422)
    assert "private/not-authorized" not in forged.text
    monkeypatch.setattr(app.state, "document_upload_max_bytes", 32)
    oversized = await upload(scenario, file=("large.txt", b"a" * 33, "text/plain"))
    assert_private_response(oversized, 413)

    async def multipart_stream():
        """Stream a multipart request exceeding the file limit with no length header."""
        yield b'--fixture\r\nContent-Disposition: form-data; name="title"\r\n\r\nFixture\r\n'
        yield b'--fixture\r\nContent-Disposition: form-data; name="file"; filename="fixture.txt"\r\n'
        yield b'Content-Type: text/plain\r\n\r\n'
        for _ in range(16):
            yield b"x" * 8192
        yield b'\r\n--fixture--\r\n'

    response = await scenario.client.post(
        upload_path(scenario.tenants["owner"]),
        headers={"Content-Type": "multipart/form-data; boundary=fixture", "Idempotency-Key": str(uuid4())},
        content=multipart_stream(),
    )
    assert_private_response(response, 413)
    assert storage.put_keys == []


@pytest.mark.parametrize("request_count", [2, 8])
async def test_concurrent_upload_replays_and_rejects_changed_payload(category_scenario, storage, request_count):
    """Commit one document and audit event for simultaneous identical requests."""
    scenario = category_scenario
    key = uuid4()
    responses = await asyncio.gather(*(upload(scenario, key=key) for _ in range(request_count)))
    assert sorted(response.status_code for response in responses) == [200] * (request_count - 1) + [201], [
        response.text for response in responses
    ]
    document = responses[0].json()
    assert all(response.json() == document for response in responses)
    document_id = UUID(document["id"])
    changed = await upload(scenario, key=key, file=(FILE[0], b"Different version", FILE[2]))
    assert_private_response(changed, 409)
    assert len(storage.objects) == 1
    assert set(storage.put_keys) == set(storage.objects) | set(storage.delete_keys)
    assert set(storage.objects).isdisjoint(storage.delete_keys)
    result = await scenario.admin.execute(
        "SELECT count(*) FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s",
        (scenario.tenants["owner"], document_id),
    )
    assert await result.fetchone() == (1,)
    other = await upload(scenario, "admin", key=key)
    assert_private_response(other, 201)
    assert other.json()["id"] != str(document_id)


async def test_failed_audit_rolls_back_document_and_deletes_original(category_scenario, storage):
    """Verify actual audit failure rolls back registration and triggers cleanup."""
    scenario = category_scenario
    constraint = sql.Identifier(f"test_upload_audit_{scenario.user.hex}")
    await scenario.admin.execute(
        sql.SQL("ALTER TABLE public.audit_logs ADD CONSTRAINT {} CHECK (actor_user_id <> {}) NOT VALID").format(
            constraint, sql.Literal(scenario.user),
        ),
    )
    try:
        failed = await upload(scenario)
        assert_private_response(failed, 503)
        assert failed.json()["code"] == "SERVICE_UNAVAILABLE"
        assert "constraint" not in failed.text.lower()
    finally:
        await scenario.admin.execute(sql.SQL("ALTER TABLE public.audit_logs DROP CONSTRAINT {}").format(constraint))

    assert len(storage.put_keys) == 1 and storage.put_keys == storage.delete_keys
    assert storage.objects == {}
    result = await scenario.admin.execute(
        """
        SELECT
          (SELECT count(*) FROM public.knowledge_documents WHERE tenant_id = %s),
          (SELECT count(*) FROM public.audit_logs WHERE tenant_id = %s)
        """,
        (scenario.tenants["owner"], scenario.tenants["owner"]),
    )
    assert await result.fetchone() == (0, 0)


async def test_failed_storage_put_never_registers_document(category_scenario, storage):
    """Preserve database state and redact provider errors when storage rejects a write."""
    from app.services.tigris import DocumentStorageUnavailable

    scenario = category_scenario
    storage.put_error = DocumentStorageUnavailable()
    response = await upload(scenario)
    assert_private_response(response, 503)
    assert "private-provider-detail" not in response.text
    assert len(storage.put_keys) == 1 and storage.delete_keys == []
    result = await scenario.admin.execute(
        "SELECT count(*) FROM public.knowledge_documents WHERE tenant_id = %s",
        (scenario.tenants["owner"],),
    )
    assert await result.fetchone() == (0,)


@pytest.mark.parametrize("uncertain", [False, True])
async def test_unresolved_storage_is_reported_for_reconciliation(category_scenario, storage, caplog, uncertain):
    """Retain ambiguous or unremovable objects and emit an operational report."""
    from app.db import knowledge_document_uploads
    from app.services.tigris import DocumentStorageUnavailable

    async def fail_registration(*args, **kwargs):
        """Simulate a known rollback or indeterminate database commit."""
        if uncertain:
            raise knowledge_document_uploads.DocumentRegistrationUncertain
        raise knowledge_document_uploads.DocumentRegistrationUnavailable

    storage.delete_error = DocumentStorageUnavailable()
    # Patch the name at its source. The service delegates registration through this module.
    with pytest.MonkeyPatch.context() as patches:
        patches.setattr(knowledge_document_uploads, "register_document", fail_registration)
        response = await upload(category_scenario)

    assert_private_response(response, 503)
    assert len(storage.put_keys) == 1
    key = storage.put_keys[0]
    assert key in storage.objects and key not in response.text
    assert storage.delete_keys == ([] if uncertain else [key])
    assert any(
        ("orphan" in record.getMessage().lower() or "orphan" in record.name)
        and (key in record.getMessage() or key in vars(record).values())
        for record in caplog.records
    )


async def test_upload_runtime_permissions(category_scenario):
    """Verify only the restricted runtime can invoke the least-privilege registrar."""
    pool = app.state.database_pool
    async with pool.connection() as connection:
        result = await connection.execute(
            """
            SELECT current_user, p.prosecdef,
                has_function_privilege(current_user, p.oid, 'EXECUTE'),
                has_function_privilege('anon', p.oid, 'EXECUTE'),
                has_function_privilege('authenticated', p.oid, 'EXECUTE'),
                has_function_privilege('service_role', p.oid, 'EXECUTE'),
                has_function_privilege('voxflow_app', p.oid, 'EXECUTE'),
                pg_has_role(current_user, p.proowner, 'SET'),
                has_any_column_privilege(current_user, 'public.knowledge_documents', 'SELECT, INSERT, UPDATE'),
                has_column_privilege(p.proowner, 'public.knowledge_documents', 'storage_key', 'SELECT'),
                has_any_column_privilege(p.proowner, 'public.knowledge_chunks', 'SELECT, INSERT, UPDATE'),
                r.rolcanlogin,
                r.rolbypassrls
            FROM pg_proc AS p JOIN pg_roles AS r ON r.oid = p.proowner
            WHERE p.oid = 'app_authorization.register_knowledge_document(text,uuid,uuid,jsonb)'::regprocedure
            """,
        )
        assert await result.fetchone() == (
            "voxflow_backend", True, True, False, False, False, False, False, False, False, False, False, False,
        )


def test_upload_openapi_documents_multipart_and_authentication():
    """Check the public schema describes authenticated file uploads and stable responses."""
    schema = app.openapi()
    path = "/api/v1/tenants/{tenant_id}/knowledge/documents/registrations"
    operation = schema["paths"][path]["post"]
    assert operation["security"] == [{"HTTPBearer": []}]
    assert "multipart/form-data" in operation["requestBody"]["content"]
    assert {"200", "201", "401", "403", "404", "409", "413", "415", "422", "503"} <= set(operation["responses"])
    assert any(
        parameter["name"].lower() == "idempotency-key" and parameter["required"]
        for parameter in operation["parameters"]
    )


async def test_replay_preserves_later_metadata_edits(category_scenario, storage):
    """Identify the original upload after a separate management edit."""
    scenario = category_scenario
    key = uuid4()
    initial = await upload(scenario, key=key)
    assert_private_response(initial, 201)
    document_id = initial.json()["id"]
    detail = f"{document_path(scenario.tenants['owner'])}/{document_id}"
    updated = await scenario.client.patch(detail, json={"title": "Edited fixture", "is_active": False})
    assert_private_response(updated, 200)
    replay = await upload(scenario, key=key)
    assert_private_response(replay, 200)
    assert replay.json()["id"] == document_id
    assert (await scenario.client.get(detail)).json() == updated.json()
    assert len(storage.objects) == 1


async def test_upload_requires_valid_idempotency_key(category_scenario, storage):
    """Reject omitted and malformed replay keys before touching storage."""
    scenario = category_scenario
    for headers in ({}, {"Idempotency-Key": "private-invalid-key"}):
        response = await scenario.client.post(
            upload_path(scenario.tenants["owner"]), data={"title": "Fixture"}, files={"file": FILE}, headers=headers,
        )
        assert_private_response(response, 422)
        assert "private-invalid-key" not in response.text
    assert storage.put_keys == []


async def test_upload_rechecks_membership_before_registration(category_scenario, storage, monkeypatch):
    """Revoke upload permission after storage succeeds and verify compensation."""
    from app.db import knowledge_document_uploads

    scenario = category_scenario
    original_register = knowledge_document_uploads.register_document

    async def demote_before_register(*args, **kwargs):
        """Commit role demotion while the API's initial check is already complete."""
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
            (scenario.tenants["owner"], scenario.user),
        )
        return await original_register(*args, **kwargs)

    monkeypatch.setattr(knowledge_document_uploads, "register_document", demote_before_register)
    response = await upload(scenario)
    assert_private_response(response, 403)
    assert len(storage.put_keys) == 1 and storage.put_keys == storage.delete_keys
    assert storage.objects == {}


async def test_upload_reports_unknown_storage_write(category_scenario, storage, caplog):
    """Log an uncertain PUT for reconciliation without a speculative delete or insert."""
    from app.services.tigris import DocumentStorageUnavailable

    scenario = category_scenario
    storage.put_error = DocumentStorageUnavailable(uncertain=True)
    response = await upload(scenario)
    assert_private_response(response, 503)
    assert len(storage.put_keys) == 1 and storage.delete_keys == []
    assert storage.put_keys[0] in caplog.text and "storage_write_unconfirmed" in caplog.text
    assert storage.put_keys[0] not in response.text
    result = await scenario.admin.execute(
        "SELECT count(*) FROM public.knowledge_documents WHERE tenant_id = %s",
        (scenario.tenants["owner"],),
    )
    assert await result.fetchone() == (0,)


async def test_malformed_multipart_syntax_is_redacted(category_scenario, storage):
    """Map low-level multipart syntax errors to a redacted validation response."""
    scenario = category_scenario
    response = await scenario.client.post(
        upload_path(scenario.tenants["owner"]),
        headers={"Content-Type": "multipart/form-data; boundary=fixture", "Idempotency-Key": str(uuid4())},
        content=b"--fixture\r\nBroken Header\r\n\r\nsecret fixture bytes\r\n--fixture--\r\n",
    )
    assert_private_response(response, 422)
    assert "secret fixture bytes" not in response.text
    assert storage.put_keys == []


async def test_upload_rejects_unsupported_multipart_charset(category_scenario, storage):
    """Reject an unsupported multipart charset before parsing or storing the body."""
    response = await category_scenario.client.post(
        upload_path(category_scenario.tenants["owner"]),
        headers={
            "Content-Type": "multipart/form-data; boundary=fixture; charset=UTF-16",
            "Idempotency-Key": str(uuid4()),
        },
        content=b"unparsed multipart bytes",
    )
    assert_private_response(response, 415)
    assert response.json()["code"] == "UNSUPPORTED_DOCUMENT_TYPE"
    assert storage.put_keys == []
