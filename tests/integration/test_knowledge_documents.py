import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from psycopg import sql
from psycopg.errors import InsufficientPrivilege, InvalidParameterValue
from psycopg.types.json import Jsonb

from app.db.connection import staff_transaction
from app.main import app
from tests.integration.test_categories import category_scenario  # noqa: F401

pytestmark = [pytest.mark.integration, pytest.mark.security]

DOCUMENT_FIELDS = {
    "id", "title", "description", "source_type", "file_name", "file_type", "file_size",
    "status", "is_active", "processed_at", "created_at", "updated_at",
}
CREATED = datetime(2026, 1, 1, tzinfo=UTC)
PRIVATE_MARKER = "synthetic-private-document"


def document_path(tenant_id):
    """Return the document collection path for the given workspace UUID."""
    return f"/api/v1/tenants/{tenant_id}/knowledge/documents"


async def seed_document(
    scenario, role="owner", *, title="Fixture handbook", file_name="handbook.pdf", status="completed",
    is_active=True, created_at=CREATED,
):
    """Insert a synthetic document with processing fields that must remain private."""
    document_id = uuid4()
    tenant_id = scenario.tenants[role]
    await scenario.admin.execute(
        """
        INSERT INTO public.knowledge_documents (
            id, tenant_id, title, description, file_name, file_type, file_size, storage_key,
            source_url, content_hash, status, error_message, metadata, is_active, created_at, processed_at
        )
        VALUES (%s, %s, %s, 'Original description', %s, 'application/pdf', 20, %s,
            %s, %s, %s, %s, jsonb_build_object('private', %s::text), %s, %s, %s)
        """,
        (
            document_id, tenant_id, title, file_name, f"{PRIVATE_MARKER}/{document_id}",
            f"https://example.invalid/{PRIVATE_MARKER}", uuid4().hex * 2, status,
            PRIVATE_MARKER, PRIVATE_MARKER, is_active, created_at, CREATED if status == "completed" else None,
        ),
    )
    return document_id, f"{document_path(tenant_id)}/{document_id}"


def assert_private_response(response, status):
    """Check expected status, no-store caching and omission of fixture secrets."""
    assert response.status_code == status, response.text
    assert response.headers["cache-control"] == "no-store"
    assert PRIVATE_MARKER not in response.text


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_knowledge_routes_require_clerk(client, headers):
    """Reject unauthenticated collection, detail, and metadata requests."""
    collection = document_path(uuid4())
    detail = f"{collection}/{uuid4()}"
    for method, path, options in (
        ("GET", collection, {}), ("GET", detail, {}), ("PATCH", detail, {"json": {"title": "Denied"}}),
    ):
        response = client.request(method, path, headers=headers, **options)
        assert_private_response(response, 401)
        assert response.headers["www-authenticate"] == "Bearer"


async def test_knowledge_document_authorization_and_projection(category_scenario):  # noqa: F811
    """Enforce owner/admin scope for every operation, including existing foreign IDs."""
    scenario = category_scenario
    owner_id, owner_detail = await seed_document(scenario)
    admin_id, admin_detail = await seed_document(scenario, "admin")
    for role, expected_status in (
        ("owner", 200), ("admin", 200), ("staff", 403), ("inactive", 404), ("revoked", 404), ("foreign", 404),
    ):
        document_id, detail = await seed_document(scenario, role)
        headers = {"X-Role": "owner", "X-Workspace-Id": str(scenario.tenants["owner"])}
        listing = await scenario.client.get(document_path(scenario.tenants[role]), headers=headers)
        response = await scenario.client.get(detail, headers=headers)
        assert_private_response(listing, expected_status)
        assert_private_response(response, expected_status)
        if expected_status == 200:
            item = next(item for item in listing.json()["items"] if item["id"] == str(document_id))
            assert set(item) == set(response.json()) == DOCUMENT_FIELDS
        else:
            denied = await scenario.client.patch(detail, headers=headers, json={"title": "Denied"})
            assert_private_response(denied, expected_status)

    for tenant_role, foreign_id in (("owner", admin_id), ("admin", owner_id)):
        foreign_detail = f"{document_path(scenario.tenants[tenant_role])}/{foreign_id}"
        missing_detail = f"{document_path(scenario.tenants[tenant_role])}/{uuid4()}"
        for method, options in (("GET", {}), ("PATCH", {"json": {"title": "Denied"}})):
            denied = await scenario.client.request(method, foreign_detail, **options)
            missing = await scenario.client.request(method, missing_detail, **options)
            assert_private_response(denied, 404)
            assert denied.json()["code"] == missing.json()["code"] == "NOT_FOUND"

    assert_private_response(await scenario.client.patch(admin_detail, json={"title": "Admin title"}), 200)
    assert (await scenario.client.delete(owner_detail)).status_code == 405
    assert (await scenario.client.post(document_path(scenario.tenants["owner"]), json={})).status_code == 405
    await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.user,))
    assert_private_response(await scenario.client.get(owner_detail), 403)
    assert_private_response(await scenario.client.patch(owner_detail, json={"title": "Denied"}), 403)


async def test_knowledge_list_filters_and_cursor_scope(category_scenario):  # noqa: F811
    """Verify literal search, descending keyset ordering, and cursor scoping."""
    scenario = category_scenario
    collection = document_path(scenario.tenants["owner"])
    percent, _ = await seed_document(scenario, title="Discount 100% policy")
    underscore, _ = await seed_document(scenario, file_name="special_file.pdf")
    pending, _ = await seed_document(scenario, status="pending", created_at=CREATED + timedelta(seconds=1))
    await seed_document(scenario, "admin", title="Matching 100% other workspace")
    await seed_document(scenario, status="processing", is_active=False)
    await seed_document(scenario, status="failed", is_active=False)

    for params, expected_id in (({"q": "%"}, percent), ({"q": "_FILE"}, underscore), ({"status": "pending"}, pending)):
        response = await scenario.client.get(collection, params=params)
        assert_private_response(response, 200)
        assert [row["id"] for row in response.json()["items"]] == [str(expected_id)]

    inactive = await scenario.client.get(collection, params={"is_active": "false"})
    assert_private_response(inactive, 200)
    assert {row["status"] for row in inactive.json()["items"]} == {"processing", "failed"}

    params = {"status": "completed", "is_active": "true", "limit": "1"}
    first = await scenario.client.get(collection, params=params)
    assert_private_response(first, 200)
    cursor = first.json()["next_cursor"]
    assert cursor
    second = await scenario.client.get(collection, params={**params, "cursor": cursor})
    assert_private_response(second, 200)
    assert second.json()["next_cursor"] is None
    items = first.json()["items"] + second.json()["items"]
    assert [row["id"] for row in items] == sorted((str(percent), str(underscore)), reverse=True)

    for path, changed in (
        (collection, {"status": "pending"}),
        (collection, {"is_active": "false"}),
        (collection, {"q": "new filter"}),
        (document_path(scenario.tenants["admin"]), {}),
        (collection, {"cursor": "bad cursor"}),
    ):
        response = await scenario.client.get(path, params={**params, "cursor": cursor, **changed})
        assert_private_response(response, 400)
        assert response.json()["code"] == "INVALID_CURSOR"
    for query in ({"limit": 0}, {"limit": 101}, {"status": "ready"}, {"q": "a" * 256}):
        assert_private_response(await scenario.client.get(collection, params=query), 422)


async def test_knowledge_patch_validation_and_lifecycle(category_scenario):  # noqa: F811
    """Allow approved metadata while preserving ingest state and private fields."""
    scenario = category_scenario
    document_id, detail = await seed_document(scenario)
    for invalid in (
        {}, {"title": "   "}, {"title": None}, {"title": "a" * 256}, {"title": "Title\nline"},
        {"description": "a" * 2001}, {"description": "a\0b"}, {"is_active": "false"}, {"is_active": None},
        {"status": "pending"}, {"processed_at": None}, {"storage_key": PRIVATE_MARKER},
        {"metadata": {}}, {"source_url": "https://example.invalid"}, {"embedding": []},
        {"file_name": "custom.pdf"}, {"tenant_id": str(scenario.tenants["admin"])},
    ):
        assert_private_response(await scenario.client.patch(detail, json=invalid), 422)

    updated = await scenario.client.patch(
        detail, json={"title": "  Updated fixture title  ", "description": None, "is_active": False},
    )
    assert_private_response(updated, 200)
    saved = updated.json()
    assert set(saved) == DOCUMENT_FIELDS
    assert saved["title"] == "Updated fixture title"
    assert saved["description"] is None and saved["is_active"] is False
    assert saved["status"] == "completed" and saved["processed_at"] and saved["file_name"] == "handbook.pdf"

    reactivated = await scenario.client.patch(detail, json={"is_active": True})
    assert_private_response(reactivated, 200)
    assert reactivated.json()["is_active"] is True
    assert reactivated.json()["status"] == "completed" and reactivated.json()["processed_at"] == saved["processed_at"]
    cursor = await scenario.admin.execute(
        """
        SELECT action, resource_type, actor_user_id, metadata
        FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s
        """,
        (scenario.tenants["owner"], document_id),
    )
    audit = await cursor.fetchall()
    assert len(audit) == 2
    for action, resource_type, actor, metadata in audit:
        assert (action, resource_type, actor) == ("knowledge_document.update", "knowledge_document", scenario.user)
        assert "Updated fixture title" not in str(metadata) and PRIVATE_MARKER not in str(metadata)
    assert {"title": True, "description": True, "is_active": False} in [row[3] for row in audit]
    assert {"is_active": True} in [row[3] for row in audit]


async def test_knowledge_audit_failure_rolls_back_edit(category_scenario):  # noqa: F811
    """Induce an audit rejection for this fixture and verify no edit commits."""
    scenario = category_scenario
    document_id, detail = await seed_document(scenario, status="processing")
    constraint = sql.Identifier(f"test_knowledge_audit_{scenario.user.hex}")
    await scenario.admin.execute(
        sql.SQL("ALTER TABLE public.audit_logs ADD CONSTRAINT {} CHECK (actor_user_id <> {}) NOT VALID").format(
            constraint, sql.Literal(scenario.user),
        ),
    )
    try:
        response = await scenario.client.patch(detail, json={"title": "Should roll back", "is_active": False})
        assert_private_response(response, 503)
        assert response.json()["code"] == "SERVICE_UNAVAILABLE"
        assert "constraint" not in response.text.lower()
    finally:
        await scenario.admin.execute(sql.SQL("ALTER TABLE public.audit_logs DROP CONSTRAINT {}").format(constraint))

    document = (await scenario.client.get(detail)).json()
    assert (document["title"], document["is_active"], document["status"]) == ("Fixture handbook", True, "processing")
    cursor = await scenario.admin.execute(
        "SELECT count(*) FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s",
        (scenario.tenants["owner"], document_id),
    )
    assert await cursor.fetchone() == (0,)


async def test_knowledge_write_rechecks_membership_after_a_concurrent_demotion(category_scenario):  # noqa: F811
    """Deny a pending write when the actor's membership demotion wins the lock."""
    scenario = category_scenario
    document_id, detail = await seed_document(scenario)
    tenant_id = scenario.tenants["owner"]
    async with scenario.admin.transaction():
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
            (tenant_id, scenario.user),
        )
        pending = asyncio.create_task(scenario.client.patch(detail, json={"title": "Denied after demotion"}))
        await asyncio.sleep(0.1)
        assert not pending.done()
    assert_private_response(await pending, 403)
    result = await scenario.admin.execute(
        """
        SELECT d.title, (SELECT count(*) FROM public.audit_logs a WHERE a.resource_id = d.id)
        FROM public.knowledge_documents d WHERE d.tenant_id = %s AND d.id = %s
        """,
        (tenant_id, document_id),
    )
    assert await result.fetchone() == ("Fixture handbook", 0)


async def test_knowledge_runtime_permissions(category_scenario):  # noqa: F811
    """Verify restricted login, safe column grants, and invoker-only authorization."""
    scenario = category_scenario
    document_id, _ = await seed_document(scenario)
    tenant_id = scenario.tenants["owner"]
    pool = app.state.database_pool
    async with pool.connection() as connection:
        cursor = await connection.execute(
            """
            SELECT current_user,
                has_any_column_privilege(current_user, 'public.knowledge_documents', 'SELECT, INSERT, UPDATE'),
                has_table_privilege(current_user, 'public.knowledge_documents', 'DELETE'),
                has_function_privilege(current_user, p.oid, 'EXECUTE'),
                has_function_privilege('anon', p.oid, 'EXECUTE'),
                has_function_privilege('authenticated', p.oid, 'EXECUTE'),
                has_function_privilege('voxflow_app', p.oid, 'EXECUTE'),
                pg_has_role(current_user, p.proowner, 'SET'),
                has_column_privilege('voxflow_app', 'public.knowledge_documents', 'storage_key', 'SELECT'),
                has_column_privilege(p.proowner, 'public.knowledge_documents', 'status', 'UPDATE'),
                has_column_privilege(p.proowner, 'public.knowledge_documents', 'storage_key', 'SELECT'),
                p.prosecdef
            FROM pg_proc AS p
            WHERE p.oid = 'app_authorization.write_knowledge_document(text,uuid,uuid,jsonb)'::regprocedure
            """,
        )
        assert await cursor.fetchone() == (
            "voxflow_backend", False, False, True, False, False, False, False, False, False, False, True,
        )
        with pytest.raises(InsufficientPrivilege):
            async with connection.transaction():
                await connection.execute(
                    "UPDATE public.knowledge_documents SET title = 'Denied' WHERE id = %s", (document_id,),
                )
        with pytest.raises(InvalidParameterValue):
            async with connection.transaction():
                await connection.execute(
                    "SELECT * FROM app_authorization.write_knowledge_document(%s, %s, %s, %s)",
                    (scenario.subject, tenant_id, document_id, Jsonb({"status": "pending"})),
                )

    async with staff_transaction(pool, user_id=scenario.user, tenant_id=tenant_id) as connection:
        with pytest.raises(InsufficientPrivilege):
            async with connection.transaction():
                await connection.execute(
                    "SELECT storage_key FROM public.knowledge_documents WHERE id = %s", (document_id,),
                )
