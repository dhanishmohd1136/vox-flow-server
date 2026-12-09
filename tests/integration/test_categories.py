import asyncio
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from app.api.auth import ClerkIdentity, require_clerk_identity
from app.main import app

pytestmark = [pytest.mark.integration, pytest.mark.security]


@dataclass
class CategoryScenario:
    """Bundle the ASGI client and isolated category authorization fixtures.

    Attributes:
        client: FastAPI client using the restricted runtime pool.
        admin: Administrator connection used only for synthetic fixtures and assertions.
        user: Internal UUID verified by the synthetic test identity.
        subject: Synthetic Clerk subject.
        tenants: Synthetic workspace IDs indexed by test role or denial state.
    """

    client: httpx.AsyncClient
    admin: psycopg.AsyncConnection
    user: UUID
    subject: str
    tenants: dict[str, UUID]


def category_path(tenant_id: UUID) -> str:
    """Build the category API path for a synthetic workspace.

    Args:
        tenant_id: The workspace fixture ID.

    Returns:
        Category collection path for the workspace.
    """
    return f"/api/v1/tenants/{tenant_id}/categories"


@pytest.fixture
async def category_scenario(monkeypatch) -> AsyncIterator[CategoryScenario]:
    """Set up only synthetic tenants on the dedicated VoxFlow database.

    Args:
        monkeypatch: Fixture used to supply an isolated Clerk identity.

    Yields:
        The client, fixture connection, user and workspace IDs.
    """
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for category fixtures")
    destination = conninfo_to_dict(dsn)
    assert (destination.get("host"), destination.get("port"), destination.get("dbname")) == (
        "127.0.0.1", "56322", "postgres",
    )

    user = uuid4()
    subject = f"user_{user.hex}"
    tenants = {role: uuid4() for role in ("owner", "admin", "staff", "inactive", "revoked", "foreign")}

    def verify_fixture_identity() -> ClerkIdentity:
        """Return the synthetic identity without calling hosted Clerk.

        Returns:
            The test-specific Clerk subject.
        """
        return ClerkIdentity(clerk_user_id=subject)

    monkeypatch.setitem(app.dependency_overrides, require_clerk_identity, verify_fixture_identity)
    async with (
        await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin,
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        assert app.state.database_pool is not None
        try:
            async with admin.transaction():
                await admin.execute(
                    "INSERT INTO public.users (id, clerk_user_id, email) VALUES (%s, %s, %s)",
                    (user, subject, f"{user}@example.invalid"),
                )
                for key, tenant in tenants.items():
                    await admin.execute(
                        "INSERT INTO public.tenants (id, name, slug, is_active) VALUES (%s, %s, %s, %s)",
                        (tenant, "Synthetic category RBAC fixture", f"test-category-{tenant}", key != "inactive"),
                    )
                    if key != "foreign":
                        role = key if key in ("owner", "admin", "staff") else "owner"
                        await admin.execute(
                            "INSERT INTO public.tenant_memberships (tenant_id, user_id, role, is_active) "
                            "VALUES (%s, %s, %s, %s)",
                            (tenant, user, role, key != "revoked"),
                        )
            yield CategoryScenario(client, admin, user, subject, tenants)
        finally:
            # Committed audit entries intentionally preserve their synthetic workspaces and actors.
            # Keep the immutable audit trail intact and remove only nonaudited fixture data.
            async with admin.transaction():
                await admin.execute(
                    """
                    DELETE FROM public.products
                    WHERE tenant_id = ANY(%s) AND sku = 'category-rbac-fixture'
                    """,
                    (list(tenants.values()),),
                )
                await admin.execute(
                    """
                    DELETE FROM public.tenants t WHERE t.id = ANY(%s)
                    AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.tenant_id = t.id)
                    """,
                    (list(tenants.values()),),
                )
                await admin.execute(
                    """
                    DELETE FROM public.users u WHERE u.id = %s
                    AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.actor_user_id = u.id)
                    """,
                    (user,),
                )


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_category_routes_require_authentication(client, headers):
    """Ensure every category operation requires a valid Bearer token.

    Args:
        client: FastAPI test client.
        headers: Missing or malformed authentication header.
    """
    path = category_path(uuid4())
    detail = f"{path}/{uuid4()}"
    for method, url in (("GET", path), ("POST", path), ("GET", detail), ("PATCH", detail)):
        response = client.request(method, url, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


async def test_category_lifecycle_pagination_and_slug_race(category_scenario):
    """Verify real owner/admin writes, filtering, audited state and concurrent slug conflicts.

    Args:
        category_scenario: Isolated tenant fixtures and the restricted API client.
    """
    scenario = category_scenario
    owner_tenant = scenario.tenants["owner"]
    owner_path = category_path(owner_tenant)
    admin_path = category_path(scenario.tenants["admin"])
    payload = {"name": "  Laptops  ", "slug": "laptops", "description": "Computers", "display_order": 1}
    one, two = await asyncio.gather(
        scenario.client.post(owner_path, json=payload),
        scenario.client.post(owner_path, json=payload),
    )
    assert sorted((one.status_code, two.status_code)) == [201, 409], (one.text, two.text)
    success, conflict = (one, two) if one.status_code == 201 else (two, one)
    assert success.headers["cache-control"] == "no-store"
    assert conflict.json()["code"] == "DUPLICATE_SLUG"
    category = success.json()
    category_id = category["id"]
    assert category["tenant_id"] == str(owner_tenant)
    assert category["name"] == "Laptops" and category["is_active"] is True
    assert category["image_url"] is None and category["created_at"] and category["updated_at"]
    assert (await scenario.client.get(f"{owner_path}/{category_id}")).json() == category

    other = await scenario.client.post(admin_path, json=payload)
    assert other.status_code == 201, other.text
    assert other.json()["slug"] == category["slug"] and other.json()["id"] != category_id
    admin_update = await scenario.client.patch(f"{admin_path}/{other.json()['id']}", json={"name": "Admin laptops"})
    assert admin_update.status_code == 200 and admin_update.json()["name"] == "Admin laptops"

    product = uuid4()
    await scenario.admin.execute(
        """
        INSERT INTO public.products (id, tenant_id, category_id, name, slug, sku, price)
        VALUES (%s, %s, %s, 'Synthetic product', 'category-rbac-fixture', 'category-rbac-fixture', 1)
        """,
        (product, owner_tenant, category_id),
    )
    url = f"{owner_path}/{category_id}"
    update = await scenario.client.patch(url, json={
        "description": None, "image_url": "https://example.invalid/laptop.png", "is_active": False,
    })
    assert update.status_code == 200, update.text
    assert update.json()["is_active"] is False and update.json()["description"] is None
    assert update.json()["name"] == "Laptops" and update.json()["display_order"] == 1
    assert (await scenario.client.get(url)).json()["is_active"] is False
    assert (await scenario.client.get(owner_path, params={"is_active": "true"})).json()["items"] == []
    inactive = await scenario.client.get(owner_path, params={"is_active": "false", "q": "TOP"})
    assert [item["id"] for item in inactive.json()["items"]] == [category_id]
    stored_product = await scenario.admin.execute(
        "SELECT category_id, is_active FROM public.products WHERE id = %s", (product,),
    )
    assert await stored_product.fetchone() == (UUID(category_id), True)

    restored = await scenario.client.patch(url, json={"is_active": True, "image_url": None})
    assert restored.status_code == 200 and restored.json()["is_active"] is True
    assert restored.json()["image_url"] is None
    for slug in ("mobile", "desktops"):
        response = await scenario.client.post(owner_path, json={"name": slug, "slug": slug, "display_order": 1})
        assert response.status_code == 201, response.text
    duplicate_update = await scenario.client.patch(url, json={"slug": "mobile"})
    assert duplicate_update.status_code == 409
    all_items = (await scenario.client.get(owner_path)).json()["items"]
    first = (await scenario.client.get(owner_path, params={"limit": 2})).json()
    second = (await scenario.client.get(owner_path, params={"limit": 2, "cursor": first["next_cursor"]})).json()
    assert len(first["items"]) == 2 and len(second["items"]) == 1 and second["next_cursor"] is None
    assert first["items"] + second["items"] == all_items
    assert [item["id"] for item in all_items] == sorted(item["id"] for item in all_items)
    assert (await scenario.client.get(admin_path, params={"cursor": first["next_cursor"]})).status_code == 400
    assert (await scenario.client.get(owner_path, params={"cursor": "%%%"})).status_code == 400

    audit = await scenario.admin.execute(
        "SELECT action, actor_user_id FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s",
        (owner_tenant, category_id),
    )
    assert sorted(await audit.fetchall()) == [
        ("category.create", scenario.user), ("category.update", scenario.user), ("category.update", scenario.user),
    ]


async def test_category_denials_and_validation(category_scenario, monkeypatch):
    """Check role, tenant, validation, availability and runtime privilege boundaries.

    Args:
        category_scenario: Isolated tenant fixtures and the restricted API client.
        monkeypatch: Fixture used to simulate an unavailable runtime pool.
    """
    scenario = category_scenario
    owner = category_path(scenario.tenants["owner"])
    staff = category_path(scenario.tenants["staff"])
    owner_category, staff_category = uuid4(), uuid4()
    for role, category in (("owner", owner_category), ("staff", staff_category)):
        await scenario.admin.execute(
            "INSERT INTO public.categories (id, tenant_id, name, slug) VALUES (%s, %s, 'Seeded', 'seeded')",
            (category, scenario.tenants[role]),
        )
    assert (await scenario.client.get(staff)).json()["items"][0]["id"] == str(staff_category)
    assert (await scenario.client.get(f"{staff}/{staff_category}")).status_code == 200
    payload = {"name": "Valid", "slug": "valid"}
    staff_headers = {"X-Role": "owner", "X-Workspace-Id": str(scenario.tenants["owner"])}
    assert (await scenario.client.post(staff, json=payload, headers=staff_headers)).status_code == 403
    assert (await scenario.client.patch(f"{staff}/{staff_category}", json={"is_active": False})).status_code == 403
    assert (await scenario.client.get(f"{owner}/{staff_category}")).status_code == 404
    assert (await scenario.client.patch(f"{owner}/{staff_category}", json={"name": "Denied"})).status_code == 404
    assert (await scenario.client.delete(f"{owner}/{owner_category}")).status_code == 405
    for role in ("inactive", "revoked", "foreign"):
        path = category_path(scenario.tenants[role])
        assert (await scenario.client.get(path)).status_code == 404
        assert (await scenario.client.post(path, json=payload)).status_code == 404
    for invalid in (
        {"name": "   "}, {"slug": "bad--slug"}, {"tenant_id": str(scenario.tenants["staff"])},
        {"id": str(owner_category)}, {"is_active": False}, {"display_order": -1},
        {"image_url": "https://user:password@example.invalid/image.png"},
    ):
        assert (await scenario.client.post(owner, json={**payload, **invalid})).status_code == 422
    for invalid in ({}, {"name": None}, {"is_active": None}, {"tenant_id": str(scenario.tenants["staff"])}):
        assert (await scenario.client.patch(f"{owner}/{owner_category}", json=invalid)).status_code == 422

    await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.user,))
    assert (await scenario.client.get(owner)).status_code == 403
    assert (await scenario.client.post(owner, json=payload)).status_code == 403

    async with app.state.database_pool.connection() as connection:
        cursor = await connection.execute(
            """
            SELECT current_user, NULLIF(current_setting('app.user_id', true), ''),
                   NULLIF(current_setting('app.tenant_id', true), ''),
                   pg_has_role(session_user, 'voxflow_category_writer', 'SET'),
                   has_any_column_privilege(session_user, 'public.categories', 'INSERT, UPDATE'),
                   has_table_privilege('voxflow_app', 'public.categories', 'INSERT, UPDATE, DELETE'),
                   has_table_privilege('voxflow_category_writer', 'public.categories', 'DELETE'),
                   has_column_privilege('voxflow_category_writer', 'public.categories', 'tenant_id', 'UPDATE'),
                   has_function_privilege('authenticated',
                       'app_authorization.write_category(text,uuid,uuid,jsonb)', 'EXECUTE')
            """,
        )
        assert await cursor.fetchone() == ("voxflow_backend", None, None, False, False, False, False, False, False)


    with monkeypatch.context() as unavailable:
        unavailable.setattr(app.state, "database_pool", None)
        denied_read = await scenario.client.get(owner)
        denied_write = await scenario.client.post(owner, json=payload)
        for result in (denied_read, denied_write):
            assert result.status_code == 503
            assert result.json()["code"] == "SERVICE_UNAVAILABLE"


async def test_category_write_waits_for_concurrent_demotion(category_scenario):
    """Reject an owner write queued behind a pending membership demotion.

    Args:
        category_scenario: Isolated tenant fixtures and the restricted API client.
    """
    scenario = category_scenario
    tenant_id = scenario.tenants["owner"]
    async with scenario.admin.transaction():
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
            (tenant_id, scenario.user),
        )
        pending = asyncio.create_task(scenario.client.post(
            category_path(tenant_id), json={"name": "Race fixture", "slug": "race-fixture"},
        ))
        await asyncio.sleep(0.1)
        assert not pending.done()

    response = await pending
    assert response.status_code == 403, response.text
    listing = await scenario.client.get(category_path(tenant_id))
    assert listing.status_code == 200 and listing.json()["items"] == []
