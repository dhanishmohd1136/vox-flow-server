import asyncio
from uuid import UUID, uuid4

import pytest

from app.main import app
from tests.integration.test_categories import category_scenario  # noqa: F401

pytestmark = [pytest.mark.integration, pytest.mark.security]


def product_path(tenant_id: UUID) -> str:
    """Return the product collection path for a synthetic workspace."""
    return f"/api/v1/tenants/{tenant_id}/products"


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_product_routes_require_authentication(client, headers):
    """Reject absent or invalid credentials on every product operation."""
    path = product_path(uuid4())
    detail = f"{path}/{uuid4()}"
    for method, url in (("GET", path), ("GET", detail), ("POST", path), ("PATCH", detail)):
        response = client.request(method, url, headers=headers)
        assert response.status_code == 401


async def test_product_lifecycle_and_category_rules(category_scenario):  # noqa: F811
    """Exercise real restricted-runtime writes, precision, filters and category rules."""
    scenario = category_scenario
    owner = scenario.tenants["owner"]
    admin = scenario.tenants["admin"]
    path = product_path(owner)
    await scenario.admin.execute(
        "INSERT INTO public.tenant_settings (tenant_id, currency) VALUES (%s, 'USD'), (%s, 'INR')",
        (owner, admin),
    )
    category = await scenario.client.post(
        f"/api/v1/tenants/{owner}/categories", json={"name": "Audio", "slug": "audio"},
    )
    assert category.status_code == 201
    category_id = category.json()["id"]
    fields = {
        "name": "Headphones", "slug": "headphones", "sku": "A-001", "price": "19.95",
        "attributes": {"finish": {"color": "black"}}, "category_id": category_id,
    }
    created = await scenario.client.post(path, json=fields)
    assert created.status_code == 201, created.text
    row = created.json()
    detail = f"{path}/{row['id']}"
    assert row["price"] == "19.95" and row["currency"] == "USD" and row["stock_quantity"] == 0
    assert created.headers["cache-control"] == "no-store"
    assert row["attributes"] == fields["attributes"]
    assert (await scenario.client.get(detail)).json() == row

    assert (await scenario.client.post(path, json={**fields, "slug": "other"})).json()["code"] == "DUPLICATE_SKU"
    assert (await scenario.client.post(path, json={**fields, "sku": "A-002"})).json()["code"] == "DUPLICATE_SLUG"
    admin_path = product_path(admin)
    foreign_category = await scenario.client.post(admin_path, json=fields)
    assert foreign_category.status_code == 422 and foreign_category.json()["code"] == "CATEGORY_UNAVAILABLE"
    second_tenant = await scenario.client.post(admin_path, json={**fields, "category_id": None})
    assert second_tenant.status_code == 201 and second_tenant.json()["currency"] == "INR"
    assert (await scenario.client.patch(f"{admin_path}/{row['id']}", json={"name": "Foreign"})).status_code == 404
    assert (await scenario.client.get(f"{admin_path}/{row['id']}")).status_code == 404

    disabled = await scenario.client.patch(
        f"/api/v1/tenants/{owner}/categories/{category_id}", json={"is_active": False},
    )
    assert disabled.status_code == 200
    reassignment = await scenario.client.patch(detail, json={"category_id": category_id})
    assert reassignment.status_code == 422 and reassignment.json()["code"] == "CATEGORY_UNAVAILABLE"
    inactive_create = await scenario.client.post(path, json={**fields, "sku": "I-1", "slug": "inactive"})
    assert inactive_create.status_code == 422 and inactive_create.json()["code"] == "CATEGORY_UNAVAILABLE"
    edit = await scenario.client.patch(detail, json={"price": "20.07", "is_active": False})
    assert edit.status_code == 200 and edit.json()["category_id"] == category_id
    filtered = await scenario.client.get(path, params={
        "q": "a-001", "category_id": category_id, "is_active": "false", "min_price": "20.07", "max_price": "20.07",
    })
    assert filtered.json()["items"] == [edit.json()]
    assert (await scenario.client.get(path, params={"min_price": 3, "max_price": 2})).status_code == 422
    reactivated = await scenario.client.patch(detail, json={"is_active": True, "category_id": None})
    assert reactivated.status_code == 200 and reactivated.json()["category_id"] is None
    assert reactivated.json()["stock_quantity"] == 0

    race = {**fields, "sku": "RACE", "slug": "race", "category_id": None}
    results = await asyncio.gather(*(scenario.client.post(path, json=race) for _ in range(2)))
    assert sorted(result.status_code for result in results) == [201, 409]
    first = (await scenario.client.get(path, params={"limit": 1})).json()
    second = (await scenario.client.get(path, params={"limit": 1, "cursor": first["next_cursor"]})).json()
    assert first["items"][0]["id"] < second["items"][0]["id"]
    assert second["next_cursor"] is None

    audit = await scenario.admin.execute(
        "SELECT action FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s",
        (owner, row["id"]),
    )
    assert sorted(action for action, in await audit.fetchall()) == ["product.create", "product.update", "product.update"]


async def test_product_permissions_and_validation(category_scenario):  # noqa: F811
    """Check access, invalid payloads and the absence of direct runtime stock permissions."""
    scenario = category_scenario
    owner = scenario.tenants["owner"]
    staff = scenario.tenants["staff"]
    path = product_path(owner)
    fields = {"name": "Cable", "slug": "cable", "sku": "P-100", "price": "1.05"}
    await scenario.admin.execute("INSERT INTO public.tenant_settings (tenant_id) VALUES (%s)", (owner,))
    for key in ("inactive", "revoked", "foreign"):
        denied = product_path(scenario.tenants[key])
        assert (await scenario.client.get(denied)).status_code == 404
        assert (await scenario.client.post(denied, json=fields)).status_code == 404

    staff_path = product_path(staff)
    assert (await scenario.client.get(staff_path)).status_code == 200
    assert (await scenario.client.post(staff_path, json=fields)).status_code == 403
    assert (await scenario.client.patch(f"{staff_path}/{uuid4()}", json={"name": "Blocked"})).status_code == 403

    for invalid in (
        {"price": "-1"}, {"price": "1.005"}, {"price": "10000000000.00"}, {"price": 1.05},
        {"stock_quantity": 2}, {"tenant_id": str(staff)}, {"name": " "}, {"sku": ""}, {"slug": "Invalid"},
        {"category_id": "no"}, {"attributes": []}, {"attributes": {"nested": ["\0"]}}, {"currency": None},
        {"image_url": "https://user:secret@example.invalid/img"}, {"low_stock_threshold": -1},
    ):
        response = await scenario.client.post(path, json={**fields, **invalid})
        assert response.status_code == 422, (invalid, response.text)
        assert response.headers["cache-control"] == "no-store"
        assert all("input" not in item for item in response.json()["detail"])
    mismatch = await scenario.client.post(path, json={**fields, "currency": "USD"})
    assert mismatch.status_code == 422 and mismatch.json()["code"] == "CURRENCY_MISMATCH"
    valid = await scenario.client.post(path, json=fields)
    assert valid.status_code == 201, valid.text
    detail = f"{path}/{valid.json()['id']}"
    for patch in ({}, {"name": None}, {"currency": "USD"}, {"stock_quantity": 5}, {"created_at": None}):
        assert (await scenario.client.patch(detail, json=patch)).status_code == 422
    assert (await scenario.client.delete(detail)).status_code == 405

    async with app.state.database_pool.connection() as connection:
        result = await connection.execute(
            """
            SELECT has_table_privilege(current_user, 'public.products', 'DELETE'),
                   has_column_privilege(current_user, 'public.products', 'stock_quantity', 'UPDATE'),
                   has_column_privilege('voxflow_product_writer', 'public.products', 'stock_quantity', 'UPDATE'),
                   has_column_privilege('voxflow_product_writer', 'public.products', 'tenant_id', 'UPDATE')
            """,
        )
        assert await result.fetchone() == (False, False, False, False)

    await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.user,))
    assert (await scenario.client.get(path)).status_code == 403
    assert (await scenario.client.patch(detail, json={"name": "Blocked"})).status_code == 403


async def test_product_assignment_waits_for_category_deactivation(category_scenario):  # noqa: F811
    """Reject an assignment queued behind a pending category deactivation."""
    scenario = category_scenario
    tenant = scenario.tenants["owner"]
    category = uuid4()
    await scenario.admin.execute("INSERT INTO public.tenant_settings (tenant_id) VALUES (%s)", (tenant,))
    await scenario.admin.execute(
        "INSERT INTO public.categories (id, tenant_id, name, slug) VALUES (%s, %s, 'Fixture', 'fixture')",
        (category, tenant),
    )
    fields = {"name": "Cable", "sku": "RACE", "slug": "cable", "price": "1.05", "category_id": str(category)}
    async with scenario.admin.transaction():
        await scenario.admin.execute("UPDATE public.categories SET is_active = false WHERE id = %s", (category,))
        pending = asyncio.create_task(scenario.client.post(product_path(tenant), json=fields))
        await asyncio.sleep(0.1)
        assert not pending.done()

    response = await pending
    assert response.status_code == 422 and response.json()["code"] == "CATEGORY_UNAVAILABLE"
    listing = await scenario.client.get(product_path(tenant))
    assert listing.status_code == 200 and listing.json()["items"] == []
