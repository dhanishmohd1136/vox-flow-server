import asyncio
from uuid import uuid4

import pytest
from psycopg import sql

from app.main import app
from tests.integration.test_categories import category_scenario  # noqa: F401

pytestmark = [pytest.mark.integration, pytest.mark.security]


async def seed_product(scenario, role="owner", *, stock=0, active=True, category_id=None):
    """Insert an isolated product fixture in the named synthetic tenant."""
    product_id = uuid4()
    tenant_id = scenario.tenants[role]
    await scenario.admin.execute(
        """
        INSERT INTO public.products (
            id, tenant_id, category_id, name, slug, sku, price, stock_quantity, is_active
        )
        VALUES (%s, %s, %s, 'Fixture headset', %s, %s, 1, %s, %s)
        """,
        (product_id, tenant_id, category_id, f"headset-{product_id}", f"SKU-{product_id}", stock, active),
    )
    return product_id, f"/api/v1/tenants/{tenant_id}/inventory/{product_id}"


async def adjust(scenario, detail, delta, *, key=None, movement_type="adjustment", reason="Count variance"):
    """Send an adjustment through FastAPI and its restricted runtime pool."""
    if key is None:
        key = uuid4()
    return await scenario.client.post(
        f"{detail}/adjustments",
        headers={"Idempotency-Key": str(key)},
        json={"movement_type": movement_type, "quantity_delta": delta, "reason": reason},
    )


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_inventory_routes_require_authentication(client, headers):
    """Reject absent and invalid credentials on all four inventory operations."""
    tenant_id, product_id = uuid4(), uuid4()
    path = f"/api/v1/tenants/{tenant_id}/inventory"
    detail = f"{path}/{product_id}"
    for url in (path, detail, f"{detail}/movements"):
        response = client.get(url, headers=headers)
        assert response.status_code == 401
    response = client.post(
        f"{detail}/adjustments",
        headers={**headers, "Idempotency-Key": str(uuid4())},
        json={"movement_type": "restock", "quantity_delta": 1, "reason": "Delivery"},
    )
    assert response.status_code == 401


async def test_inventory_reads_adjustment_and_history(category_scenario):  # noqa: F811
    """Verify status boundaries, filtered pages, history, and the committed audit event."""
    scenario = category_scenario
    tenant = scenario.tenants["owner"]
    category = uuid4()
    await scenario.admin.execute(
        "INSERT INTO public.categories (id, tenant_id, name, slug) VALUES (%s, %s, 'Fixture Audio', 'fixture-audio')",
        (category, tenant),
    )
    product_id, detail = await seed_product(scenario, category_id=category)
    _, low_detail = await seed_product(scenario, stock=5, active=False)
    _, stock_detail = await seed_product(scenario, stock=6)
    _, admin_detail = await seed_product(scenario, "admin")
    collection = f"/api/v1/tenants/{tenant}/inventory"

    for url, expected in ((detail, "out_of_stock"), (low_detail, "low_stock"), (stock_detail, "in_stock")):
        response = await scenario.client.get(url)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["inventory_status"] == expected
        filtered = await scenario.client.get(collection, params={"stock_status": expected})
        assert filtered.status_code == 200, filtered.text
        assert filtered.json()["items"] == [response.json()]
    matching = await scenario.client.get(collection, params={"q": f"sku-{product_id}", "category_id": category})
    [item] = matching.json()["items"]
    assert item["product_id"] == str(product_id)
    assert item["category_name"] == "Fixture Audio"
    inactive = await scenario.client.get(collection, params={"q": "HEADSET", "is_active": "false"})
    assert len(inactive.json()["items"]) == 1
    assert inactive.json()["items"][0]["is_active"] is False
    page = (await scenario.client.get(collection, params={"limit": 2})).json()
    last = (await scenario.client.get(collection, params={"cursor": page["next_cursor"], "limit": 2})).json()
    ids = [item["product_id"] for item in page["items"] + last["items"]]
    assert ids == sorted(ids) and len(set(ids)) == 3 and last["next_cursor"] is None

    assert (await adjust(scenario, admin_detail, 1, movement_type="restock")).status_code == 201
    restock = await adjust(scenario, detail, 5, movement_type="restock", reason="  Delivery  ")
    assert restock.status_code == 201, restock.text
    assert restock.headers["cache-control"] == "no-store"
    movement = restock.json()
    assert movement["reason"] == "Delivery" and movement["quantity_delta"] == 5
    assert movement["product_id"] == str(product_id) and movement["tenant_id"] == str(tenant)
    assert movement["performed_by"] == str(scenario.user) and movement["order_id"] is None
    assert (movement["stock_before"], movement["stock_after"]) == (0, 5)
    assert (await adjust(scenario, detail, -5)).status_code == 201
    final = (await scenario.client.get(detail)).json()
    assert final["stock_quantity"] == 0 and final["is_active"] is True

    movement_path = f"{detail}/movements"
    history = (await scenario.client.get(movement_path)).json()
    first = (await scenario.client.get(movement_path, params={"limit": 1})).json()
    second = (await scenario.client.get(movement_path, params={"limit": 1, "cursor": first["next_cursor"]})).json()
    assert first["items"] + second["items"] == history["items"]
    assert second["next_cursor"] is None
    restocks = (await scenario.client.get(movement_path, params={"movement_type": "restock"})).json()
    assert restocks["items"] == [movement]
    audit = await scenario.admin.execute(
        """
        SELECT actor_user_id, action, resource_type, old_values, new_values
        FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s
        """,
        (tenant, movement["id"]),
    )
    assert await audit.fetchall() == [
        (scenario.user, "inventory.adjustment", "inventory_movement", {"stock_quantity": 0}, {"stock_quantity": 5}),
    ]


async def test_retries_and_concurrent_adjustments(category_scenario):  # noqa: F811
    """Prove deduplication, original replay, serialized stock updates and rejection below zero."""
    scenario = category_scenario
    _, detail = await seed_product(scenario, stock=20)
    _, other_detail = await seed_product(scenario)
    key = uuid4()
    replies = await asyncio.gather(
        adjust(scenario, detail, 10, key=key, reason="Duplicate fixture"),
        adjust(scenario, detail, 10, key=key, reason=" Duplicate fixture "),
        adjust(scenario, detail, 15),
    )
    assert sorted(response.status_code for response in replies) == [200, 201, 201], [
        response.text for response in replies
    ]
    assert replies[0].json() == replies[1].json()
    entries = sorted((replies[0].json(), replies[2].json()), key=lambda item: item["stock_before"])
    assert entries[0]["stock_before"] == 20
    assert entries[0]["stock_after"] == entries[1]["stock_before"]
    assert entries[1]["stock_after"] == 45
    assert (await scenario.client.get(detail)).json()["stock_quantity"] == 45
    replay = await adjust(scenario, detail, 10, key=key, reason="Duplicate fixture")
    assert replay.status_code == 200 and replay.json() == replies[0].json()
    for response in (
        await adjust(scenario, other_detail, 10, key=key, reason="Duplicate fixture"),
        await adjust(scenario, detail, 11, key=key, reason="Duplicate fixture"),
        await adjust(scenario, detail, 10, key=key, reason="Changed reason"),
    ):
        assert response.status_code == 409 and response.json()["code"] == "IDEMPOTENCY_CONFLICT"

    deductions = await asyncio.gather(adjust(scenario, detail, -30), adjust(scenario, detail, -30))
    assert sorted(result.status_code for result in deductions) == [201, 409]
    rejected = next(result for result in deductions if result.status_code == 409)
    assert rejected.json()["code"] == "STOCK_UNDERFLOW"
    assert (await scenario.client.get(detail)).json()["stock_quantity"] == 15
    overflow = await adjust(scenario, detail, 2147483647)
    assert overflow.status_code == 409 and overflow.json()["code"] == "STOCK_OVERFLOW"
    assert len((await scenario.client.get(f"{detail}/movements")).json()["items"]) == 3


async def test_inventory_denials_validation_and_runtime_grants(category_scenario):  # noqa: F811
    """Check tenant visibility, read-only staff, invalid payloads, and pool privilege isolation."""
    scenario = category_scenario
    owner_product, owner_detail = await seed_product(scenario)
    staff_product, staff_detail = await seed_product(scenario, "staff")
    assert (await scenario.client.get(staff_detail)).status_code == 200
    assert (await scenario.client.get(f"{staff_detail}/movements")).status_code == 200
    assert (await adjust(scenario, staff_detail, 1)).status_code == 403
    owner_collection = owner_detail.rsplit("/", 1)[0]
    cross_tenant = f"{owner_collection}/{staff_product}"
    assert (await scenario.client.get(cross_tenant)).status_code == 404
    assert (await scenario.client.get(f"{cross_tenant}/movements")).status_code == 404
    assert (await adjust(scenario, cross_tenant, 1)).status_code == 404
    for role in ("inactive", "revoked", "foreign"):
        collection = f"/api/v1/tenants/{scenario.tenants[role]}/inventory"
        assert (await scenario.client.get(collection)).status_code == 404
        assert (await adjust(scenario, f"{collection}/{owner_product}", 1)).status_code == 404

    payload = {"movement_type": "restock", "quantity_delta": 1, "reason": "Delivery"}
    for invalid in (
        {"quantity_delta": True}, {"quantity_delta": 1.0}, {"quantity_delta": 1.5},
        {"quantity_delta": "1"}, {"quantity_delta": 0}, {"quantity_delta": -1},
        {"quantity_delta": 2147483648}, {"quantity_delta": -2147483649},
        {"reason": " \t "}, {"reason": "x" * 1001}, {"reason": "invalid\x00text"},
        {"movement_type": "sale"}, {"movement_type": "cancellation"}, {"movement_type": "return"},
        {"stock_before": 0}, {"stock_after": 1}, {"performed_by": str(uuid4())}, {"tenant_id": str(uuid4())},
        {"order_id": str(uuid4())}, {"role": "owner"},
    ):
        result = await scenario.client.post(
            f"{owner_detail}/adjustments", json={**payload, **invalid}, headers={"Idempotency-Key": str(uuid4())},
        )
        assert result.status_code == 422, result.text
        assert all("input" not in error for error in result.json()["detail"])
    for headers in ({}, {"Idempotency-Key": "wrong"}):
        result = await scenario.client.post(f"{owner_detail}/adjustments", json=payload, headers=headers)
        assert result.status_code == 422
    assert (await scenario.client.get(owner_collection, params={"limit": 101})).status_code == 422

    async with app.state.database_pool.connection() as connection:
        cursor = await connection.execute(
            """
            SELECT current_user, NULLIF(current_setting('app.user_id', true), ''),
                   NULLIF(current_setting('app.tenant_id', true), ''),
                   pg_has_role(session_user, 'voxflow_inventory_writer', 'SET'),
                   has_column_privilege(session_user, 'public.products', 'stock_quantity', 'UPDATE'),
                   has_column_privilege('voxflow_app', 'public.products', 'stock_quantity', 'UPDATE'),
                   has_table_privilege('voxflow_inventory_writer', 'public.inventory_movements', 'UPDATE, DELETE'),
                   has_function_privilege('authenticated',
                       'app_authorization.adjust_inventory(text,uuid,uuid,text,integer,text,uuid)', 'EXECUTE')
            """,
        )
        assert await cursor.fetchone() == ("voxflow_backend", None, None, False, False, False, False, False)

    pool = app.state.database_pool
    try:
        app.state.database_pool = None
        for response in (await scenario.client.get(owner_detail), await adjust(scenario, owner_detail, 1)):
            assert response.status_code == 503 and response.json()["code"] == "SERVICE_UNAVAILABLE"
    finally:
        app.state.database_pool = pool

    await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.user,))
    assert (await scenario.client.get(owner_detail)).status_code == 403
    assert (await adjust(scenario, owner_detail, 1)).status_code == 403


async def test_key_collision_across_products_and_scope_across_tenants(category_scenario):  # noqa: F811
    """Serialize competing products under one key and allow it in a different workspace."""
    scenario = category_scenario
    _, first_detail = await seed_product(scenario)
    _, second_detail = await seed_product(scenario)
    _, other_tenant_detail = await seed_product(scenario, "admin")
    key = uuid4()
    results = await asyncio.gather(
        adjust(scenario, first_detail, 2, key=key),
        adjust(scenario, second_detail, 2, key=key),
    )
    assert sorted(result.status_code for result in results) == [201, 409]
    stock = []
    for detail in (first_detail, second_detail):
        response = await scenario.client.get(detail)
        stock.append(response.json()["stock_quantity"])
    assert sorted(stock) == [0, 2]
    assert (await adjust(scenario, other_tenant_detail, 2, key=key)).status_code == 201


async def test_adjustment_waits_for_concurrent_demotion(category_scenario):  # noqa: F811
    """Reject a write after the membership demotion it waited for commits."""
    scenario = category_scenario
    _, detail = await seed_product(scenario)
    key = uuid4()
    committed = await adjust(scenario, detail, 1, key=key)
    assert committed.status_code == 201
    async with scenario.admin.transaction():
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
            (scenario.tenants["owner"], scenario.user),
        )
        pending = asyncio.create_task(adjust(scenario, detail, 1))
        await asyncio.sleep(0.1)
        assert not pending.done()
    response = await pending
    assert response.status_code == 403, response.text
    assert (await adjust(scenario, detail, 1, key=key)).status_code == 403
    assert (await scenario.client.get(detail)).json()["stock_quantity"] == 1


async def test_audit_failure_rolls_back_stock_movement_and_key(category_scenario):  # noqa: F811
    """Force a fixture-specific audit error and prove a retry can still commit once."""
    scenario = category_scenario
    _, detail = await seed_product(scenario, stock=3)
    key = uuid4()
    # This local-only constraint rejects new audit rows for one synthetic actor.
    constraint = sql.Identifier(f"test_inventory_audit_{scenario.user.hex}")
    await scenario.admin.execute(
        sql.SQL("ALTER TABLE public.audit_logs ADD CONSTRAINT {} CHECK (actor_user_id <> {}) NOT VALID").format(
            constraint, sql.Literal(scenario.user),
        ),
    )
    try:
        failed = await adjust(scenario, detail, 2, key=key)
        assert failed.status_code == 503 and failed.json()["code"] == "SERVICE_UNAVAILABLE"
        assert (await scenario.client.get(detail)).json()["stock_quantity"] == 3
        assert (await scenario.client.get(f"{detail}/movements")).json()["items"] == []
    finally:
        await scenario.admin.execute(sql.SQL("ALTER TABLE public.audit_logs DROP CONSTRAINT {}").format(constraint))
    retry = await adjust(scenario, detail, 2, key=key)
    assert retry.status_code == 201, retry.text
    assert retry.json()["stock_after"] == 5
