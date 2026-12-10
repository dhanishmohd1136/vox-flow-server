import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass
from itertools import pairwise
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import Request
from psycopg import sql

from app.api.auth import AuthError, ClerkIdentity, require_clerk_identity
from app.main import app
from tests.integration.test_orders import (
    DELIVERY,
    OrderGuest,
    OrderScenario,
    order_scenario,  # noqa: F401
    quote_token,
    wait_for_runtime_lock,
)

pytestmark = [pytest.mark.integration, pytest.mark.security]
GUEST_ORDERS = "/api/v1/orders"
STAFF_ROLES = ("owner", "admin", "staff")
TRANSITIONS = ("pending", "confirmed", "processing", "shipped", "delivered")


@dataclass
class TrackingScenario:
    """Keep the order fixtures and synthetic staff identities for tracking tests."""

    orders: OrderScenario
    client: httpx.AsyncClient
    actors: dict[str, UUID]

    def staff_collection(self, store: str = "first") -> str:
        """Return the order collection URL for a synthetic tenant."""
        return f"/api/v1/tenants/{self.orders.tenants[store]}/orders"

    @staticmethod
    def identity(role: str) -> dict[str, str]:
        """Select one test-only Clerk identity without changing route authorization."""
        return {"X-Fixture-Identity": role}

    async def transition(
        self,
        detail: str,
        expected: str = "pending",
        target: str = "confirmed",
        *,
        role: str = "owner",
        reason: str | None = None,
    ) -> httpx.Response:
        """Submit an expected-status transition through the actual staff API."""
        body = {"expected_status": expected, "status": target}
        if reason is not None:
            body["reason"] = reason
        return await self.client.patch(f"{detail}/status", headers=self.identity(role), json=body)


@pytest.fixture
async def tracking_scenario(order_scenario, monkeypatch) -> AsyncIterator[TrackingScenario]:  # noqa: F811
    """Seed staff roles and replace only external Clerk token verification."""
    scenario: OrderScenario = order_scenario
    actors = {role: uuid4() for role in (*STAFF_ROLES, "outsider")}
    subjects = {role: f"user_{user.hex}" for role, user in actors.items()}
    for role, actor in actors.items():
        await scenario.admin.execute(
            "INSERT INTO public.users (id, clerk_user_id, email) VALUES (%s, %s, %s)",
            (actor, subjects[role], f"{actor}@example.invalid"),
        )
        store = "second" if role == "outsider" else "first"
        membership_role = "owner" if role == "outsider" else role
        await scenario.admin.execute(
            "INSERT INTO public.tenant_memberships (tenant_id, user_id, role) VALUES (%s, %s, %s)",
            (scenario.tenants[store], actor, membership_role),
        )

    def verify_identity(request: Request) -> ClerkIdentity:
        """Use a synthetic subject while leaving tenant authorization enabled."""
        role = request.headers.get("X-Fixture-Identity")
        if role not in subjects:
            raise AuthError(401, "AUTH_REQUIRED", "Authentication required")
        return ClerkIdentity(clerk_user_id=subjects[role])

    monkeypatch.setitem(app.dependency_overrides, require_clerk_identity, verify_identity)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as client:
            yield TrackingScenario(scenario, client, actors)
    finally:
        await scenario.admin.execute(
            """
            DELETE FROM public.users AS u WHERE u.id = ANY(%s)
              AND NOT EXISTS (SELECT 1 FROM public.audit_logs AS a WHERE a.actor_user_id = u.id)
              AND NOT EXISTS (SELECT 1 FROM public.order_status_history AS h WHERE h.changed_by = u.id)
            """,
            (list(actors.values()),),
        )


async def confirm_order(guest: OrderGuest, product: UUID) -> tuple[dict, str, UUID]:
    """Create a real order and retain the original response and replay credentials."""
    token = await quote_token(guest, [(product, 1)])
    key = uuid4()
    response = await guest.confirm(token, key)
    assert response.status_code == 201, response.text
    return response.json(), token, key


def assert_private_response(
    response: httpx.Response, *, with_delivery: bool, with_customer_name: bool = False,
) -> None:
    """Check cache and credential controls and whether delivery data is visible."""
    assert response.headers["cache-control"] == "no-store"
    top_level = response.json()
    for prohibited in ("creation_token_digest", "confirmation_token", "idempotency_key", "creation_response"):
        assert prohibited not in response.text
    if with_delivery:
        assert top_level["delivery"]["recipient_name"] == DELIVERY["recipient_name"]
    else:
        assert "delivery" not in top_level
        assert DELIVERY["address_line_1"] not in response.text
    if with_customer_name:
        assert top_level["customer_name"] == DELIVERY["recipient_name"]
    elif not with_delivery:
        assert DELIVERY["recipient_name"] not in response.text


async def test_guest_tracking_is_exact_session_scoped(tracking_scenario):
    """Hide existing orders from other guests and deny inactive credentials."""
    scenario = tracking_scenario.orders
    first_product = await scenario.product()
    second_product = await scenario.product(store="second")
    async with (
        scenario.guest() as original,
        scenario.guest() as other,
        scenario.guest("second") as foreign,
    ):
        order, _, _ = await confirm_order(original, first_product)
        foreign_order, _, _ = await confirm_order(foreign, second_product)
        detail = f"{GUEST_ORDERS}/{order['id']}"
        authorized = await original.client.get(detail)
        assert authorized.status_code == 200, authorized.text
        assert authorized.json()["status"] == "pending"
        assert_private_response(authorized, with_delivery=True)
        listing = await original.client.get(GUEST_ORDERS)
        assert listing.status_code == 200, listing.text
        assert [item["id"] for item in listing.json()["items"]] == [order["id"]]
        assert_private_response(listing, with_delivery=False)
        for path in (GUEST_ORDERS, detail):
            expected_session = await original.client.get(path, headers={"X-CSRF-Token": original.proof})
            assert expected_session.status_code == 200
            replacement_session = await other.client.get(path, headers={"X-CSRF-Token": original.proof})
            assert replacement_session.status_code == 403
            assert replacement_session.json()["code"] == "CSRF_INVALID"
            assert replacement_session.headers["cache-control"] == "no-store"
        await scenario.admin.execute(
            """
            UPDATE public.guest_sessions AS s SET customer_id = o.customer_id
            FROM public.orders AS o
            WHERE o.tenant_id = s.tenant_id AND o.id = %s AND s.id <> o.guest_session_id
            """,
            (order["id"],),
        )
        for guest in (other, foreign):
            denied = await guest.client.get(detail)
            missing = await guest.client.get(f"{GUEST_ORDERS}/{uuid4()}")
            assert denied.status_code == missing.status_code == 404
            assert denied.json()["code"] == missing.json()["code"]
        assert (await other.client.get(GUEST_ORDERS)).json()["items"] == []
        assert [item["id"] for item in (await foreign.client.get(GUEST_ORDERS)).json()["items"]] == [foreign_order["id"]]
        await scenario.admin.execute(
            "UPDATE public.guest_sessions SET status = 'revoked', revoked_at = now() WHERE tenant_id = %s",
            (scenario.tenants["first"],),
        )
        assert (await original.client.get(detail)).status_code == 401
        assert (await original.client.get(GUEST_ORDERS)).status_code == 401
        await scenario.admin.execute(
            """
            UPDATE public.guest_sessions
            SET created_at = now() - interval '25 hours', expires_at = now() - interval '1 hour'
            WHERE tenant_id = %s
            """,
            (scenario.tenants["second"],),
        )
        assert (await foreign.client.get(f"{GUEST_ORDERS}/{foreign_order['id']}")).status_code == 401
    assert (await tracking_scenario.client.get(GUEST_ORDERS)).status_code == 401


async def test_staff_tracking_scopes_roles_and_details(tracking_scenario):
    """Allow opted-in staff reads and restrict delivery and mutation by role."""
    tracking = tracking_scenario
    product = await tracking.orders.product()
    foreign_product = await tracking.orders.product(store="second")
    async with tracking.orders.guest() as guest, tracking.orders.guest("second") as foreign:
        order, _, _ = await confirm_order(guest, product)
        foreign_order, _, _ = await confirm_order(foreign, foreign_product)
    collection = tracking.staff_collection()
    detail = f"{collection}/{order['id']}"
    for role in STAFF_ROLES:
        headers = tracking.identity(role)
        summary = await tracking.client.get(collection, headers=headers)
        assert summary.status_code == 200, summary.text
        assert [item["id"] for item in summary.json()["items"]] == [order["id"]]
        assert_private_response(summary, with_delivery=False)
        response = await tracking.client.get(detail, headers=headers)
        assert response.status_code == 200, response.text
        assert_private_response(response, with_delivery=role in ("owner", "admin"), with_customer_name=True)
        history = await tracking.client.get(f"{detail}/history", headers=headers)
        assert history.status_code == 200, history.text
        assert [event["new_status"] for event in history.json()["items"]] == ["pending"]
        assert_private_response(history, with_delivery=False)
        denied = await tracking.client.get(f"{collection}/{foreign_order['id']}", headers=headers)
        assert denied.status_code == 404
    for path in (collection, detail, f"{detail}/history"):
        assert (await tracking.client.get(path)).status_code == 401
        assert (await tracking.client.get(path, headers=tracking.identity("outsider"))).status_code == 404
    assert (await tracking.transition(detail, role="staff")).status_code == 403
    assert (await tracking.transition(detail, role="outsider")).status_code == 404
    assert (await tracking.transition(f"{collection}/{foreign_order['id']}")).status_code == 404
    assert (await tracking.transition(detail, role="admin")).status_code == 200


async def test_tracking_paginates_tied_timestamps_and_filters(tracking_scenario):
    """Page by timestamp and ID and use exact staff filters with bounded dates."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    collection = tracking.staff_collection()
    headers = tracking.identity("owner")
    async with scenario.guest() as guest, scenario.guest() as other:
        orders = []
        for _ in range(3):
            response, _, _ = await confirm_order(guest, product)
            orders.append(response)
        newest_at = "2026-12-05T12:00:00Z"
        oldest_at = "2026-12-04T12:00:00Z"
        await scenario.admin.execute(
            "UPDATE public.orders SET created_at = %s WHERE id = ANY(%s)",
            (newest_at, [UUID(order["id"]) for order in orders[:2]]),
        )
        await scenario.admin.execute(
            "UPDATE public.orders SET created_at = %s WHERE id = %s",
            (oldest_at, orders[2]["id"]),
        )

        ordered_ids = sorted((order["id"] for order in orders[:2]), reverse=True) + [orders[2]["id"]]
        for client, url, identity in (
            (guest.client, GUEST_ORDERS, {}),
            (tracking.client, collection, headers),
        ):
            first_response = await client.get(url, params={"limit": 1}, headers=identity)
            assert first_response.status_code == 200, first_response.text
            first_page = first_response.json()
            cursor = first_page["next_cursor"]
            assert isinstance(cursor, str) and cursor
            last_response = await client.get(url, params={"limit": 2, "cursor": cursor}, headers=identity)
            assert last_response.status_code == 200, last_response.text
            last_page = last_response.json()
            assert [item["id"] for item in first_page["items"] + last_page["items"]] == ordered_ids
            assert last_page["next_cursor"] is None
            assert (await client.get(url, params={"cursor": "!!"}, headers=identity)).status_code == 400
            for limit in (0, 101):
                assert (await client.get(url, params={"limit": limit}, headers=identity)).status_code == 422
            if url == GUEST_ORDERS:
                assert (await other.client.get(url, params={"cursor": cursor})).status_code == 400

        filters = {
            "order_number": orders[0]["order_number"],
            "status": "pending",
            "payment_status": "pending",
            "created_from": newest_at,
            "created_to": "2026-12-06T12:00:00Z",
        }
        selected = await tracking.client.get(collection, params=filters, headers=headers)
        assert selected.status_code == 200, selected.text
        assert [item["id"] for item in selected.json()["items"]] == [orders[0]["id"]]
        earlier = await tracking.client.get(
            collection, params={"created_from": oldest_at, "created_to": newest_at}, headers=headers,
        )
        assert earlier.status_code == 200, earlier.text
        assert [item["id"] for item in earlier.json()["items"]] == [orders[2]["id"]]
        for name, value in (("status", "unexpected"), ("payment_status", "unexpected"), ("created_from", "2026-12-04")):
            invalid = await tracking.client.get(collection, params={name: value}, headers=headers)
            assert invalid.status_code == 422, invalid.text


async def test_tracking_projects_legacy_delivery_as_null(tracking_scenario):
    """Keep an order readable if its legacy address lacks required delivery fields."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        await scenario.admin.execute(
            """
            UPDATE public.orders SET shipping_address = jsonb_build_object('legacy_only', 'fixture value')
            WHERE tenant_id = %s AND id = %s
            """,
            (scenario.tenants["first"], order["id"]),
        )
        guest_detail = await guest.client.get(f"{GUEST_ORDERS}/{order['id']}")
    detail = f"{tracking.staff_collection()}/{order['id']}"
    owner_detail = await tracking.client.get(detail, headers=tracking.identity("owner"))
    staff_detail = await tracking.client.get(detail, headers=tracking.identity("staff"))
    for response in (guest_detail, owner_detail, staff_detail):
        assert response.status_code == 200, response.text
        assert response.json()["items"] == order["items"]
        assert "legacy_only" not in response.text and "fixture value" not in response.text
    assert guest_detail.json()["delivery"] is None and owner_detail.json()["delivery"] is None
    assert "delivery" not in staff_detail.json()


async def test_status_transitions_preserve_creation_replay_and_commerce(tracking_scenario):
    """Commit each allowed transition and preserve payment, stock and original snapshots."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product(price="1.95")
    async with scenario.guest() as guest:
        created, token, key = await confirm_order(guest, product)
        detail = f"{tracking.staff_collection()}/{created['id']}"
        guest_detail = f"{GUEST_ORDERS}/{created['id']}"
        for expected, target in (("pending", "shipped"), ("processing", "shipped")):
            conflict = await tracking.transition(detail, expected, target)
            assert conflict.status_code == 409, conflict.text
            assert conflict.json()["code"] == "STATUS_CONFLICT"
        headers = tracking.identity("owner")
        for payload in (
            {"status": "confirmed"},
            {"expected_status": "pending", "status": "cancelled"},
            {"expected_status": "pending", "status": "confirmed", "reason": "x" * 301},
            {"expected_status": "pending", "status": "confirmed", "payment_status": "paid"},
        ):
            invalid = await tracking.client.patch(f"{detail}/status", headers=headers, json=payload)
            assert invalid.status_code == 422, invalid.text

        for expected, target in pairwise(TRANSITIONS):
            reason = "   " if target == "confirmed" else "  Fixture update  "
            updated = await tracking.transition(detail, expected, target, reason=reason)
            assert updated.status_code == 200, updated.text
            assert updated.headers["cache-control"] == "no-store"
            assert set(updated.json()) == {"id", "status", "updated_at"}
            assert updated.json()["id"] == created["id"] and updated.json()["status"] == target

        repeat = await tracking.transition(detail, "shipped", "delivered")
        terminal = await tracking.transition(detail, "delivered", "confirmed")
        assert repeat.status_code == terminal.status_code == 409
        await scenario.admin.execute(
            "UPDATE public.products SET name = 'Renamed fixture', price = 99 WHERE id = %s",
            (product,),
        )
        tracked = await guest.client.get(guest_detail)
        assert tracked.status_code == 200, tracked.text
        current = tracked.json()
        assert current["status"] == "delivered"
        assert current["payment_method"] == "simulated_cod" and current["payment_status"] == "pending"
        assert current["items"] == created["items"] and current["delivery"] == created["delivery"]
        assert current["total"] == "1.95"
        replay = await guest.confirm(token, key)
        assert replay.status_code == 200 and replay.json() == created

    history = await tracking.client.get(f"{detail}/history", params={"limit": 2}, headers=headers)
    assert history.status_code == 200, history.text
    first = history.json()
    after = await tracking.client.get(f"{detail}/history", params={"cursor": first["next_cursor"]}, headers=headers)
    assert after.status_code == 200, after.text
    events = first["items"] + after.json()["items"]
    assert [(event["previous_status"], event["new_status"]) for event in events] == [
        (None, "pending"), *pairwise(TRANSITIONS),
    ]
    assert all(event["changed_by_type"] == "staff" for event in events[1:])
    assert [event["reason"] for event in events[1:]] == [None, "Fixture update", "Fixture update", "Fixture update"]
    assert after.json()["next_cursor"] is None
    database = await scenario.admin.execute(
        """
        SELECT o.confirmed_at IS NOT NULL, o.delivered_at IS NOT NULL, o.cancelled_at IS NULL,
               o.payment_status, count(m.id), min(m.quantity_change)
        FROM public.orders AS o
        JOIN public.inventory_movements AS m ON m.order_id = o.id AND m.tenant_id = o.tenant_id
        WHERE o.tenant_id = %s AND o.id = %s
        GROUP BY o.id
        """,
        (scenario.tenants["first"], created["id"]),
    )
    assert await database.fetchone() == (True, True, True, "pending", 1, -1)
    audit = await scenario.admin.execute(
        """
        SELECT actor_user_id, old_values, new_values FROM public.audit_logs
        WHERE tenant_id = %s AND resource_id = %s AND action = 'order.status.update'
        ORDER BY created_at, id
        """,
        (scenario.tenants["first"], created["id"]),
    )
    assert await audit.fetchall() == [
        (tracking.actors["owner"], {"status": expected}, {"status": target})
        for expected, target in pairwise(TRANSITIONS)
    ]
    assert await scenario.stock(product) == 11


async def test_simultaneous_status_updates_commit_once(tracking_scenario):
    """Authorize both requests and let the order lock admit only one expected-state write."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    updated, other = await asyncio.gather(tracking.transition(detail), tracking.transition(detail, role="admin"))
    assert sorted((updated.status_code, other.status_code)) == [200, 409]
    denied = next(response for response in (updated, other) if response.status_code == 409)
    assert denied.json()["code"] == "STATUS_CONFLICT"
    counts = await scenario.order_counts()
    assert counts["order_status_history"] == counts["audit_logs"] == 2


@pytest.mark.parametrize(("change", "status_code"), [("demoted", 403), ("revoked", 404)])
async def test_status_write_rechecks_staff_after_membership_row_lock(tracking_scenario, change, status_code):
    """Deny a pending update after PostgreSQL observes a committed membership change."""
    tracking = tracking_scenario
    scenario = tracking.orders
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    async with scenario.admin.transaction():
        if change == "demoted":
            await scenario.admin.execute(
                "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
                (tenant, tracking.actors["owner"]),
            )
        else:
            await scenario.admin.execute(
                "UPDATE public.tenant_memberships SET is_active = false WHERE tenant_id = %s AND user_id = %s",
                (tenant, tracking.actors["owner"]),
            )
        pending = asyncio.create_task(tracking.transition(detail))
        await wait_for_runtime_lock(scenario.admin, pending)
    denied = await pending
    assert denied.status_code == status_code, denied.text
    visible = await tracking.client.get(detail, headers=tracking.identity("admin"))
    assert visible.json()["status"] == "pending"
    counts = await scenario.order_counts()
    assert counts["order_status_history"] == counts["audit_logs"] == 1


@pytest.mark.parametrize("table", ["order_status_history", "audit_logs"])
async def test_status_side_effect_failure_rolls_back_order(tracking_scenario, table):
    """Force a single synthetic actor's history or audit write to fail and retry."""
    tracking = tracking_scenario
    scenario = tracking.orders
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    constraint = sql.Identifier(f"tracking_fixture_{uuid4().hex}")
    target = sql.Identifier(table)
    actor_column = sql.Identifier("changed_by" if table == "order_status_history" else "actor_user_id")
    await scenario.admin.execute(
        sql.SQL(
            "ALTER TABLE public.{} ADD CONSTRAINT {} CHECK (tenant_id <> {} OR {} <> {}) NOT VALID",
        ).format(target, constraint, sql.Literal(tenant), actor_column, sql.Literal(tracking.actors["owner"])),
    )
    try:
        failed = await tracking.transition(detail)
        assert failed.status_code == 503, failed.text
        assert failed.json()["code"] == "SERVICE_UNAVAILABLE"
        counts = await scenario.order_counts()
        assert counts["order_status_history"] == counts["audit_logs"] == counts["inventory_movements"] == 1
        read = await tracking.client.get(detail, headers=tracking.identity("owner"))
        assert read.json()["status"] == "pending" and read.json()["payment_status"] == "pending"
        row = await scenario.admin.execute(
            "SELECT confirmed_at FROM public.orders WHERE tenant_id = %s AND id = %s",
            (tenant, order["id"]),
        )
        assert await row.fetchone() == (None,)
        assert await scenario.stock(product) == 11
    finally:
        await scenario.admin.execute(
            sql.SQL("ALTER TABLE public.{} DROP CONSTRAINT {}").format(target, constraint),
        )
    retried = await tracking.transition(detail)
    assert retried.status_code == 200, retried.text


async def test_tracking_pool_has_only_scoped_order_entry_points(tracking_scenario):
    """Verify effective runtime grants and specialized roles against local PostgreSQL."""
    functions = [
        "app_authorization.list_guest_orders(uuid,uuid,timestamptz,uuid,integer)",
        "app_authorization.get_guest_order(uuid,uuid,uuid)",
        "app_authorization.update_order_status(text,uuid,uuid,text,text,text)",
    ]
    async with app.state.database_pool.connection() as connection:
        result = await connection.execute(
            """
            SELECT current_user,
                has_any_column_privilege(current_user, 'public.orders', 'update'),
                has_column_privilege(current_user, 'public.orders', 'creation_token_digest', 'select'),
                has_any_column_privilege(current_user, 'public.order_status_history', 'insert'),
                has_any_column_privilege(current_user, 'public.audit_logs', 'insert'),
                pg_has_role(current_user, 'voxflow_order_reader', 'SET'),
                pg_has_role(current_user, 'voxflow_order_status_writer', 'SET')
            """,
        )
        assert await result.fetchone() == ("voxflow_backend", False, False, False, False, False, False)
        for function in functions:
            permissions = await connection.execute(
                """
                SELECT has_function_privilege(current_user, %s, 'execute'),
                       has_function_privilege('anon', %s, 'execute'),
                       has_function_privilege('authenticated', %s, 'execute')
                """,
                (function,) * 3,
            )
            assert await permissions.fetchone() == (True, False, False)
