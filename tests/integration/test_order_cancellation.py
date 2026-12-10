import asyncio
from datetime import timedelta
from uuid import UUID, uuid4

import httpx
import pytest
from psycopg import sql

from app.main import app
from tests.integration.test_order_tracking import (
    GUEST_ORDERS,
    TrackingScenario,
    confirm_order,
    tracking_scenario,  # noqa: F401
)
from tests.integration.test_orders import (
    ORIGIN,
    OrderGuest,
    OrderScenario,
    order_scenario,  # noqa: F401
    quote_token,
    wait_for_runtime_lock,
)

pytestmark = [pytest.mark.integration, pytest.mark.security]
REASON = "Synthetic cancellation request"
NON_PENDING_PAYMENT_STATES = ("paid", "failed", "refunded", "cancelled")


def guest_headers(guest: OrderGuest) -> dict[str, str]:
    """Build the normal browser proof headers for a guest mutation."""
    return {"Origin": ORIGIN, "X-CSRF-Token": guest.proof}


async def cancellation_preview(guest: OrderGuest, order_id: str) -> str:
    """Return the proof issued for the current guest and order."""
    response = await guest.client.post(f"{GUEST_ORDERS}/{order_id}/cancel/preview", headers=guest_headers(guest))
    assert response.status_code == 200, response.text
    preview = response.json()
    assert set(preview) == {
        "order_id", "order_number", "status", "action", "expires_at", "confirmation_token",
    }
    assert preview["order_id"] == order_id and preview["status"] == "pending" and preview["action"] == "cancel"
    assert response.headers["cache-control"] == "no-store"
    assert preview["confirmation_token"] and preview["expires_at"]
    return preview["confirmation_token"]


async def guest_cancel(
    guest: OrderGuest, order_id: str, token: str, key: UUID, reason: str = REASON, *,
    expected_status: str = "pending",
) -> httpx.Response:
    """Confirm the reviewed cancellation using the exact proof and chosen retry key."""
    return await guest.client.post(
        f"{GUEST_ORDERS}/{order_id}/cancel",
        headers={**guest_headers(guest), "Idempotency-Key": str(key)},
        json={"confirmation_token": token, "expected_status": expected_status, "reason": reason},
    )


async def staff_cancel(
    tracking: TrackingScenario, order_id: str, key: UUID, *, role: str = "owner",
    status: str = "pending", reason: str = REASON, store: str = "first",
) -> httpx.Response:
    """Submit a cancellation with the staff actor's expected status."""
    return await tracking.client.post(
        f"{tracking.staff_collection(store)}/{order_id}/cancel",
        headers={**tracking.identity(role), "Idempotency-Key": str(key)},
        json={"expected_status": status, "reason": reason},
    )


def assert_cancellation(response: httpx.Response, order: dict, previous_status: str) -> None:
    """Verify the private committed cancellation response contains no retry or reason data."""
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result == {
        "id": order["id"], "order_number": order["order_number"], "previous_status": previous_status,
        "status": "cancelled", "payment_method": "simulated_cod", "payment_status": "cancelled",
        "cancelled_at": result["cancelled_at"],
    }
    assert result["cancelled_at"]
    assert REASON not in response.text


def assert_error(response: httpx.Response, status: int, code: str) -> None:
    """Check the public error classification with a private response."""
    assert response.status_code == status, response.text
    assert response.json()["code"] == code
    assert response.headers["cache-control"] == "no-store"
    assert REASON not in response.text


async def cancellation_movements(scenario: OrderScenario, order_id: str) -> list[tuple]:
    """Read the cancellation stock deltas for only the synthetic order."""
    cursor = await scenario.admin.execute(
        """
        SELECT product_id, quantity_change, stock_before, stock_after, performed_by
        FROM public.inventory_movements
        WHERE tenant_id = %s AND order_id = %s AND movement_type = 'cancellation'
        ORDER BY product_id
        """,
        (scenario.tenants["first"], order_id),
    )
    return await cursor.fetchall()


async def test_guest_preview_and_cancel_restore_current_stock_once(order_scenario):  # noqa: F811
    """Keep preview read-only and restore purchased quantities against current balances."""
    scenario = order_scenario
    first = await scenario.product(stock=7)
    second = await scenario.product(stock=6)
    async with scenario.guest() as guest:
        created_token = await quote_token(guest, [(first, 2), (second, 3)])
        creation_key = uuid4()
        created = await guest.confirm(created_token, creation_key)
        assert created.status_code == 201, created.text
        order = created.json()
        before = await scenario.order_counts()
        token = await cancellation_preview(guest, order["id"])
        assert await scenario.order_counts() == before
        assert await scenario.stock(first) == 5 and await scenario.stock(second) == 3

        await scenario.admin.execute(
            "UPDATE public.products SET stock_quantity = 10, is_active = false, price = price + 1 WHERE id = %s",
            (first,),
        )
        cancellation_key = creation_key
        cancelled = await guest_cancel(guest, order["id"], token, cancellation_key, f"  {REASON}  ")
        assert_cancellation(cancelled, order, "pending")
        matching = await guest_cancel(guest, order["id"], token, cancellation_key)
        assert matching.status_code == 200 and matching.json() == cancelled.json()
        changed_reason = await guest_cancel(guest, order["id"], token, cancellation_key, "Changed fixture reason")
        assert_error(changed_reason, 409, "IDEMPOTENCY_CONFLICT")
        changed_status = await guest_cancel(guest, order["id"], token, cancellation_key, expected_status="confirmed")
        assert_error(changed_status, 409, "IDEMPOTENCY_CONFLICT")
        assert_error(await guest_cancel(guest, order["id"], token, uuid4()), 409, "STATUS_CONFLICT")
        preview = await guest.client.post(
            f"{GUEST_ORDERS}/{order['id']}/cancel/preview", headers=guest_headers(guest),
        )
        assert_error(preview, 409, "STATUS_CONFLICT")

        tracked = await guest.client.get(f"{GUEST_ORDERS}/{order['id']}")
        assert tracked.status_code == 200, tracked.text
        assert tracked.json()["status"] == tracked.json()["payment_status"] == "cancelled"
        for field in ("items", "delivery", "currency", "subtotal", "total"):
            assert tracked.json()[field] == order[field]
        assert REASON not in tracked.text
        creation_replay = await guest.confirm(created_token, creation_key)
        assert creation_replay.status_code == 200 and creation_replay.json() == order

    assert await scenario.stock(first) == 12 and await scenario.stock(second) == 6
    assert await cancellation_movements(scenario, order["id"]) == sorted(
        [(first, 2, 10, 12, None), (second, 3, 3, 6, None)],
    )
    product = await scenario.admin.execute("SELECT is_active FROM public.products WHERE id = %s", (first,))
    assert await product.fetchone() == (False,)
    counts = await scenario.order_counts()
    assert counts["orders"] == 1 and counts["order_items"] == 2 and counts["inventory_movements"] == 4
    assert counts["order_status_history"] == counts["audit_logs"] == 2
    attribution = await scenario.admin.execute(
        """
        SELECT h.changed_by_type, h.changed_by, h.reason, a.actor_type, a.actor_user_id,
               a.guest_session_id = o.guest_session_id, h.metadata->>'guest_session_id' = o.guest_session_id::text
        FROM public.orders AS o
        JOIN public.order_status_history AS h ON h.tenant_id = o.tenant_id AND h.order_id = o.id
        JOIN public.audit_logs AS a ON a.tenant_id = o.tenant_id AND a.resource_id = o.id
        WHERE o.tenant_id = %s AND o.id = %s AND h.new_status = 'cancelled' AND a.action = 'order.cancel'
        """,
        (scenario.tenants["first"], order["id"]),
    )
    assert await attribution.fetchall() == [("customer", None, REASON, "customer", None, True, True)]


async def test_cancellation_guest_session_and_proof_scope(order_scenario):  # noqa: F811
    """Deny secret tokens outside their verified guest, order, and operation."""
    scenario = order_scenario
    product = await scenario.product()
    foreign_product = await scenario.product(store="second")
    async with scenario.guest() as original, scenario.guest() as other, scenario.guest("second") as foreign:
        order, order_creation_token, _ = await confirm_order(original, product)
        own_second, _, _ = await confirm_order(original, product)
        foreign_order, _, _ = await confirm_order(foreign, foreign_product)
        token = await cancellation_preview(original, order["id"])
        key = uuid4()
        for guest in (other, foreign):
            denial = await guest.client.post(
                f"{GUEST_ORDERS}/{order['id']}/cancel/preview", headers=guest_headers(guest),
            )
            missing = await guest.client.post(
                f"{GUEST_ORDERS}/{uuid4()}/cancel/preview", headers=guest_headers(guest),
            )
            assert_error(denial, 404, missing.json()["code"])
            existing = own_second["id"] if guest is other else foreign_order["id"]
            assert_error(await guest_cancel(guest, existing, token, key), 404, "NOT_FOUND")
        assert_error(await guest_cancel(original, own_second["id"], token, key), 404, "NOT_FOUND")
        assert_error(await guest_cancel(original, order["id"], order_creation_token, key), 422, "CANCELLATION_INVALID")
        midpoint = len(token) // 2
        replacement = "B" if token[midpoint] == "A" else "A"
        modified = token[:midpoint] + replacement + token[midpoint + 1:]
        for invalid in ("not-a-token", modified):
            assert_error(await guest_cancel(original, order["id"], invalid, key), 422, "CANCELLATION_INVALID")
        assert_cancellation(await guest_cancel(original, order["id"], token, key), order, "pending")
        own_other_token = await cancellation_preview(original, own_second["id"])
        assert_error(
            await guest_cancel(original, own_second["id"], own_other_token, key), 409, "IDEMPOTENCY_CONFLICT",
        )
        foreign_token = await cancellation_preview(foreign, foreign_order["id"])
        assert_cancellation(await guest_cancel(foreign, foreign_order["id"], foreign_token, key), foreign_order, "pending")
        missing = await guest_cancel(original, str(uuid4()), token, key)
        foreign_denial = await guest_cancel(original, foreign_order["id"], token, key)
        assert_error(missing, 404, "NOT_FOUND")
        assert_error(foreign_denial, 404, "NOT_FOUND")
        assert missing.json()["message"] == foreign_denial.json()["message"]

        # Verify the database owner-scope check independently of FastAPI's signed-proof check.
        # The supplied session belongs to original, and the retry key has a committed receipt.
        tenant_id = scenario.tenants["first"]
        session_query = await scenario.admin.execute(
            "SELECT guest_session_id FROM public.orders WHERE tenant_id = %s AND id = %s",
            (tenant_id, order["id"]),
        )
        [session_id] = await session_query.fetchone()
        other_order, _, _ = await confirm_order(other, product)
        other_token = await cancellation_preview(other, other_order["id"])
        assert_error(
            await guest_cancel(other, other_order["id"], other_token, key), 409, "IDEMPOTENCY_CONFLICT",
        )
        async with app.state.database_pool.connection() as connection:
            for target in (other_order["id"], foreign_order["id"], uuid4()):
                result = await connection.execute(
                    """
                    SELECT app_authorization.cancel_guest_order(
                        %s, %s, %s, %s, 'pending', now() + interval '1 minute', %s, %s
                    )
                    """,
                    (tenant_id, session_id, target, key, "a" * 64, REASON),
                )
                assert await result.fetchone() == ({"code": "NOT_FOUND"},)
        ended = await original.client.delete("/api/v1/guest-sessions/current", headers=guest_headers(original))
        assert ended.status_code == 204
        assert (await guest_cancel(original, order["id"], token, key)).status_code == 401
        assert (await original.client.post(
            f"{GUEST_ORDERS}/{order['id']}/cancel/preview", headers=guest_headers(original),
        )).status_code == 401


async def test_guest_cancellation_validates_csrf_key_and_body(order_scenario):  # noqa: F811
    """Require browser proof and an unambiguous, validated confirmation request."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as guest, scenario.guest() as other:
        order, _, _ = await confirm_order(guest, product)
        path = f"{GUEST_ORDERS}/{order['id']}/cancel"
        token = await cancellation_preview(guest, order["id"])
        key = str(uuid4())
        valid_body = {"confirmation_token": token, "expected_status": "pending", "reason": REASON}
        for headers in (
            {"Origin": ORIGIN},
            {"X-CSRF-Token": guest.proof},
            {"Origin": ORIGIN, "X-CSRF-Token": other.proof},
            {"Origin": "https://not-trusted.test", "X-CSRF-Token": guest.proof},
        ):
            denied = await guest.client.post(f"{path}/preview", headers=headers)
            assert denied.status_code == 403, denied.text
            denied = await guest.client.post(path, headers={**headers, "Idempotency-Key": key}, json=valid_body)
            assert denied.status_code == 403, denied.text

        proof = guest_headers(guest)
        for headers in (
            list(proof.items()),
            [*proof.items(), ("Idempotency-Key", "invalid")],
            [*proof.items(), ("Idempotency-Key", key), ("Idempotency-Key", str(uuid4()))],
        ):
            invalid = await guest.client.post(path, headers=headers, json=valid_body)
            assert invalid.status_code == 422, invalid.text

        headers = {**proof, "Idempotency-Key": key}
        for body in (
            {},
            {"confirmation_token": token},
            {"confirmation_token": token, "reason": REASON},
            {**valid_body, "reason": " "},
            {**valid_body, "reason": "two\nlines"},
            {**valid_body, "reason": "x" * 301},
            {**valid_body, "reason": True},
            {**valid_body, "expected_status": "unknown"},
            {**valid_body, "quantity": 1},
            {**valid_body, "payment_status": "cancelled"},
        ):
            invalid = await guest.client.post(path, headers=headers, json=body)
            assert invalid.status_code == 422, invalid.text
            assert REASON not in invalid.text and token not in invalid.text
        mismatch = await guest_cancel(guest, order["id"], token, UUID(key), expected_status="confirmed")
        assert_error(mismatch, 409, "STATUS_CONFLICT")
    assert await cancellation_movements(scenario, order["id"]) == []
    assert await scenario.stock(product) == 11


async def test_guest_cancellation_expiry_allows_only_exact_replay(order_scenario, monkeypatch):  # noqa: F811
    """Reject an unused expired proof without losing the response to a committed retry."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as guest:
        first, _, _ = await confirm_order(guest, product)
        second, _, _ = await confirm_order(guest, product)
        monkeypatch.setattr("app.services.order_cancellation.CANCELLATION_LIFETIME", timedelta(seconds=2))
        stale_token = await cancellation_preview(guest, second["id"])
        token = await cancellation_preview(guest, first["id"])
        key = uuid4()
        cancelled = await guest_cancel(guest, first["id"], token, key)
        assert_cancellation(cancelled, first, "pending")
        await asyncio.sleep(2.1)
        replay = await guest_cancel(guest, first["id"], token, key)
        assert replay.status_code == 200 and replay.json() == cancelled.json()
        assert_error(await guest_cancel(guest, second["id"], stale_token, uuid4()), 409, "CANCELLATION_STALE")
        assert await cancellation_movements(scenario, second["id"]) == []


@pytest.mark.parametrize("role", ["owner", "admin"])
@pytest.mark.parametrize("status", ["pending", "confirmed", "processing"])
async def test_staff_cancellation_authorization_replay_and_attribution(tracking_scenario, role, status):  # noqa: F811
    """Cancel eligible staff orders, record the verified actor and isolate retry identity."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    if status in ("confirmed", "processing"):
        assert (await tracking.transition(detail)).status_code == 200
    if status == "processing":
        assert (await tracking.transition(detail, "confirmed", "processing")).status_code == 200
    key = uuid4()
    assert (await staff_cancel(tracking, order["id"], key, role="staff", status=status)).status_code == 403
    assert (await staff_cancel(tracking, order["id"], key, role="outsider", status=status)).status_code == 404
    assert (await staff_cancel(tracking, order["id"], key, role=role, status=status, store="second")).status_code == 404
    assert (await tracking.client.post(f"{detail}/cancel", json={"reason": REASON})).status_code == 401
    for payload in (
        {"expected_status": status},
        {"expected_status": status, "reason": "x" * 301},
        {"expected_status": status, "reason": REASON, "actor_user_id": str(uuid4())},
        {"expected_status": status, "reason": REASON, "payment_status": "cancelled"},
    ):
        invalid = await tracking.client.post(
            f"{detail}/cancel", headers={**tracking.identity(role), "Idempotency-Key": str(key)}, json=payload,
        )
        assert invalid.status_code == 422, invalid.text
        assert REASON not in invalid.text
    cancelled = await staff_cancel(tracking, order["id"], key, role=role, status=status, reason=f"  {REASON}  ")
    assert_cancellation(cancelled, order, status)
    replay = await staff_cancel(tracking, order["id"], key, role=role, status=status)
    assert replay.status_code == 200 and replay.json() == cancelled.json()
    assert_error(
        await staff_cancel(tracking, order["id"], key, role=role, status="cancelled"), 409, "IDEMPOTENCY_CONFLICT",
    )
    assert_error(
        await staff_cancel(tracking, order["id"], uuid4(), role=role, status="cancelled"), 409, "STATUS_CONFLICT",
    )
    other_role = "admin" if role == "owner" else "owner"
    assert_error(
        await staff_cancel(tracking, order["id"], key, role=other_role, status=status), 409, "IDEMPOTENCY_CONFLICT",
    )
    assert await cancellation_movements(scenario, order["id"]) == [(product, 1, 11, 12, tracking.actors[role])]
    tenant = scenario.tenants["first"]
    history = await scenario.admin.execute(
        """
        SELECT previous_status, new_status, changed_by_type, changed_by, reason
        FROM public.order_status_history WHERE tenant_id = %s AND order_id = %s AND new_status = 'cancelled'
        """,
        (tenant, order["id"]),
    )
    assert await history.fetchall() == [(status, "cancelled", "staff", tracking.actors[role], REASON)]
    audit = await scenario.admin.execute(
        """
        SELECT actor_user_id, old_values, new_values
        FROM public.audit_logs WHERE tenant_id = %s AND resource_id = %s AND action = 'order.cancel'
        """,
        (tenant, order["id"]),
    )
    assert await audit.fetchall() == [(
        tracking.actors[role], {"status": status, "payment_status": "pending"},
        {
            "status": "cancelled", "payment_status": "cancelled", "restored_product_count": 1,
            "restored_unit_count": 1,
        },
    )]
    if status == "processing":
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET is_active = false WHERE tenant_id = %s AND user_id = %s",
            (tenant, tracking.actors[role]),
        )
        assert (await staff_cancel(tracking, order["id"], key, role=role, status=status)).status_code == 404
    else:
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
            (tenant, tracking.actors[role]),
        )
        assert (await staff_cancel(tracking, order["id"], key, role=role, status=status)).status_code == 403


@pytest.mark.parametrize("status", ["confirmed", "processing", "shipped", "delivered"])
async def test_guest_cannot_cancel_after_fulfillment_starts(tracking_scenario, status):  # noqa: F811
    """Reject both a fresh preview and the earlier pending proof for each progressed state."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        detail = f"{tracking.staff_collection()}/{order['id']}"
        for previous, stage in (
            ("pending", "confirmed"), ("confirmed", "processing"), ("processing", "shipped"), ("shipped", "delivered"),
        ):
            transition = await tracking.transition(detail, previous, stage)
            assert transition.status_code == 200, transition.text
            if stage == status:
                break
        preview = await guest.client.post(
            f"{GUEST_ORDERS}/{order['id']}/cancel/preview", headers=guest_headers(guest),
        )
        assert_error(preview, 409, "STATUS_CONFLICT")
        assert_error(await guest_cancel(guest, order["id"], token, uuid4()), 409, "STATUS_CONFLICT")
        assert_error(
            await guest_cancel(guest, order["id"], token, uuid4(), expected_status=status), 409, "STATUS_CONFLICT",
        )
    assert await scenario.stock(product) == 11
    assert await cancellation_movements(scenario, order["id"]) == []


async def test_expired_guest_cannot_cancel_but_staff_can(tracking_scenario):  # noqa: F811
    """Keep guest session expiry independent from eligible staff cancellation."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        await scenario.admin.execute(
            """
            UPDATE public.guest_sessions AS s
            SET created_at = now() - interval '25 hours', expires_at = now() - interval '1 hour'
            FROM public.orders AS o
            WHERE o.tenant_id = %s AND o.id = %s AND o.tenant_id = s.tenant_id AND o.guest_session_id = s.id
            """,
            (scenario.tenants["first"], order["id"]),
        )
        assert (await guest_cancel(guest, order["id"], token, uuid4())).status_code == 401
        assert await scenario.stock(product) == 11
        assert_cancellation(await staff_cancel(tracking, order["id"], uuid4()), order, "pending")
    assert await cancellation_movements(scenario, order["id"]) == [(product, 1, 11, 12, tracking.actors["owner"])]


@pytest.mark.parametrize(("invalid_state", "code"), [
    ("shipped", "STATUS_CONFLICT"), ("delivered", "STATUS_CONFLICT"),
    *((state, "UNSUPPORTED_PAYMENT_STATE") for state in NON_PENDING_PAYMENT_STATES),
    ("overflow", "STOCK_OVERFLOW"), ("mismatched_sale", "RESTORATION_UNAVAILABLE"),
    ("missing_sale", "RESTORATION_UNAVAILABLE"),
])
async def test_denied_cancellation_keeps_the_order_and_stock(tracking_scenario, invalid_state, code):  # noqa: F811
    """Reject ineligible fulfillment, payment or stock state without any partial writes."""
    tracking = tracking_scenario
    scenario = tracking.orders
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    expected_status = "pending"
    if invalid_state in ("shipped", "delivered"):
        for previous, stage in (
            ("pending", "confirmed"), ("confirmed", "processing"), ("processing", "shipped"), ("shipped", "delivered"),
        ):
            assert (await tracking.transition(detail, previous, stage)).status_code == 200
            if stage == invalid_state:
                break
        expected_status = invalid_state
    elif invalid_state in NON_PENDING_PAYMENT_STATES:
        await scenario.admin.execute(
            "UPDATE public.orders SET payment_status = %s WHERE tenant_id = %s AND id = %s",
            (invalid_state, tenant, order["id"]),
        )
    elif invalid_state == "overflow":
        await scenario.admin.execute("UPDATE public.products SET stock_quantity = 2147483647 WHERE id = %s", (product,))
    elif invalid_state == "mismatched_sale":
        await scenario.admin.execute(
            """
            UPDATE public.inventory_movements SET quantity_change = -2, stock_after = stock_before - 2
            WHERE tenant_id = %s AND order_id = %s AND product_id = %s AND movement_type = 'sale'
            """,
            (tenant, order["id"], product),
        )
    else:
        await scenario.admin.execute(
            """
            DELETE FROM public.inventory_movements
            WHERE tenant_id = %s AND order_id = %s AND product_id = %s AND movement_type = 'sale'
            """,
            (tenant, order["id"], product),
        )
    before = await scenario.order_counts()
    stock = await scenario.stock(product)
    assert_error(
        await staff_cancel(tracking, order["id"], uuid4(), status=expected_status), 409, code,
    )
    assert await scenario.order_counts() == before
    assert await scenario.stock(product) == stock
    assert await cancellation_movements(scenario, order["id"]) == []


async def test_concurrent_guest_and_staff_cancellation_restore_once(tracking_scenario):  # noqa: F811
    """Serialize duplicate guest requests and a competing staff cancellation on the same order."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        key = uuid4()
        first, second, staff = await asyncio.gather(
            guest_cancel(guest, order["id"], token, key),
            guest_cancel(guest, order["id"], token, key),
            staff_cancel(tracking, order["id"], uuid4()),
        )
        assert first.status_code == second.status_code
        if staff.status_code == 200:
            assert first.status_code == 409, first.text
        else:
            assert_cancellation(first, order, "pending")
            assert first.json() == second.json()
            assert staff.status_code == 409, staff.text
    assert await scenario.stock(product) == 12
    assert len(await cancellation_movements(scenario, order["id"])) == 1
    counts = await scenario.order_counts()
    assert counts["audit_logs"] == counts["order_status_history"] == 2


@pytest.mark.parametrize(("change", "status_code"), [
    ("status", 409), ("demotion", 403), ("membership_inactive", 404), ("user_inactive", 403),
    ("guest_revocation", 401), ("tenant_inactive", 401),
])
async def test_cancellation_waits_for_concurrent_authorization_or_state_change(
    tracking_scenario, change, status_code,  # noqa: F811
):
    """Recheck committed eligibility after PostgreSQL releases a conflicting lock."""
    tracking = tracking_scenario
    scenario = tracking.orders
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        async with scenario.admin.transaction():
            mutations = {
                "demotion": (
                    "UPDATE public.tenant_memberships SET role = 'staff' WHERE tenant_id = %s AND user_id = %s",
                    (tenant, tracking.actors["owner"]),
                ),
                "membership_inactive": (
                    "UPDATE public.tenant_memberships SET is_active = false WHERE tenant_id = %s AND user_id = %s",
                    (tenant, tracking.actors["owner"]),
                ),
                "user_inactive": (
                    "UPDATE public.users SET is_active = false WHERE id = %s", (tracking.actors["owner"],),
                ),
                "status": (
                    "UPDATE public.orders SET status = 'confirmed', confirmed_at = now() WHERE id = %s", (order["id"],),
                ),
                "guest_revocation": (
                    "UPDATE public.guest_sessions SET status = 'revoked', revoked_at = now() WHERE tenant_id = %s",
                    (tenant,),
                ),
                "tenant_inactive": ("UPDATE public.tenants SET is_active = false WHERE id = %s", (tenant,)),
            }
            query, parameters = mutations[change]
            await scenario.admin.execute(query, parameters)
            if change in ("status", "guest_revocation", "tenant_inactive"):
                pending = asyncio.create_task(guest_cancel(guest, order["id"], token, uuid4()))
            else:
                pending = asyncio.create_task(staff_cancel(tracking, order["id"], uuid4()))
            await wait_for_runtime_lock(scenario.admin, pending)
        denied = await pending
    assert denied.status_code == status_code, denied.text
    assert await scenario.stock(product) == 11
    assert await cancellation_movements(scenario, order["id"]) == []


async def test_staff_adjustment_and_cancellation_share_current_stock_lock(tracking_scenario):  # noqa: F811
    """Preserve both movement balances when a staff adjustment races a restoration."""
    tracking = tracking_scenario
    scenario = tracking.orders
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        adjustment, cancelled = await asyncio.gather(
            tracking.client.post(
                f"/api/v1/tenants/{tenant}/inventory/{product}/adjustments",
                headers={**tracking.identity("owner"), "Idempotency-Key": str(uuid4())},
                json={"movement_type": "adjustment", "quantity_delta": -2, "reason": "Synthetic stock count"},
            ),
            guest_cancel(guest, order["id"], token, uuid4()),
        )
    assert adjustment.status_code == 201, adjustment.text
    assert_cancellation(cancelled, order, "pending")
    [movement] = await cancellation_movements(scenario, order["id"])
    assert (movement[2], movement[3]) in ((11, 12), (9, 10))
    adjustment_balance = (adjustment.json()["stock_before"], adjustment.json()["stock_after"])
    assert (movement[2], movement[3], adjustment_balance) in ((11, 12, (12, 10)), (9, 10, (11, 9)))
    assert await scenario.stock(product) == 10


@pytest.mark.parametrize(("table", "predicate"), [
    ("orders", "status = 'cancelled'"),
    ("products", "stock_quantity > 11"),
    ("inventory_movements", "movement_type = 'cancellation'"),
    ("order_status_history", "new_status = 'cancelled'"),
    ("audit_logs", "action = 'order.cancel'"),
    ("order_cancellation_receipts", "TRUE"),
])
async def test_cancellation_failed_write_rolls_back_and_preserves_key(
    order_scenario, table, predicate,  # noqa: F811
):
    """Fail one isolated write stage and prove an exact retry can commit the whole cancellation."""
    scenario = order_scenario
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
        token = await cancellation_preview(guest, order["id"])
        key = uuid4()
        counts = await scenario.order_counts()
        constraint = sql.Identifier(f"cancellation_fixture_{uuid4().hex}")
        schema = "app_authorization" if table == "order_cancellation_receipts" else "public"
        target = sql.Identifier(schema, table)
        await scenario.admin.execute(
            sql.SQL("ALTER TABLE {} ADD CONSTRAINT {} CHECK (tenant_id <> {} OR NOT ({})) NOT VALID").format(
                target, constraint, sql.Literal(tenant), sql.SQL(predicate),
            ),
        )
        try:
            failed = await guest_cancel(guest, order["id"], token, key)
            assert_error(failed, 503, "SERVICE_UNAVAILABLE")
            assert await scenario.order_counts() == counts
            assert await scenario.stock(product) == 11
            payment = await scenario.admin.execute(
                "SELECT status, payment_status, cancelled_at FROM public.orders WHERE tenant_id = %s AND id = %s",
                (tenant, order["id"]),
            )
            assert await payment.fetchone() == ("pending", "pending", None)
        finally:
            await scenario.admin.execute(
                sql.SQL("ALTER TABLE {} DROP CONSTRAINT {}").format(target, constraint),
            )
        assert_cancellation(await guest_cancel(guest, order["id"], token, key), order, "pending")
        assert await scenario.stock(product) == 12
        assert len(await cancellation_movements(scenario, order["id"])) == 1


async def test_cancellation_runtime_executes_only_scoped_entry_points(order_scenario):  # noqa: F811
    """Verify the restricted pool cannot assume the writer or access receipt data directly."""
    signatures = (
        "app_authorization.preview_guest_order_cancellation(uuid,uuid,uuid)",
        "app_authorization.cancel_guest_order(uuid,uuid,uuid,uuid,text,timestamptz,text,text)",
        "app_authorization.cancel_staff_order(text,uuid,uuid,uuid,text,text)",
    )
    private_signatures = (
        "app_authorization.cancel_guest_order(uuid,uuid,uuid,uuid,timestamptz,text,text)",
        "app_authorization.lock_cancellation_guest(uuid,uuid)",
        "app_authorization.cancel_authorized_order(uuid,uuid,text,uuid,uuid,text,timestamptz,timestamptz,text,text)",
    )
    async with app.state.database_pool.connection() as connection:
        result = await connection.execute(
            """
            SELECT current_user, pg_has_role(current_user, 'voxflow_order_cancellation_writer', 'SET'),
                   has_table_privilege(current_user, 'app_authorization.order_cancellation_receipts', 'select'),
                   has_table_privilege(current_user, 'app_authorization.order_cancellation_receipts', 'insert'),
                   has_table_privilege(current_user, 'app_authorization.order_cancellation_receipts', 'update'),
                   has_table_privilege(current_user, 'app_authorization.order_cancellation_receipts', 'delete'),
                   has_any_column_privilege(current_user, 'public.products', 'update'),
                   has_any_column_privilege(current_user, 'public.orders', 'update'),
                   (SELECT relrowsecurity FROM pg_class
                    WHERE oid = 'app_authorization.order_cancellation_receipts'::regclass)
            """,
        )
        assert await result.fetchone() == ("voxflow_backend", False, False, False, False, False, False, False, True)
        for signature in (*signatures, *private_signatures):
            privileges = await connection.execute(
                """
                SELECT has_function_privilege(current_user, %s, 'execute'),
                       has_function_privilege('anon', %s, 'execute'),
                       has_function_privilege('authenticated', %s, 'execute'),
                       has_function_privilege('service_role', %s, 'execute'),
                       has_function_privilege('voxflow_app', %s, 'execute')
                """,
                (signature,) * 5,
            )
            assert await privileges.fetchone() == (signature in signatures, False, False, False, False)


async def test_cancellation_contends_with_new_purchase(order_scenario):  # noqa: F811
    """Serialize restoration and sale to the same product with both ledger deltas intact."""
    scenario = order_scenario
    product = await scenario.product(stock=2)
    async with scenario.guest() as original, scenario.guest() as buyer:
        order, _, _ = await confirm_order(original, product)
        cancellation = await cancellation_preview(original, order["id"])
        purchase = await quote_token(buyer, [(product, 1)])
        restored, purchased = await asyncio.gather(
            guest_cancel(original, order["id"], cancellation, uuid4()), buyer.confirm(purchase, uuid4()),
        )
    assert_cancellation(restored, order, "pending")
    assert purchased.status_code == 201, purchased.text
    assert await scenario.stock(product) == 1
    rows = await scenario.admin.execute(
        """
        SELECT movement_type, stock_before, stock_after FROM public.inventory_movements
        WHERE tenant_id = %s AND order_id IN (%s, %s) AND (order_id <> %s OR movement_type = 'cancellation')
        """,
        (scenario.tenants["first"], order["id"], purchased.json()["id"], order["id"]),
    )
    balances = {kind: (before, after) for kind, before, after in await rows.fetchall()}
    assert balances in (
        {"cancellation": (1, 2), "sale": (2, 1)},
        {"sale": (1, 0), "cancellation": (0, 1)},
    )


async def test_concurrent_cancellations_of_distinct_overlapping_orders(order_scenario):  # noqa: F811
    """Restore overlapping product sets without deadlocking or losing stock."""
    scenario = order_scenario
    products = [await scenario.product(stock=2) for _ in range(2)]
    async with scenario.guest() as first, scenario.guest() as second:
        first_quote = await quote_token(first, [(product, 1) for product in products])
        second_quote = await quote_token(second, [(product, 1) for product in reversed(products)])
        created = await asyncio.gather(first.confirm(first_quote, uuid4()), second.confirm(second_quote, uuid4()))
        assert all(response.status_code == 201 for response in created), [response.text for response in created]
        first_order, second_order = (response.json() for response in created)
        first_proof = await cancellation_preview(first, first_order["id"])
        second_proof = await cancellation_preview(second, second_order["id"])
        first_result, second_result = await asyncio.gather(
            guest_cancel(first, first_order["id"], first_proof, uuid4()),
            guest_cancel(second, second_order["id"], second_proof, uuid4()),
        )
    assert_cancellation(first_result, first_order, "pending")
    assert_cancellation(second_result, second_order, "pending")
    assert [await scenario.stock(product) for product in products] == [2, 2]
    first_movements = await cancellation_movements(scenario, first_order["id"])
    second_movements = await cancellation_movements(scenario, second_order["id"])
    for product in products:
        assert sorted(
            (before, after) for moved, quantity, before, after, _ in first_movements + second_movements
            if moved == product and quantity == 1
        ) == [(0, 1), (1, 2)]


async def test_simultaneous_staff_cancellations_restore_once(tracking_scenario):  # noqa: F811
    """Apply one cancellation for duplicate owner requests and a competing admin."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    key = uuid4()
    first, retry, admin = await asyncio.gather(
        staff_cancel(tracking, order["id"], key),
        staff_cancel(tracking, order["id"], key),
        staff_cancel(tracking, order["id"], key, role="admin"),
    )
    assert first.status_code == retry.status_code
    if admin.status_code == 200:
        assert_error(first, 409, "IDEMPOTENCY_CONFLICT")
    else:
        assert_cancellation(first, order, "pending")
        assert first.json() == retry.json()
        assert_error(admin, 409, "IDEMPOTENCY_CONFLICT")
    assert await scenario.stock(product) == 12
    assert len(await cancellation_movements(scenario, order["id"])) == 1


async def test_staff_cancellation_contends_with_shipment(tracking_scenario):  # noqa: F811
    """Allow shipment or cancellation to win the lock and reject the conflicting update."""
    tracking = tracking_scenario
    scenario = tracking.orders
    product = await scenario.product()
    async with scenario.guest() as guest:
        order, _, _ = await confirm_order(guest, product)
    detail = f"{tracking.staff_collection()}/{order['id']}"
    assert (await tracking.transition(detail)).status_code == 200
    assert (await tracking.transition(detail, "confirmed", "processing")).status_code == 200
    shipped, cancelled = await asyncio.gather(
        tracking.transition(detail, "processing", "shipped", role="admin"),
        staff_cancel(tracking, order["id"], uuid4(), status="processing"),
    )
    assert sorted((shipped.status_code, cancelled.status_code)) == [200, 409]
    if shipped.status_code == 200:
        assert_error(cancelled, 409, "STATUS_CONFLICT")
        assert await scenario.stock(product) == 11
        assert await cancellation_movements(scenario, order["id"]) == []
    else:
        assert_error(shipped, 409, "STATUS_CONFLICT")
        assert_cancellation(cancelled, order, "processing")
        assert await scenario.stock(product) == 12
        assert len(await cancellation_movements(scenario, order["id"])) == 1
