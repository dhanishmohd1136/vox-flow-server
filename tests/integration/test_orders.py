import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from cryptography.fernet import Fernet
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

from app.main import app

pytestmark = [pytest.mark.integration, pytest.mark.security]
QUOTE = "/api/v1/orders/quote"
CONFIRM = "/api/v1/orders/confirm"
ORIGIN = "https://order-storefront.test"
DELIVERY = {
    "recipient_name": "Synthetic Customer",
    "address_line_1": "10 Fixture Road",
    "city": "Kochi",
    "region": "Kerala",
    "postal_code": "682001",
    "country_code": "IN",
}
ORDER_TABLES = (
    "customers", "orders", "order_items", "inventory_movements", "order_status_history", "audit_logs",
)


@dataclass
class OrderGuest:
    """Keep one independent guest cookie jar and its current CSRF proof."""

    client: httpx.AsyncClient
    proof: str

    async def quote(self, lines: list[tuple[UUID, object]]) -> httpx.Response:
        """Request a server quote for the submitted product IDs and quantities."""
        return await self.client.post(
            QUOTE,
            headers={"Origin": ORIGIN, "X-CSRF-Token": self.proof},
            json={"items": [{"product_id": str(item), "quantity": qty} for item, qty in lines], "delivery": DELIVERY},
        )

    async def confirm(self, token: str, key: UUID) -> httpx.Response:
        """Submit explicit confirmation with the request's UUID idempotency key."""
        return await self.client.post(
            CONFIRM,
            headers={"Origin": ORIGIN, "X-CSRF-Token": self.proof, "Idempotency-Key": str(key)},
            json={"confirmation_token": token},
        )


@dataclass
class OrderScenario:
    """Bundle a local fixture administrator and synthetic tenant and product IDs."""

    admin: psycopg.AsyncConnection
    tenants: dict[str, UUID]

    @asynccontextmanager
    async def guest(self, store: str = "first") -> AsyncIterator[OrderGuest]:
        """Issue a genuine guest cookie for a separate in-process API client."""
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as client:
            created = await client.post(
                "/api/v1/guest-sessions",
                headers={"Origin": ORIGIN, "X-Guest-Session-Init": "1"},
                json={"store_slug": f"order-test-{self.tenants[store]}"},
            )
            assert created.status_code == 201, created.text
            yield OrderGuest(client, created.json()["csrf_token"])

    async def product(
        self, *, store: str = "first", price: str = "19.95", stock: int = 12, active: bool = True,
        currency: str = "INR",
    ) -> UUID:
        """Seed an isolated product with the price and stock required for one case."""
        product_id = uuid4()
        await self.admin.execute(
            """
            INSERT INTO public.products (id, tenant_id, name, slug, sku, price, stock_quantity, is_active, currency)
            VALUES (%s, %s, 'Fixture headset', %s, %s, %s, %s, %s, %s)
            """,
            (
                product_id, self.tenants[store], f"headset-{product_id}", f"SKU-{product_id}",
                Decimal(price), stock, active, currency,
            ),
        )
        return product_id

    async def order_counts(self, store: str = "first") -> dict[str, int]:
        """Count order effects over the current fixture tenant only."""
        counts = {}
        for table in ORDER_TABLES:
            result = await self.admin.execute(
                sql.SQL("SELECT count(*) FROM public.{} WHERE tenant_id = %s").format(sql.Identifier(table)),
                (self.tenants[store],),
            )
            counts[table] = (await result.fetchone())[0]
        return counts

    async def stock(self, product_id: UUID) -> int:
        """Read a synthetic product's committed stock."""
        result = await self.admin.execute(
            "SELECT stock_quantity FROM public.products WHERE id = %s", (product_id,),
        )
        return (await result.fetchone())[0]


@pytest.fixture
async def order_scenario(monkeypatch) -> AsyncIterator[OrderScenario]:
    """Start the actual API with its restricted pool and seed disposable storefronts."""
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for order fixtures")
    destination = conninfo_to_dict(dsn)
    assert (destination.get("host"), destination.get("port"), destination.get("dbname")) == (
        "127.0.0.1", "56322", "postgres",
    )
    monkeypatch.setenv("ORDER_QUOTE_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setenv("GUEST_TRUSTED_ORIGINS", f'["{ORIGIN}"]')
    monkeypatch.setenv("GUEST_ALLOW_INSECURE_LOCAL", "false")
    tenants = {store: uuid4() for store in ("first", "second")}
    async with (
        await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin,
        app.router.lifespan_context(app),
    ):
        assert app.state.database_pool is not None
        try:
            for tenant_id in tenants.values():
                await admin.execute(
                    "INSERT INTO public.tenants (id, name, slug) VALUES (%s, 'Synthetic order fixture', %s)",
                    (tenant_id, f"order-test-{tenant_id}"),
                )
                await admin.execute(
                    "INSERT INTO public.tenant_settings (tenant_id, currency) VALUES (%s, 'INR')",
                    (tenant_id,),
                )
            yield OrderScenario(admin, tenants)
        finally:
            # Preserve committed audit history and its synthetic tenant. Purge
            # only fixtures which never produced an audit record.
            await admin.execute(
                """
                DELETE FROM public.tenants t WHERE t.id = ANY(%s)
                AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.tenant_id = t.id)
                """,
                (list(tenants.values()),),
            )


async def quote_token(guest: OrderGuest, lines: list[tuple[UUID, object]]) -> str:
    """Obtain the opaque token from a successful quote response."""
    quoted = await guest.quote(lines)
    assert quoted.status_code == 200, quoted.text
    return quoted.json()["confirmation_token"]


async def wait_for_runtime_lock(
    admin: psycopg.AsyncConnection, request: asyncio.Task[httpx.Response],
) -> None:
    """Wait until PostgreSQL reports the fixture transaction blocking the API.

    Args:
        admin: Fixture connection currently holding the competing row lock.
        request: Pending API request using a separate restricted connection.
    """
    async with asyncio.timeout(3):
        while not request.done():
            blocked = await admin.execute(
                """
                SELECT EXISTS (
                    SELECT 1 FROM pg_stat_activity AS activity
                    WHERE activity.usename = 'voxflow_backend'
                    AND pg_backend_pid() = ANY(pg_blocking_pids(activity.pid))
                )
                """
            )
            if (await blocked.fetchone())[0]:
                return
            # PostgreSQL caches its activity snapshot for this transaction.
            await admin.execute("SELECT pg_stat_clear_snapshot()")
            await asyncio.sleep(0.01)
    response = await request
    pytest.fail(f"Confirmation completed with HTTP {response.status_code} before waiting for the fixture lock")


async def test_quote_uses_fixed_precision_and_has_no_order_side_effects(order_scenario):
    """Calculate real prices and totals while leaving stock and order tables unchanged."""
    scenario = order_scenario
    first = await scenario.product(price="0.19", stock=5)
    second = await scenario.product(price="2.11", stock=6)
    async with scenario.guest() as guest:
        single = await guest.quote([(first, 3)])
        multi = await guest.quote([(first, 3), (second, 4)])
    assert single.status_code == multi.status_code == 200
    assert single.json()["subtotal"] == "0.57"
    result = multi.json()
    assert result["currency"] == "INR"
    assert result["payment_method"] == "simulated_cod"
    assert result["delivery"]["recipient_name"] == DELIVERY["recipient_name"]
    assert result["subtotal"] == result["total"] == "9.01"
    assert result["shipping_fee"] == result["discount_amount"] == "0.00"
    lines = {line["product_id"]: line for line in result["items"]}
    assert lines[str(first)]["unit_price"] == "0.19"
    assert lines[str(first)]["line_total"] == "0.57"
    assert lines[str(second)]["line_total"] == "8.44"
    assert result["confirmation_token"] and result["quote_id"] and result["expires_at"]
    assert multi.headers["cache-control"] == "no-store"
    assert await scenario.stock(first) == 5
    assert await scenario.stock(second) == 6
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)


@pytest.mark.parametrize("qty", [0, -1, 1.5, True, "2", 101])
async def test_quote_rejects_invalid_quantity(order_scenario, qty):
    """Enforce strictly typed quantity bounds before calculating commercial values."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as guest:
        rejected = await guest.quote([(product, qty)])
    assert rejected.status_code == 422


async def test_quote_rejects_invalid_lines_and_client_associations(order_scenario):
    """Reject empty, oversized, duplicate, malformed and client-enriched input."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as guest:
        headers = {"Origin": ORIGIN, "X-CSRF-Token": guest.proof}
        line = {"product_id": str(product), "quantity": 1}
        for items in ([], [line] * 51, [line, line], [{**line, "product_id": "not-a-uuid"}]):
            response = await guest.client.post(QUOTE, headers=headers, json={"items": items, "delivery": DELIVERY})
            assert response.status_code == 422
        for field in ("tenant_id", "customer_id", "conversation_id", "guest_session_id", "total"):
            response = await guest.client.post(
                QUOTE, headers=headers, json={"items": [line], "delivery": DELIVERY, field: str(uuid4())},
            )
            assert response.status_code == 422
        for delivery in (
            {**DELIVERY, "country_code": "IND"},
            {**DELIVERY, "city": " "},
            {**DELIVERY, "region": "line\nbreak"},
            {**DELIVERY, "unrecognized": "fixture"},
        ):
            response = await guest.client.post(QUOTE, headers=headers, json={"items": [line], "delivery": delivery})
            assert response.status_code == 422
        for proof_header in ({}, {"X-CSRF-Token": "f" * 64}):
            denied = await guest.client.post(
                QUOTE, headers={"Origin": ORIGIN, **proof_header}, json={"items": [line], "delivery": DELIVERY},
            )
            assert denied.status_code == 403
            assert denied.json()["code"] == "CSRF_INVALID"
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)


async def test_quote_rejects_unavailable_products_and_invalid_amounts(order_scenario):
    """Keep missing, inactive and foreign products private and check stock and money bounds."""
    scenario = order_scenario
    inactive = await scenario.product(active=False)
    foreign = await scenario.product(store="second")
    scarce = await scenario.product(stock=1)
    different_currency = await scenario.product(currency="USD")
    expensive = [await scenario.product(price="9999999999.99", stock=100) for _ in range(2)]
    async with scenario.guest() as guest:
        for item in (uuid4(), inactive, foreign):
            response = await guest.quote([(item, 1)])
            assert response.status_code == 404, response.text
            assert response.json()["code"] == "NOT_FOUND"
        insufficient = await guest.quote([(scarce, 2)])
        assert insufficient.status_code == 409, insufficient.text
        assert insufficient.json()["code"] == "INSUFFICIENT_STOCK"
        currency = await guest.quote([(scarce, 1), (different_currency, 1)])
        assert currency.status_code == 404, currency.text
        assert currency.json()["code"] == "NOT_FOUND"
        overflow = await guest.quote([(item, 100) for item in expensive])
        assert overflow.status_code == 422, overflow.text
        assert overflow.json()["code"] == "AMOUNT_LIMIT"
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)


async def test_confirm_creates_order_and_reuses_guest_customer(order_scenario):
    """Verify component records, zero stock, idempotent replay and later customer reuse."""
    scenario = order_scenario
    product = await scenario.product(price="1.95", stock=3)
    another = await scenario.product(price="0.35", stock=2)
    tenant_id = scenario.tenants["first"]
    async with scenario.guest() as guest:
        token = await quote_token(guest, [(product, 3)])
        key = uuid4()
        created = await guest.confirm(token, key)
        assert created.status_code == 201, created.text
        assert created.headers["cache-control"] == "no-store"
        assert token not in created.text
        await scenario.admin.execute(
            "UPDATE public.products SET price = price + 1, name = 'Renamed fixture' WHERE id = %s",
            (product,),
        )
        await scenario.admin.execute(
            "UPDATE public.orders SET status = 'confirmed', confirmed_at = now() WHERE tenant_id = %s AND id = %s",
            (tenant_id, created.json()["id"]),
        )
        replay = await guest.confirm(token, key)
        assert replay.status_code == 200, replay.text
        assert replay.json() == created.json()
        different_key = await guest.confirm(token, uuid4())
        assert different_key.status_code == 409, different_key.text
        next_token = await quote_token(guest, [(another, 1)])
        wrong_replay = await guest.confirm(next_token, key)
        assert wrong_replay.status_code == 409, wrong_replay.text
        next_order = await guest.confirm(next_token, uuid4())
        assert next_order.status_code == 201, next_order.text
    order = created.json()
    assert order["status"] == order["payment_status"] == "pending"
    assert order["payment_method"] == "simulated_cod"
    assert order["total"] == "5.85"
    assert order["order_number"] == f"VF-{UUID(order['id']).hex.upper()}"
    assert order["order_number"] != next_order.json()["order_number"]
    assert await scenario.stock(product) == 0
    assert await scenario.stock(another) == 1
    counts = await scenario.order_counts()
    assert counts == dict.fromkeys(ORDER_TABLES, 2) | {"customers": 1}
    slugs = await scenario.admin.execute(
        """
        SELECT count(DISTINCT customer_id), count(DISTINCT guest_session_id),
               bool_and(conversation_id IS NULL), bool_and(source = 'website'),
               bool_and(shipping_address->>'recipient_name' = %s),
               bool_and(customer_snapshot->>'full_name' = %s)
        FROM public.orders WHERE tenant_id = %s
        """,
        (DELIVERY["recipient_name"], DELIVERY["recipient_name"], tenant_id),
    )
    assert await slugs.fetchone() == (1, 1, True, True, True, True)
    line = await scenario.admin.execute(
        "SELECT product_name, product_sku, unit_price, quantity, line_total FROM public.order_items "
        "WHERE tenant_id = %s AND product_id = %s",
        (tenant_id, product),
    )
    assert await line.fetchone() == ("Fixture headset", f"SKU-{product}", Decimal("1.95"), 3, Decimal("5.85"))
    movement = await scenario.admin.execute(
        "SELECT movement_type, quantity_change, stock_before, stock_after FROM public.inventory_movements "
        "WHERE tenant_id = %s AND product_id = %s",
        (tenant_id, product),
    )
    assert await movement.fetchone() == ("sale", -3, 3, 0)
    history = await scenario.admin.execute(
        """
        SELECT count(*) FROM public.order_status_history
        WHERE tenant_id = %s AND previous_status IS NULL AND new_status = 'pending'
        AND changed_by_type = 'customer' AND metadata ? 'guest_session_id'
        """,
        (tenant_id,),
    )
    assert await history.fetchone() == (2,)
    audit = await scenario.admin.execute(
        """
        SELECT count(*) FROM public.audit_logs AS a
        JOIN public.orders AS o
          ON o.tenant_id = a.tenant_id AND o.id = a.resource_id AND o.guest_session_id = a.guest_session_id
        WHERE a.tenant_id = %s AND a.actor_type = 'customer' AND a.actor_user_id IS NULL
            AND a.action = 'order.create' AND a.resource_type = 'order'
        """,
        (tenant_id,),
    )
    assert await audit.fetchone() == (2,)


@pytest.mark.parametrize("guest_state", ["missing", "invalid", "expired", "revoked", "inactive_tenant"])
async def test_quote_and_confirm_reject_unusable_guest(order_scenario, guest_state):
    """Require an active guest credential for quotes, confirms and replays."""
    scenario = order_scenario
    tenant = scenario.tenants["first"]
    item = await scenario.product()
    async with scenario.guest() as guest:
        token = await quote_token(guest, [(item, 1)])
        if guest_state == "missing":
            guest.client.cookies.clear()
        elif guest_state == "invalid":
            cookie_name = next(iter(guest.client.cookies.keys()))
            guest.client.cookies.clear()
            guest.client.cookies.set(cookie_name, "x" * 43)
        elif guest_state == "expired":
            await scenario.admin.execute(
                """
                UPDATE public.guest_sessions
                SET created_at = now() - interval '25 hours', expires_at = now() - interval '1 hour'
                WHERE tenant_id = %s
                """,
                (tenant,),
            )
        elif guest_state == "revoked":
            ended = await guest.client.delete(
                "/api/v1/guest-sessions/current", headers={"Origin": ORIGIN, "X-CSRF-Token": guest.proof},
            )
            assert ended.status_code == 204
        else:
            await scenario.admin.execute("UPDATE public.tenants SET is_active = false WHERE id = %s", (tenant,))
        assert (await guest.quote([(item, 1)])).status_code == 401
        assert (await guest.confirm(token, uuid4())).status_code == 401
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)


async def test_order_confirmation_checks_proof_header_body_and_token(order_scenario):
    """Require CSRF, a valid key and an out-of-band authenticated token."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as guest:
        token = await quote_token(guest, [(product, 1)])
        key = str(uuid4())
        for headers in (
            {"Origin": ORIGIN, "Idempotency-Key": key},
            {"Origin": ORIGIN, "Idempotency-Key": key, "X-CSRF-Token": "f" * 64},
            {"Origin": "https://untrusted.test", "Idempotency-Key": key, "X-CSRF-Token": guest.proof},
        ):
            denied = await guest.client.post(CONFIRM, headers=headers, json={"confirmation_token": token})
            assert denied.status_code == 403
            assert denied.json()["code"] == "CSRF_INVALID"
        headers = {"Origin": ORIGIN, "X-CSRF-Token": guest.proof, "Idempotency-Key": key}
        for payload in ({}, {"confirmation_token": token, "quantity": 2}, {"confirmation_token": token, "total": "0.01"}):
            denied = await guest.client.post(CONFIRM, headers=headers, json=payload)
            assert denied.status_code == 422
        for bad_key in (None, "not-a-uuid"):
            invalid_headers = dict(headers)
            if bad_key is None:
                del invalid_headers["Idempotency-Key"]
            else:
                invalid_headers["Idempotency-Key"] = bad_key
            denied = await guest.client.post(CONFIRM, headers=invalid_headers, json={"confirmation_token": token})
            assert denied.status_code == 422
        duplicated_headers = [*headers.items(), ("Idempotency-Key", str(uuid4()))]
        denied = await guest.client.post(CONFIRM, headers=duplicated_headers, json={"confirmation_token": token})
        assert denied.status_code == 422
        middle = len(token) // 2
        altered = ("A" if token[middle] != "A" else "B").join((token[:middle], token[middle + 1:]))
        rejected = await guest.confirm(altered, uuid4())
        assert rejected.status_code == 422
        assert rejected.json()["code"] == "QUOTE_INVALID"
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)


async def test_order_token_does_not_authorize_other_guests(order_scenario):
    """Reject confirmation and replay across session and storefront scopes."""
    scenario = order_scenario
    product = await scenario.product()
    async with scenario.guest() as owner, scenario.guest() as same_store, scenario.guest("second") as other_store:
        token = await quote_token(owner, [(product, 1)])
        key = uuid4()
        for guest in (same_store, other_store):
            denied = await guest.confirm(token, key)
            assert denied.status_code == 422, denied.text
            assert denied.json()["code"] == "QUOTE_INVALID"
        assert (await owner.confirm(token, key)).status_code == 201
        for guest in (same_store, other_store):
            denied = await guest.confirm(token, key)
            assert denied.status_code == 422, denied.text
            assert denied.json()["code"] == "QUOTE_INVALID"
        ended = await owner.client.delete(
            "/api/v1/guest-sessions/current", headers={"Origin": ORIGIN, "X-CSRF-Token": owner.proof},
        )
        assert ended.status_code == 204
        assert (await owner.confirm(token, key)).status_code == 401
    assert (await scenario.order_counts())["orders"] == 1
    assert await scenario.order_counts("second") == dict.fromkeys(ORDER_TABLES, 0)


async def test_idempotency_key_is_tenant_scoped_with_original_guest_replay(order_scenario):
    """Keep a shared retry key private within a tenant and independent across tenants."""
    scenario = order_scenario
    first = await scenario.product()
    second = await scenario.product(store="second")
    key = uuid4()
    async with scenario.guest() as owner, scenario.guest() as same_store, scenario.guest("second") as other_store:
        owner_token = await quote_token(owner, [(first, 1)])
        same_store_token = await quote_token(same_store, [(first, 1)])
        other_store_token = await quote_token(other_store, [(second, 1)])
        created = await owner.confirm(owner_token, key)
        denied = await same_store.confirm(same_store_token, key)
        isolated = await other_store.confirm(other_store_token, key)
    assert created.status_code == isolated.status_code == 201
    assert denied.status_code == 409, denied.text
    assert denied.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert created.json()["id"] not in denied.text
    assert created.json()["id"] != isolated.json()["id"]
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 1)
    assert await scenario.order_counts("second") == dict.fromkeys(ORDER_TABLES, 1)


async def test_quote_expiry_does_not_prevent_exact_order_replay(order_scenario, monkeypatch):
    """Allow the authorized replay after TTL but reject an unused expired quote."""
    scenario = order_scenario
    product = await scenario.product()
    monkeypatch.setattr("app.services.orders.QUOTE_LIFETIME", timedelta(seconds=2))
    async with scenario.guest() as guest:
        expired_token = await quote_token(guest, [(product, 1)])
        committed_token = await quote_token(guest, [(product, 1)])
        key = uuid4()
        created = await guest.confirm(committed_token, key)
        assert created.status_code == 201, created.text
        await asyncio.sleep(2.15)
        replay = await guest.confirm(committed_token, key)
        assert replay.status_code == 200, replay.text
        assert replay.json() == created.json()
        rejected = await guest.confirm(expired_token, uuid4())
        assert rejected.status_code == 409, rejected.text
        assert rejected.json()["code"] == "QUOTE_STALE"
    assert (await scenario.order_counts())["orders"] == 1


@pytest.mark.parametrize("stock", [1, 2])
async def test_concurrent_different_guest_orders_respect_stock(order_scenario, stock):
    """Serialize different guests on the product without rejecting available stock."""
    scenario = order_scenario
    product = await scenario.product(stock=stock)
    async with scenario.guest() as first, scenario.guest() as second:
        first_token = await quote_token(first, [(product, 1)])
        second_token = await quote_token(second, [(product, 1)])
        results = await asyncio.gather(first.confirm(first_token, uuid4()), second.confirm(second_token, uuid4()))
    assert sorted(result.status_code for result in results) == ([201, 409] if stock == 1 else [201, 201])
    if stock == 1:
        failed = next(result for result in results if result.status_code == 409)
        assert failed.json()["code"] == "INSUFFICIENT_STOCK"
    assert await scenario.stock(product) == 0
    assert (await scenario.order_counts())["orders"] == stock


async def test_concurrent_overlapping_product_sets_and_exact_replay(order_scenario):
    """Persist reverse-order overlapping carts and deduplicate simultaneous exact confirmation."""
    scenario = order_scenario
    first_product = await scenario.product(stock=2)
    second_product = await scenario.product(stock=2)
    async with scenario.guest() as first, scenario.guest() as second:
        token_a = await quote_token(first, [(first_product, 1), (second_product, 1)])
        token_b = await quote_token(second, [(second_product, 1), (first_product, 1)])
        key = uuid4()
        replies = await asyncio.gather(
            first.confirm(token_a, key), second.confirm(token_b, uuid4()), first.confirm(token_a, key),
        )
    assert sorted(response.status_code for response in replies) == [200, 201, 201]
    assert replies[0].json() == replies[2].json()
    assert await scenario.stock(first_product) == await scenario.stock(second_product) == 0
    assert (await scenario.order_counts())["orders"] == 2


@pytest.mark.parametrize("change", ["price", "product_deactivation", "currency", "guest_revocation", "tenant_deactivation"])
async def test_confirmation_rechecks_commercial_values_and_authorization(order_scenario, change):
    """Observe fixture updates that commit ahead of row-lock acquisition."""
    scenario = order_scenario
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    statements = {
        "price": ("UPDATE public.products SET price = price + 1 WHERE id = %s", product),
        "product_deactivation": ("UPDATE public.products SET is_active = false WHERE id = %s", product),
        "currency": ("UPDATE public.tenant_settings SET currency = 'USD' WHERE tenant_id = %s", tenant),
        "guest_revocation": (
            "UPDATE public.guest_sessions SET status = 'revoked', revoked_at = now() WHERE tenant_id = %s",
            tenant,
        ),
        "tenant_deactivation": ("UPDATE public.tenants SET is_active = false WHERE id = %s", tenant),
    }
    async with scenario.guest() as guest:
        token = await quote_token(guest, [(product, 1)])
        async with scenario.admin.transaction():
            statement, identifier = statements[change]
            await scenario.admin.execute(statement, (identifier,))
            confirmation = asyncio.create_task(guest.confirm(token, uuid4()))
            await wait_for_runtime_lock(scenario.admin, confirmation)
        denied = await confirmation
    if change in ("guest_revocation", "tenant_deactivation"):
        assert denied.status_code == 401, denied.text
    else:
        assert denied.status_code == 409, denied.text
        assert denied.json()["code"] == "QUOTE_STALE"
    assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)
    assert await scenario.stock(product) == 12


@pytest.mark.parametrize(
    ("table", "condition"),
    [
        ("customers", "TRUE"),
        ("guest_sessions", "customer_id IS NOT NULL"),
        ("orders", "TRUE"),
        ("order_items", "TRUE"),
        ("products", "stock_quantity <> 12"),
        ("inventory_movements", "TRUE"),
        ("order_status_history", "TRUE"),
        ("audit_logs", "TRUE"),
    ],
)
async def test_confirm_rolls_back_every_write_stage(order_scenario, table, condition):
    """Force a fixture-only write failure and assert the same key can subsequently succeed."""
    scenario = order_scenario
    tenant = scenario.tenants["first"]
    product = await scenario.product()
    constraint = sql.Identifier(f"order_fixture_{uuid4().hex}")
    target = sql.Identifier(table)
    async with scenario.guest() as guest:
        token = await quote_token(guest, [(product, 2)])
        key = uuid4()
        create = sql.SQL(
            "ALTER TABLE public.{} ADD CONSTRAINT {} CHECK (NOT (tenant_id = {} AND ({}))) NOT VALID",
        ).format(target, constraint, sql.Literal(tenant), sql.SQL(condition))
        await scenario.admin.execute(create)
        try:
            failed = await guest.confirm(token, key)
            assert failed.status_code == 503, failed.text
            assert await scenario.order_counts() == dict.fromkeys(ORDER_TABLES, 0)
            assert await scenario.stock(product) == 12
            session = await scenario.admin.execute(
                "SELECT customer_id FROM public.guest_sessions WHERE tenant_id = %s", (tenant,),
            )
            assert await session.fetchone() == (None,)
        finally:
            await scenario.admin.execute(
                sql.SQL("ALTER TABLE public.{} DROP CONSTRAINT {}").format(target, constraint),
            )
        retried = await guest.confirm(token, key)
        assert retried.status_code == 201, retried.text
    assert await scenario.stock(product) == 10


async def test_order_runtime_role_only_executes_scoped_functions(order_scenario):
    """Verify effective role membership, direct table restrictions and function ACLs."""
    async with app.state.database_pool.connection() as connection:
        result = await connection.execute(
            """
            SELECT current_user,
                   pg_has_role(current_user, 'voxflow_order_writer', 'SET'),
                   has_column_privilege(current_user, 'public.guest_sessions', 'session_token_hash', 'select'),
                   has_column_privilege(current_user, 'public.orders', 'creation_token_digest', 'select'),
                   has_function_privilege(current_user,
                     'app_authorization.lock_order_guest(uuid,uuid)', 'execute'),
                   has_function_privilege(current_user,
                     'app_authorization.quote_guest_order(uuid,uuid,uuid[])', 'execute'),
                   has_function_privilege(current_user,
                     'app_authorization.confirm_guest_order(uuid,uuid,uuid,jsonb,text)', 'execute')
            """,
        )
        assert await result.fetchone() == ("voxflow_backend", False, False, False, False, True, True)
        for table in ("products", "guest_sessions", *ORDER_TABLES):
            grants = await connection.execute(
                """
                SELECT has_any_column_privilege(current_user, %s, 'insert'),
                       has_any_column_privilege(current_user, %s, 'update'),
                       has_table_privilege(current_user, %s, 'delete')
                """,
                (f"public.{table}",) * 3,
            )
            assert await grants.fetchone() == (False, False, False)
    grants = await order_scenario.admin.execute(
        """
        SELECT count(*) FILTER (WHERE has_function_privilege(r.oid, p.oid, 'execute'))
        FROM pg_roles r CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'app_authorization'
          AND p.proname IN ('quote_guest_order', 'confirm_guest_order')
          AND r.rolname IN ('anon', 'authenticated', 'service_role', 'voxflow_app')
        """,
    )
    assert await grants.fetchone() == (0,)
    staff_columns = await order_scenario.admin.execute(
        """
        SELECT has_column_privilege('voxflow_app', 'public.orders', 'order_number', 'select'),
               has_column_privilege('voxflow_app', 'public.orders', 'creation_token_digest', 'select')
        """,
    )
    assert await staff_columns.fetchone() == (True, False)
    writer = await order_scenario.admin.execute(
        """
        SELECT rolcanlogin, rolsuper, rolbypassrls
        FROM pg_roles WHERE rolname = 'voxflow_order_writer'
        """,
    )
    assert await writer.fetchone() == (False, False, False)


async def test_order_confirmation_and_staff_adjustment_share_the_stock_lock(order_scenario, monkeypatch):
    """Prevent manual adjustment and guest sale from both spending the last unit."""
    from app.api.auth import ClerkIdentity, require_clerk_identity

    scenario = order_scenario
    tenant = scenario.tenants["first"]
    product = await scenario.product(stock=1)
    user = uuid4()
    actor = f"user_{user.hex}"

    def fixture_clerk_identity() -> ClerkIdentity:
        """Return the synthetic staff identity for the adjustment route."""
        return ClerkIdentity(clerk_user_id=actor)

    monkeypatch.setitem(app.dependency_overrides, require_clerk_identity, fixture_clerk_identity)
    await scenario.admin.execute(
        "INSERT INTO public.users (id, clerk_user_id, email) VALUES (%s, %s, %s)",
        (user, actor, f"{user}@example.invalid"),
    )
    try:
        await scenario.admin.execute(
            "INSERT INTO public.tenant_memberships (tenant_id, user_id, role) VALUES (%s, %s, 'owner')",
            (tenant, user),
        )
        async with (
            scenario.guest() as guest,
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as staff,
        ):
            token = await quote_token(guest, [(product, 1)])
            adjusted, confirmed = await asyncio.gather(
                staff.post(
                    f"/api/v1/tenants/{tenant}/inventory/{product}/adjustments",
                    headers={"Idempotency-Key": str(uuid4())},
                    json={"movement_type": "adjustment", "quantity_delta": -1, "reason": "Fixture stock count"},
                ),
                guest.confirm(token, uuid4()),
            )
        assert sorted((adjusted.status_code, confirmed.status_code)) == [201, 409]
        assert await scenario.stock(product) == 0
        assert (await scenario.order_counts())["inventory_movements"] == 1
    finally:
        await scenario.admin.execute(
            """
            DELETE FROM public.users u WHERE u.id = %s
            AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.actor_user_id = u.id)
            """,
            (user,),
        )
