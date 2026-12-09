import asyncio
import hashlib
import os
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from app.core.guest_auth import LOCAL_COOKIE, SECURE_COOKIE
from app.main import app

pytestmark = [pytest.mark.integration, pytest.mark.security]

SESSIONS = "/api/v1/guest-sessions"
CURRENT = f"{SESSIONS}/current"
ORIGIN = "https://storefront.test"
INIT_HEADERS = {"Origin": ORIGIN, "X-Guest-Session-Init": "1"}


@dataclass
class GuestScenario:
    """Provide isolated storefront fixtures and an anonymous HTTPS API client."""

    admin: psycopg.AsyncConnection
    client: httpx.AsyncClient
    stores: dict[str, UUID]

    def slug(self, store: str = "first") -> str:
        """Return the public slug for the named synthetic storefront."""
        return f"guest-test-{self.stores[store]}"

    async def start(self, store: str = "first", headers: httpx.Headers | dict[str, str] | None = None) -> httpx.Response:
        """Initialize a guest session using the browser issuance contract."""
        return await self.client.post(
            SESSIONS, json={"store_slug": self.slug(store)}, headers=INIT_HEADERS if headers is None else headers,
        )


@pytest.fixture
async def guest_scenario(monkeypatch) -> AsyncIterator[GuestScenario]:
    """Use the real restricted pool with test-only storefront fixtures."""
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for guest fixtures")
    destination = conninfo_to_dict(dsn)
    assert (destination.get("host"), destination.get("port"), destination.get("dbname")) == (
        "127.0.0.1", "56322", "postgres",
    )
    monkeypatch.setenv("GUEST_TRUSTED_ORIGINS", f'["{ORIGIN}"]')
    monkeypatch.setenv("GUEST_ALLOW_INSECURE_LOCAL", "false")
    stores = {name: uuid4() for name in ("first", "second", "inactive")}
    async with (
        await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin,
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as client,
    ):
        assert app.state.database_pool is not None
        scenario = GuestScenario(admin, client, stores)
        try:
            for name, tenant_id in stores.items():
                await admin.execute(
                    "INSERT INTO public.tenants (id, name, slug, is_active) VALUES (%s, %s, %s, %s)",
                    (tenant_id, "Synthetic guest fixture", scenario.slug(name), name != "inactive"),
                )
            yield scenario
        finally:
            await admin.execute("DELETE FROM public.tenants WHERE id = ANY(%s)", (list(stores.values()),))


async def test_guest_create_reuse_and_current(guest_scenario):
    """Verify cookie issuance, hashed storage, and fixed lifetime without Clerk."""
    scenario = guest_scenario
    created = await scenario.start()
    assert created.status_code == 201, created.text
    token = scenario.client.cookies[SECURE_COOKIE]
    assert len(token) == 43
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    assert set(created.json()) == {"store_slug", "expires_at", "csrf_token"}
    assert token not in created.text
    assert digest not in created.text
    assert created.headers["Cache-Control"] == "no-store"
    cookie = created.headers["Set-Cookie"].lower()
    assert all(attribute in cookie for attribute in ("httponly", "secure", "samesite=lax", "path=/", "expires="))
    assert "domain=" not in cookie
    assert 86_390 <= int(cookie.split("max-age=")[1].split(";")[0]) <= 86_400

    row_result = await scenario.admin.execute(
        """
        SELECT customer_id, session_token_hash, status, last_activity_at,
               expires_at - created_at = interval '24 hours',
               EXISTS (SELECT 1 FROM public.customers WHERE tenant_id = %s),
               EXISTS (SELECT 1 FROM public.tenant_memberships WHERE tenant_id = %s)
        FROM public.guest_sessions WHERE tenant_id = %s
        """,
        (scenario.stores["first"],) * 3,
    )
    assert row_result.rowcount == 1
    row = await row_result.fetchone()
    assert row[:3] == (None, digest, "active")
    assert row[4:] == (True, False, False)

    reused = await scenario.start()
    assert reused.status_code == 200
    assert reused.json() == created.json()
    assert "set-cookie" not in reused.headers
    current = await scenario.client.get(CURRENT)
    assert current.status_code == 200
    assert current.json() == created.json()
    updated = await scenario.admin.execute(
        "SELECT last_activity_at FROM public.guest_sessions WHERE tenant_id = %s", (scenario.stores["first"],),
    )
    assert updated.rowcount == 1
    assert (await updated.fetchone())[0] > row[3]


@pytest.mark.parametrize("kind", ["missing", "malformed", "unknown", "expired", "revoked", "inactive"])
async def test_guest_invalid_credentials(guest_scenario, kind):
    """Reject unusable credentials and allow fresh issuance for eligible stores."""
    scenario = guest_scenario
    cookie = None
    if kind == "malformed":
        cookie = "malformed"
    elif kind == "unknown":
        cookie = secrets.token_urlsafe(32)
    elif kind in ("expired", "revoked", "inactive"):
        assert (await scenario.start()).status_code == 201
        cookie = scenario.client.cookies[SECURE_COOKIE]
        tenant_id = scenario.stores["first"]
        if kind == "expired":
            await scenario.admin.execute(
                """
                UPDATE public.guest_sessions
                SET created_at = now() - interval '25 hours', expires_at = now() - interval '1 hour'
                WHERE tenant_id = %s
                """,
                (tenant_id,),
            )
        elif kind == "revoked":
            await scenario.admin.execute(
                "UPDATE public.guest_sessions SET status = 'revoked', revoked_at = now() WHERE tenant_id = %s",
                (tenant_id,),
            )
        else:
            await scenario.admin.execute("UPDATE public.tenants SET is_active = false WHERE id = %s", (tenant_id,))
    headers = {"Cookie": f"{SECURE_COOKIE}={cookie}"} if cookie else {}
    response = await scenario.client.get(CURRENT, headers=headers)
    assert response.status_code == 401
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert "www-authenticate" not in response.headers
    renewed = await scenario.start(headers={**INIT_HEADERS, **headers})
    if kind == "inactive":
        assert renewed.status_code == 404
    else:
        assert renewed.status_code == 201
        assert scenario.client.cookies[SECURE_COOKIE] != cookie


async def test_guest_cross_store_conflict(guest_scenario):
    """Keep an existing credential scoped to its own storefront."""
    scenario = guest_scenario
    assert (await scenario.start("inactive")).status_code == 404
    created = await scenario.start()
    assert created.status_code == 201
    conflict = await scenario.start("second")
    assert conflict.status_code == 409
    assert "set-cookie" not in conflict.headers
    rows = await scenario.admin.execute(
        "SELECT count(*) FROM public.guest_sessions WHERE tenant_id = %s", (scenario.stores["second"],),
    )
    assert await rows.fetchone() == (0,)
    assert (await scenario.client.get(CURRENT)).json() == created.json()


async def test_guest_csrf_and_revocation(guest_scenario):
    """Require trusted origin and cookie-bound proof for revocation."""
    scenario = guest_scenario
    duplicate_init = httpx.Headers([*INIT_HEADERS.items(), ("X-Guest-Session-Init", "1")])
    for headers in ({}, {"Origin": ORIGIN}, {**INIT_HEADERS, "Origin": "https://foreign.test"}, duplicate_init):
        response = await scenario.start(headers=headers)
        assert response.status_code == 403
        assert "set-cookie" not in response.headers

    created = await scenario.start()
    assert created.status_code == 201
    token = scenario.client.cookies[SECURE_COOKIE]
    proof = created.json()["csrf_token"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as other:
        other_created = await other.post(SESSIONS, json={"store_slug": scenario.slug()}, headers=INIT_HEADERS)
    assert other_created.status_code == 201
    other_proof = other_created.json()["csrf_token"]
    for headers in (
        {"Origin": ORIGIN},
        {"X-CSRF-Token": proof},
        {"Origin": "https://foreign.test", "X-CSRF-Token": proof},
        {"Origin": ORIGIN, "X-CSRF-Token": other_proof},
    ):
        assert (await scenario.client.delete(CURRENT, headers=headers)).status_code == 403

    revoked = await scenario.client.delete(CURRENT, headers={"Origin": ORIGIN, "X-CSRF-Token": proof})
    assert revoked.status_code == 204
    assert revoked.content == b""
    assert "max-age=0" in revoked.headers["set-cookie"].lower()
    replay = await scenario.client.get(CURRENT, headers={"Cookie": f"{SECURE_COOKIE}={token}"})
    assert replay.status_code == 401


async def test_guest_concurrent_revocation(guest_scenario):
    """Serialize operations so two requests cannot revoke the same session."""
    scenario = guest_scenario
    created = await scenario.start()
    assert created.status_code == 201
    headers = {
        "Origin": ORIGIN,
        "X-CSRF-Token": created.json()["csrf_token"],
        "Cookie": f"{SECURE_COOKIE}={scenario.client.cookies[SECURE_COOKIE]}",
    }
    responses = await asyncio.gather(*(scenario.client.delete(CURRENT, headers=headers) for _ in range(2)))
    assert sorted(response.status_code for response in responses) == [204, 401]
    row = await scenario.admin.execute(
        "SELECT status, revoked_at IS NOT NULL FROM public.guest_sessions WHERE tenant_id = %s",
        (scenario.stores["first"],),
    )
    assert await row.fetchone() == ("revoked", True)


async def test_guest_runtime_permissions(guest_scenario):
    """Confirm restricted login can use only the intended guest operations."""
    async with app.state.database_pool.connection() as connection:
        grants = await connection.execute(
            """
            SELECT current_user,
                   has_column_privilege(current_user, 'public.guest_sessions', 'session_token_hash', 'select'),
                   has_any_column_privilege(current_user, 'public.guest_sessions', 'insert'),
                   has_any_column_privilege(current_user, 'public.guest_sessions', 'update'),
                   has_table_privilege(current_user, 'public.guest_sessions', 'delete'),
                   pg_has_role(current_user, 'voxflow_guest_session_writer', 'SET'),
                   has_function_privilege(current_user, 'app_authorization.create_guest_session(text,text)', 'execute'),
                   has_function_privilege(current_user,
                       'app_authorization.access_guest_session(text,text,boolean)', 'execute')
            """,
        )
        assert await grants.fetchone() == ("voxflow_backend", False, False, False, False, False, True, True)


async def test_guest_issuance_limit_preserves_existing_session(guest_scenario, monkeypatch):
    """Limit new issuance and keep existing sessions usable during throttling."""
    monkeypatch.setattr("app.api.guest_sessions.ISSUANCE_LIMIT", 1)
    scenario = guest_scenario
    assert (await scenario.start()).status_code == 201
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as other:
        limited = await other.post(
            SESSIONS,
            json={"store_slug": scenario.slug()},
            headers={**INIT_HEADERS, "X-Forwarded-For": "203.0.113.1"},
        )
    assert limited.status_code == 429
    assert 1 <= int(limited.headers["retry-after"]) <= 60
    assert "set-cookie" not in limited.headers
    assert (await scenario.start()).status_code == 200


async def test_guest_loopback_cookie_opt_in(guest_scenario, monkeypatch):
    """Use the development cookie only on explicitly enabled loopback HTTP."""
    scenario = guest_scenario
    monkeypatch.setattr(app.state.guest_settings, "guest_allow_insecure_local", True)
    for host, expected_name in (("localhost", LOCAL_COOKIE), ("api.test", SECURE_COOKIE)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=f"http://{host}") as client:
            response = await client.post(SESSIONS, json={"store_slug": scenario.slug()}, headers=INIT_HEADERS)
            assert response.status_code == 201
            cookie = response.headers["set-cookie"]
            assert cookie.startswith(f"{expected_name}=")
            assert ("; Secure" in cookie) is (expected_name == SECURE_COOKIE)
