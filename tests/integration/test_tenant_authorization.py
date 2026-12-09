import os
from collections.abc import AsyncIterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg.conninfo import conninfo_to_dict

from app.api.auth import (
    AuthError,
    ClerkIdentity,
    auth_error_response,
    require_clerk_identity,
)
from app.api.authorization import (
    AuthorizationConnection,
    InternalUserId,
    VerifiedClerkIdentity,
    authorize_tenant,
)
from app.db.connection import staff_transaction
from app.main import app
from app.schemas.tenants import MemberRole

pytestmark = [pytest.mark.integration, pytest.mark.security]
TENANTS = "/api/v1/tenants"


@dataclass
class TenantScenario:
    """Hold the client, fixture connection and IDs for synthetic tenant tests."""

    client: httpx.AsyncClient
    admin: psycopg.AsyncConnection
    subject: str
    actor: UUID
    other: UUID
    tenants: tuple[UUID, UUID, UUID, UUID, UUID]


@pytest.fixture
async def scenario(monkeypatch) -> AsyncIterator[TenantScenario]:
    """Create and clean up synthetic accounts, tenants and memberships on local PostgreSQL."""
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for tenant authorization fixtures")
    destination = conninfo_to_dict(dsn)
    assert tuple(destination.get(key) for key in ("host", "port", "dbname")) == (
        "127.0.0.1", "56322", "postgres",
    )

    actor, other = uuid4(), uuid4()
    subject = f"user_test_{actor.hex}"
    tenants = (uuid4(), uuid4(), uuid4(), uuid4(), uuid4())
    def verified_identity() -> ClerkIdentity:
        """Return the synthetic Clerk identity used by this test scenario."""
        return ClerkIdentity(clerk_user_id=subject)

    monkeypatch.setitem(app.dependency_overrides, require_clerk_identity, verified_identity)
    async with (
        await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin,
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        await app.state.database_pool.resize(0, 1)
        try:
            async with admin.transaction():
                for user_id, clerk_id in ((actor, subject), (other, f"user_test_{other.hex}")):
                    await admin.execute(
                        "INSERT INTO public.users (id, clerk_user_id, email) VALUES (%s, %s, %s)",
                        (user_id, clerk_id, f"{user_id}@example.invalid"),
                    )
                for index, (tenant, role) in enumerate(zip(
                    tenants, ("owner", "staff", "admin", "staff", "owner"), strict=True,
                )):
                    await admin.execute(
                        "INSERT INTO public.tenants (id, name, slug, is_active) VALUES (%s, %s, %s, %s)",
                        (tenant, f"Synthetic shop {index}", f"test-{tenant}", index != 3),
                    )
                    await admin.execute(
                        "INSERT INTO public.tenant_memberships (tenant_id, user_id, role, is_active) "
                        "VALUES (%s, %s, %s, %s)",
                        (tenant, other if index == 4 else actor, role, index != 2),
                    )
            yield TenantScenario(client, admin, subject, actor, other, tenants)
        finally:
            async with admin.transaction():
                await admin.execute("DELETE FROM public.tenants WHERE id = ANY(%s)", (list(tenants),))
                await admin.execute("DELETE FROM public.users WHERE id = ANY(%s)", ([actor, other],))
            remaining = await admin.execute(
                "SELECT EXISTS (SELECT 1 FROM public.tenants WHERE id = ANY(%s)), "
                "EXISTS (SELECT 1 FROM public.users WHERE id = ANY(%s))",
                (list(tenants), [actor, other]),
            )
            assert await remaining.fetchone() == (False, False)


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
def test_tenant_endpoints_require_valid_jwt(client, headers):
    """Require a bearer challenge for unauthenticated tenant reads."""
    for path in (f"{TENANTS}/me", f"{TENANTS}/{uuid4()}"):
        response = client.get(path, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("disabled", [False, True], ids=["unprovisioned", "disabled"])
async def test_internal_user_must_be_active(scenario, disabled):
    """Reject signed-in callers whose internal account is disabled or missing."""
    if disabled:
        await scenario.admin.execute("UPDATE public.users SET is_active = false WHERE id = %s", (scenario.actor,))
    else:
        await scenario.admin.execute("DELETE FROM public.users WHERE id = %s", (scenario.actor,))
    for path in (f"{TENANTS}/me", f"{TENANTS}/{scenario.tenants[0]}"):
        response = await scenario.client.get(path)
        assert response.status_code == 403
        assert response.json()["code"] == "PERMISSION_DENIED"


async def test_tenant_detail_rejects_invalid_uuid(scenario):
    """Reject a malformed tenant ID for a caller with an active internal account."""
    response = await scenario.client.get(f"{TENANTS}/invalid-uuid")
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["path", "tenant_id"]


async def test_discovers_multiple_active_memberships(scenario):
    """Report the stored role for each active workspace and ignore client role claims."""
    owner_tenant, staff_tenant, admin_tenant, *_ = scenario.tenants
    await scenario.admin.execute(
        "UPDATE public.tenant_memberships SET is_active = true WHERE tenant_id = %s AND user_id = %s",
        (admin_tenant, scenario.actor),
    )
    expected = {str(owner_tenant): "owner", str(staff_tenant): "staff", str(admin_tenant): "admin"}

    response = await scenario.client.get(f"{TENANTS}/me")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    memberships = response.json()["memberships"]
    assert {item["tenant"]["id"]: item["role"] for item in memberships} == expected
    assert [item["tenant"]["slug"] for item in memberships] == sorted(
        item["tenant"]["slug"] for item in memberships
    )

    for membership in memberships:
        tenant_id = membership["tenant"]["id"]
        detail = await scenario.client.get(
            f"{TENANTS}/{tenant_id}", params={"role": "owner"},
            headers={"X-Role": "owner", "X-Workspace-Id": str(owner_tenant)},
        )
        assert detail.status_code == 200
        assert detail.headers["cache-control"] == "no-store"
        assert detail.json() == membership


async def test_admin_only_reads_follow_each_tenants_role(scenario):
    """Exercise PostgreSQL's admin-only policy for three roles on one staff account."""
    owner_tenant, staff_tenant, admin_tenant, _, foreign_tenant = scenario.tenants
    async with scenario.admin.transaction():
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET is_active = true WHERE tenant_id = %s AND user_id = %s",
            (admin_tenant, scenario.actor),
        )
        for tenant_id in (owner_tenant, staff_tenant, admin_tenant, foreign_tenant):
            await scenario.admin.execute(
                "INSERT INTO public.ai_employees (tenant_id, name, system_prompt, model_name) "
                "VALUES (%s, 'Synthetic employee', 'Synthetic prompt', 'test-model')",
                (tenant_id,),
            )

    pool = app.state.database_pool
    for selected_tenant, visible in (
        (owner_tenant, [(owner_tenant,)]),
        (admin_tenant, [(admin_tenant,)]),
        (staff_tenant, []),
        (foreign_tenant, []),
    ):
        async with staff_transaction(pool, user_id=scenario.actor, tenant_id=selected_tenant) as connection:
            # Leave the SQL unfiltered so row visibility depends entirely on PostgreSQL's policy.
            cursor = await connection.execute("SELECT tenant_id FROM public.ai_employees")
            assert await cursor.fetchall() == visible


async def test_denied_tenants_are_indistinguishable(scenario):
    """Use the same public error for missing, inactive and unauthorized tenants."""
    for tenant in (*scenario.tenants[2:], uuid4()):
        response = await scenario.client.get(
            f"{TENANTS}/{tenant}",
            headers={"X-Workspace-Id": str(scenario.tenants[0]), "X-Role": "owner"},
        )
        assert response.status_code == 404
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["code"] == "NOT_FOUND"
    assert (await scenario.client.get(f"{TENANTS}/invalid-uuid")).status_code == 422


async def test_empty_memberships_and_revocation_between_requests(scenario):
    """Reflect a committed membership change on the next request."""
    tenant = scenario.tenants[0]
    assert (await scenario.client.get(f"{TENANTS}/{tenant}")).status_code == 200
    await scenario.admin.execute(
        "UPDATE public.tenant_memberships SET is_active = false WHERE user_id = %s", (scenario.actor,),
    )
    assert (await scenario.client.get(f"{TENANTS}/{tenant}")).status_code == 404
    response = await scenario.client.get(f"{TENANTS}/me")
    assert response.status_code == 200
    assert response.json() == {"memberships": []}


async def test_authorization_connection_context_isolation(scenario):
    """Check that a returned connection has neither staff role nor tenant IDs."""
    pool = app.state.database_pool
    async with pool.connection() as connection:
        pid = (await (await connection.execute("SELECT pg_backend_pid()")).fetchone())[0]
    for tenant, status in ((scenario.tenants[0], 200), (scenario.tenants[-1], 404), (scenario.tenants[1], 200)):
        assert (await scenario.client.get(f"{TENANTS}/{tenant}")).status_code == status
        async with pool.connection() as connection:
            cursor = await connection.execute("""
                SELECT pg_backend_pid(), current_user,
                       NULLIF(current_setting('app.user_id', true), ''),
                       NULLIF(current_setting('app.tenant_id', true), '')
            """)
            assert await cursor.fetchone() == (pid, "voxflow_backend", None, None)


async def test_database_authorization_privileges(scenario):
    """Verify the restricted login and function owner grants for tenant lookup."""
    async with app.state.database_pool.connection() as conn:
        cursor = await conn.execute("""
            SELECT count(*), bool_and(c.relrowsecurity)
            FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace = n.oid
            WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
        """)
        assert await cursor.fetchone() == (21, True)
        cursor = await conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_namespace n ON p.pronamespace = n.oid
            JOIN pg_catalog.pg_roles owner ON p.proowner = owner.oid
            WHERE n.nspname = 'app_authorization'
              AND p.prosecdef AND owner.rolname = 'voxflow_auth_reader'
              AND NOT (owner.rolcanlogin OR owner.rolbypassrls OR owner.rolsuper)
              AND NOT pg_has_role(session_user, owner.oid, 'SET')
              AND has_function_privilege(session_user, p.oid, 'EXECUTE')
              AND NOT has_function_privilege('voxflow_app', p.oid, 'EXECUTE')
              AND NOT has_function_privilege('authenticated', p.oid, 'EXECUTE')
              AND NOT EXISTS (SELECT 1 FROM aclexplode(p.proacl) WHERE grantee = 0)
        """)
        assert await cursor.fetchone() == (3,)
        cursor = await conn.execute("""
            SELECT has_column_privilege('voxflow_auth_reader', 'public.users', 'email', 'SELECT'),
                   has_any_column_privilege('voxflow_auth_reader', 'public.users', 'INSERT,UPDATE'),
                   has_any_column_privilege('voxflow_auth_reader', 'public.tenants', 'INSERT,UPDATE'),
                   has_any_column_privilege('voxflow_auth_reader', 'public.tenant_memberships', 'INSERT,UPDATE')
        """)
        assert await cursor.fetchone() == (False, False, False, False)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with conn.transaction():
                await conn.execute("SELECT clerk_user_id FROM public.users")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with conn.transaction():
                await conn.execute("UPDATE public.tenant_memberships SET role = 'owner' WHERE false")


async def test_role_allowlist_rechecks_demotions(scenario):
    """Apply the stored role before access and recheck it after a demotion."""
    role_app = FastAPI()
    role_app.state.database_pool = app.state.database_pool
    role_app.dependency_overrides.update(app.dependency_overrides)
    role_app.add_exception_handler(AuthError, auth_error_response)

    @role_app.get("/{tenant_id}")
    async def owner_only(
        tenant_id: UUID,
        identity: VerifiedClerkIdentity,
        user_id: InternalUserId,
        connection: AuthorizationConnection,
    ):
        """Return the stored role only when the caller owns this tenant."""
        role = await authorize_tenant(
            connection, identity.clerk_user_id, user_id, tenant_id, (MemberRole.OWNER,),
        )
        return {"role": role}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=role_app), base_url="http://test") as client:
        owner_tenant, staff_tenant, *_ = scenario.tenants
        response = await client.get(f"/{owner_tenant}")
        assert response.status_code == 200
        assert response.json() == {"role": "owner"}
        response = await client.get(f"/{staff_tenant}?role=owner", headers={"X-Role": "owner"})
        assert response.status_code == 403
        assert response.json()["code"] == "PERMISSION_DENIED"
        await scenario.admin.execute(
            "UPDATE public.tenant_memberships SET role = 'admin' WHERE tenant_id = %s AND user_id = %s",
            (owner_tenant, scenario.actor),
        )
        assert (await client.get(f"/{owner_tenant}")).status_code == 403
        assert (await scenario.client.get(f"{TENANTS}/{owner_tenant}")).json()["role"] == "admin"


async def test_scoped_handler_failure_rolls_back_context(scenario):
    """Verify that a failing route rolls back its transaction-scoped role and IDs."""
    test_app = FastAPI()
    pool = app.state.database_pool
    test_app.state.database_pool = pool
    test_app.dependency_overrides.update(app.dependency_overrides)
    test_app.add_exception_handler(AuthError, auth_error_response)
    expected_tenant = scenario.tenants[0]

    @test_app.get("/{tenant_id}")
    async def fail_after_scope(
        tenant_id: UUID,
        identity: VerifiedClerkIdentity,
        user_id: InternalUserId,
        connection: AuthorizationConnection,
    ):
        """Verify the transaction scope before forcing a rollback."""
        await authorize_tenant(
            connection, identity.clerk_user_id, user_id, tenant_id, (MemberRole.OWNER,),
        )
        cursor = await connection.execute(
            "SELECT current_user, current_setting('app.user_id'), current_setting('app.tenant_id'), "
            "current_setting('transaction_read_only'), current_setting('transaction_isolation')",
        )
        assert await cursor.fetchone() == (
            "voxflow_app", str(scenario.actor), str(expected_tenant), "on", "repeatable read",
        )
        raise AuthError(403, "PERMISSION_DENIED", "Synthetic post-authorization failure")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=test_app), base_url="http://test") as client:
        assert (await client.get(f"/{expected_tenant}")).status_code == 403
    async with pool.connection() as connection:
        cursor = await connection.execute("""
            SELECT current_user, NULLIF(current_setting('app.user_id', true), ''),
                                 NULLIF(current_setting('app.tenant_id', true), '')
        """)
        assert await cursor.fetchone() == ("voxflow_backend", None, None)


def test_missing_database_returns_redacted_503(client, monkeypatch):
    """Return a cache-safe service error without exposing the Clerk subject."""
    monkeypatch.setitem(
        app.dependency_overrides, require_clerk_identity,
        lambda: ClerkIdentity(clerk_user_id="user_synthetic"),
    )
    monkeypatch.setattr(app.state, "database_pool", None)
    response = client.get(f"{TENANTS}/me")
    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["code"] == "SERVICE_UNAVAILABLE"
    assert "user_synthetic" not in response.text
