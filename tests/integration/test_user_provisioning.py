import asyncio
import os
from uuid import uuid4

import httpx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from app.api import auth
from app.core.clerk_profile import (
    ClerkProfile,
    ClerkProfileRejected,
    ClerkProfileUnavailable,
)
from app.main import app

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_missing_and_invalid_tokens_do_not_reach_clerk(client, monkeypatch):
    """Reject invalid credentials before requesting a Clerk profile."""
    async def unexpected(*args):
        """Fail the test if execution reaches this mocked operation."""
        pytest.fail("Unauthenticated request reached Clerk")

    monkeypatch.setattr(auth, "fetch_clerk_profile", unexpected)
    for headers in ({}, {"Authorization": "Bearer invalid"}):
        response = client.post("/auth/sync", headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


@pytest.fixture
async def authorized_client(monkeypatch):
    """Start an API client with a fresh synthetic Clerk identity."""
    subject = f"user_{uuid4().hex}"

    def verified_identity():
        """Return the fixture's verified Clerk identity."""
        return auth.ClerkIdentity(clerk_user_id=subject)

    monkeypatch.setitem(app.dependency_overrides, auth.require_clerk_identity, verified_identity)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        yield client, subject


@pytest.fixture
async def audit_user(authorized_client):
    """Open a local fixture connection and remove the synthetic account on exit."""
    _, subject = authorized_client
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for provisioning fixtures")
    destination = conninfo_to_dict(dsn)
    assert tuple(destination.get(k) for k in ("host", "port", "dbname")) == ("127.0.0.1", "56322", "postgres")

    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin:
        try:
            yield admin
        finally:
            await admin.execute("DELETE FROM public.users WHERE clerk_user_id = %s", (subject,))


@pytest.mark.parametrize("failure,status", [(ClerkProfileUnavailable, 503), (ClerkProfileRejected, 403)])
async def test_clerk_failure_is_redacted(authorized_client, monkeypatch, failure, status):
    """Map Clerk errors to safe HTTP responses before provisioning."""
    client, _ = authorized_client

    async def fetch_profile(*args):
        """Stand in for the external Clerk profile lookup in this test."""
        raise failure("sensitive upstream details")

    async def unexpected(*args):
        """Fail the test if execution reaches this mocked operation."""
        pytest.fail("Rejected profile reached PostgreSQL")

    monkeypatch.setattr(auth, "fetch_clerk_profile", fetch_profile)
    monkeypatch.setattr(auth, "sync_clerk_user", unexpected)
    response = await client.post("/auth/sync")
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
    assert "sensitive upstream details" not in response.text


async def test_concurrent_sync_preserves_identity_and_never_grants_membership(
    authorized_client, audit_user, monkeypatch,
):
    """Keep one internal account across concurrent syncs and reject disabled accounts."""
    client, subject = authorized_client
    profile = ClerkProfile("verified@example.invalid", "Verified User")

    async def fetch_profile(clerk_user_id, secret):
        """Stand in for the external Clerk profile lookup in this test."""
        assert clerk_user_id == subject
        return profile

    monkeypatch.setattr(auth, "fetch_clerk_profile", fetch_profile)
    # Client-supplied identity, email and role must have no effect on the sync.
    untrusted_body = {
        "clerk_user_id": "user_other",
        "email": "untrusted@example.invalid",
        "role": "owner",
    }
    sync_requests = []
    for _ in range(5):
        sync_requests.append(client.post("/auth/sync", json=untrusted_body))

    responses = await asyncio.gather(*sync_requests)
    assert responses[0].status_code == 200
    user_id = responses[0].json()["user_id"]
    for response in responses:
        assert response.status_code == 200
        assert response.json() == {"user_id": user_id, "clerk_user_id": subject}
    assert responses[0].headers["cache-control"] == "no-store"

    async def rows():
        """Read the synthetic user's stored profile and status for assertions."""
        cursor = await audit_user.execute(
            "SELECT id::text, email, full_name, is_active, updated_at FROM public.users WHERE clerk_user_id = %s",
            (subject,),
        )
        return await cursor.fetchall()

    original = await rows()
    assert len(original) == 1 and original[0][:4] == (user_id, profile.email, profile.full_name, True)
    assert (await client.post("/auth/sync")).json()["user_id"] == user_id
    assert await rows() == original

    profile = ClerkProfile("updated@example.invalid", "Updated Name")
    assert (await client.post("/auth/sync")).json()["user_id"] == user_id
    assert (await rows())[0][:4] == (user_id, profile.email, profile.full_name, True)
    memberships = await audit_user.execute("SELECT count(*) FROM public.tenant_memberships WHERE user_id = %s", (user_id,))
    assert await memberships.fetchone() == (0,)

    await audit_user.execute("UPDATE public.users SET is_active = false WHERE id = %s", (user_id,))
    disabled = await rows()
    profile = ClerkProfile("another@example.invalid", None)
    response = await client.post("/auth/sync")
    assert response.status_code == 403 and response.json()["code"] == "USER_DISABLED"
    assert await rows() == disabled


async def test_function_permissions_and_no_direct_writes(authorized_client):
    """Verify the provisioning function grants and deny direct runtime writes."""
    _, subject = authorized_client
    async with app.state.database_pool.connection() as conn:
        acl = await conn.execute("""
            SELECT pg_has_role(session_user, 'voxflow_user_provisioner', 'SET'),
                   has_function_privilege(session_user, p.oid, 'EXECUTE'),
                   has_function_privilege('voxflow_app', p.oid, 'EXECUTE'),
                   EXISTS (SELECT 1 FROM aclexplode(p.proacl) WHERE grantee = 0),
                   pg_get_userbyid(p.proowner), p.prosecdef,
                   has_table_privilege(p.proowner, 'public.tenant_memberships', 'INSERT,UPDATE,DELETE'),
                   has_column_privilege(p.proowner, 'public.users', 'is_active', 'UPDATE')
            FROM pg_proc p WHERE p.oid = 'app_provisioning.sync_clerk_user(text,text,text)'::regprocedure
            """)
        assert await acl.fetchone() == (False, True, False, False, "voxflow_user_provisioner", True, False, False)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with conn.transaction():
                await conn.execute("INSERT INTO public.users (clerk_user_id, email) VALUES (%s, %s)",
                                   (subject, "denied@example.invalid"))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with conn.transaction():
                await conn.execute("UPDATE public.users SET is_active = true WHERE clerk_user_id = %s", (subject,))
