import os
from uuid import uuid4

import psycopg
import pytest
from psycopg import errors
from psycopg.conninfo import conninfo_to_dict

from app.db.connection import database_pool, staff_transaction

pytestmark = [pytest.mark.integration, pytest.mark.security]


@pytest.fixture
async def pool():
    async with database_pool() as runtime_pool:
        assert runtime_pool is not None
        yield runtime_pool


@pytest.fixture
async def tenant_fixtures():
    admin_dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not admin_dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for local tenant fixtures")
    destination = conninfo_to_dict(admin_dsn)
    assert (destination.get("host"), destination.get("port"), destination.get("dbname")) == (
        "127.0.0.1", "56322", "postgres",
    ), "Tenant fixtures must use the dedicated local VoxFlow database"

    user, tenant, other_user, other_tenant = (uuid4() for _ in range(4))
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as admin:
        async with admin.transaction():
            for user_id, tenant_id in ((user, tenant), (other_user, other_tenant)):
                await admin.execute(
                    "INSERT INTO public.tenants (id, name, slug) VALUES (%s, %s, %s)",
                    (tenant_id, "Synthetic RLS fixture", f"test-{tenant_id}"),
                )
                await admin.execute(
                    "INSERT INTO public.users (id, clerk_user_id, email) VALUES (%s, %s, %s)",
                    (user_id, f"test_{user_id}", f"{user_id}@example.invalid"),
                )
                await admin.execute(
                    "INSERT INTO public.tenant_memberships (tenant_id, user_id) VALUES (%s, %s)",
                    (tenant_id, user_id),
                )
        try:
            yield user, tenant, other_user, other_tenant
        finally:
            async with admin.transaction():
                await admin.execute("DELETE FROM public.tenants WHERE id IN (%s, %s)", (tenant, other_tenant))
                await admin.execute("DELETE FROM public.users WHERE id IN (%s, %s)", (user, other_user))


async def visible_tenants(connection):
    return await (await connection.execute("SELECT id FROM public.tenants ORDER BY id")).fetchall()


async def current_context(connection):
    return await (await connection.execute("""
        SELECT pg_backend_pid(), current_user,
            NULLIF(current_setting('app.user_id', true), ''),
            NULLIF(current_setting('app.tenant_id', true), '')
        """)).fetchone()


async def test_pool_refuses_admin_dsn(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://postgres@127.0.0.1:56322/postgres")
    async with database_pool() as runtime_pool:
        assert runtime_pool is None


async def test_runtime_login_is_restricted(pool):
    async with pool.connection() as conn:
        attrs = await (await conn.execute("""
            SELECT session_user, current_user, rolcanlogin, rolsuper, rolbypassrls,
                rolcreatedb, rolcreaterole, rolreplication, rolinherit
            FROM pg_catalog.pg_roles WHERE rolname = session_user
            """)).fetchone()
        assert attrs == ("voxflow_backend", "voxflow_backend", True, False, False, False, False, False, False)
        memberships = await (await conn.execute("""
            SELECT r.rolname, m.admin_option, m.inherit_option, m.set_option
            FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
            WHERE m.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user)
            """)).fetchall()
        assert memberships == [("voxflow_app", False, False, True)]
        assert await (await conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
              AND (pg_get_userbyid(c.relowner) IN (session_user, 'voxflow_app')
                   OR has_table_privilege(session_user, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE')
                   OR has_any_column_privilege(session_user, c.oid, 'SELECT, INSERT, UPDATE'))
            """)).fetchone() == (0,)
        assert await (await conn.execute("""
            SELECT has_schema_privilege(session_user, 'public', 'CREATE'),
                   has_schema_privilege(session_user, 'app_private', 'USAGE')
            """)).fetchone() == (False, False)
        with pytest.raises(errors.InsufficientPrivilege):
            async with conn.transaction():
                await conn.execute("SELECT id FROM public.tenants")


async def test_rls_denies_reads_without_context(pool):
    async with pool.connection() as conn, conn.transaction():
        await conn.execute("SET LOCAL ROLE voxflow_app")
        assert await visible_tenants(conn) == []


async def test_rls_isolates_tenants_and_denies_writes(pool, tenant_fixtures):
    user, tenant, other_user, other_tenant = tenant_fixtures
    for actor, selected, expected in (
        (user, tenant, [(tenant,)]),
        (other_user, other_tenant, [(other_tenant,)]),
        (user, other_tenant, []),
    ):
        async with staff_transaction(pool, user_id=actor, tenant_id=selected) as conn:
            assert await visible_tenants(conn) == expected

    async with staff_transaction(pool, user_id=user, tenant_id=tenant) as conn:
        for statement, params in (
            ("INSERT INTO public.tenants (name, slug) VALUES ('Denied', 'denied')", None),
            ("UPDATE public.tenants SET name = 'Denied' WHERE id = %s", (tenant,)),
            ("DELETE FROM public.tenants WHERE id = %s", (tenant,)),
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                async with conn.transaction():
                    await conn.execute(statement, params)
        assert await visible_tenants(conn) == [(tenant,)]


async def test_context_is_transaction_local_after_commit(pool):
    user, tenant = uuid4(), uuid4()
    async with staff_transaction(pool, user_id=user, tenant_id=tenant) as conn:
        pid, role, user_setting, tenant_setting = await current_context(conn)
        assert (role, user_setting, tenant_setting) == ("voxflow_app", str(user), str(tenant))
        async with pool.connection() as other:
            other_pid, *other_context = await current_context(other)
            assert other_pid != pid
            assert other_context == ["voxflow_backend", None, None]
    # Hold enough pool slots to check the same physical connection after checkout.
    async with pool.connection() as first, pool.connection() as second:
        contexts = {row[0]: row[1:] for row in (await current_context(first), await current_context(second))}
        assert contexts[pid] == ("voxflow_backend", None, None)


async def test_context_is_transaction_local_after_rollback(pool):
    with pytest.raises(errors.DivisionByZero):
        async with staff_transaction(pool, user_id=uuid4(), tenant_id=uuid4()) as conn:
            pid, role, *_ = await current_context(conn)
            assert role == "voxflow_app"
            await conn.execute("SELECT 1 / 0")
    async with pool.connection() as conn:
        assert await current_context(conn) == (pid, "voxflow_backend", None, None)
        assert await (await conn.execute("SELECT 1")).fetchone() == (1,)


async def test_staff_context_rejects_external_identity(pool):
    with pytest.raises(TypeError, match="internal UUIDs"):
        async with staff_transaction(pool, user_id="user_clerk", tenant_id=uuid4()):
            pytest.fail("Invalid context reached the database")
