BEGIN;

CREATE ROLE voxflow_auth_reader
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

CREATE SCHEMA app_authorization;
REVOKE ALL ON SCHEMA app_authorization FROM PUBLIC;
GRANT USAGE ON SCHEMA app_authorization TO voxflow_backend;
GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_auth_reader;
GRANT USAGE ON SCHEMA public TO voxflow_auth_reader;

GRANT SELECT (id, clerk_user_id, is_active) ON public.users TO voxflow_auth_reader;
GRANT SELECT (id, name, slug, is_active) ON public.tenants TO voxflow_auth_reader;
GRANT SELECT (tenant_id, user_id, role, is_active)
    ON public.tenant_memberships TO voxflow_auth_reader;

CREATE POLICY auth_reader_active_users ON public.users
    FOR SELECT TO voxflow_auth_reader USING (is_active);
CREATE POLICY auth_reader_active_tenants ON public.tenants
    FOR SELECT TO voxflow_auth_reader USING (is_active);
CREATE POLICY auth_reader_active_memberships ON public.tenant_memberships
    FOR SELECT TO voxflow_auth_reader USING (is_active);

-- The migration login temporarily assumes the narrow function owner.
GRANT voxflow_auth_reader TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_auth_reader;

-- The API supplies the Clerk subject from its verified JWT dependency.
CREATE FUNCTION app_authorization.resolve_active_user(p_clerk_user_id text)
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id
    FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active;
$$;

CREATE FUNCTION app_authorization.list_active_tenants(p_clerk_user_id text)
RETURNS TABLE (tenant_id uuid, name text, slug text, role text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT t.id, t.name::text, t.slug::text, m.role::text
    FROM public.users AS u
    JOIN public.tenant_memberships AS m ON m.user_id = u.id
    JOIN public.tenants AS t ON t.id = m.tenant_id
    WHERE u.clerk_user_id = p_clerk_user_id
      AND u.is_active AND m.is_active AND t.is_active;
$$;

CREATE FUNCTION app_authorization.resolve_active_membership(
    p_clerk_user_id text,
    p_tenant_id uuid
)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m.role::text
    FROM public.users AS u
    JOIN public.tenant_memberships AS m ON m.user_id = u.id
    JOIN public.tenants AS t ON t.id = m.tenant_id
    WHERE u.clerk_user_id = p_clerk_user_id
      AND t.id = p_tenant_id
      AND u.is_active AND m.is_active AND t.is_active;
$$;

REVOKE ALL ON FUNCTION app_authorization.resolve_active_user(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_authorization.list_active_tenants(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_authorization.resolve_active_membership(text, uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app_authorization.resolve_active_user(text) TO voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.list_active_tenants(text) TO voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.resolve_active_membership(text, uuid) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_auth_reader FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_auth_reader;

COMMIT;
