BEGIN;

CREATE ROLE voxflow_tenant_creator
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_tenant_creator;
GRANT USAGE ON SCHEMA public TO voxflow_tenant_creator;

-- PostgreSQL requires an UPDATE grant for a row lock. The policy forbids
-- storing any updated row, so the role can lock an active user only.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id)
    ON public.users TO voxflow_tenant_creator;
CREATE POLICY tenant_creator_select_active_user ON public.users
    FOR SELECT TO voxflow_tenant_creator USING (is_active);
CREATE POLICY tenant_creator_lock_active_user ON public.users
    FOR UPDATE TO voxflow_tenant_creator USING (is_active) WITH CHECK (false);

GRANT INSERT (id, name, slug) ON public.tenants TO voxflow_tenant_creator;
GRANT INSERT (tenant_id, user_id, role) ON public.tenant_memberships TO voxflow_tenant_creator;
GRANT INSERT (tenant_id) ON public.tenant_settings TO voxflow_tenant_creator;
GRANT INSERT (tenant_id, name, system_prompt, model_name, is_active)
    ON public.ai_employees TO voxflow_tenant_creator;
GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    ON public.audit_logs TO voxflow_tenant_creator;

CREATE POLICY tenant_creator_insert_tenant ON public.tenants
    FOR INSERT TO voxflow_tenant_creator WITH CHECK (is_active);
CREATE POLICY tenant_creator_insert_owner ON public.tenant_memberships
    FOR INSERT TO voxflow_tenant_creator WITH CHECK (is_active AND role = 'owner');
CREATE POLICY tenant_creator_insert_settings ON public.tenant_settings
    FOR INSERT TO voxflow_tenant_creator WITH CHECK (true);
CREATE POLICY tenant_creator_insert_employee ON public.ai_employees
    FOR INSERT TO voxflow_tenant_creator WITH CHECK (NOT is_active AND NOT voice_enabled);
CREATE POLICY tenant_creator_insert_audit ON public.audit_logs
    FOR INSERT TO voxflow_tenant_creator
    WITH CHECK (actor_type = 'staff' AND action = 'tenant.create'
                AND resource_type = 'tenant' AND resource_id = tenant_id);

GRANT voxflow_tenant_creator TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_tenant_creator;

CREATE FUNCTION app_authorization.create_tenant(
    p_clerk_user_id text,
    p_name text,
    p_slug text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    owner_id uuid;
    new_tenant_id uuid;
BEGIN
    -- Hold the account active through commit. A concurrent disable or delete
    -- either finishes before this check or waits until onboarding commits.
    SELECT u.id INTO owner_id
    FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active
    FOR SHARE;

    IF owner_id IS NULL THEN
        RETURN NULL;
    END IF;

    IF p_name IS NULL OR p_name !~ '[^[:space:]]' OR length(p_name) > 150
        OR p_slug IS NULL OR length(p_slug) > 100
        OR p_slug !~ '^[a-z0-9]+(-[a-z0-9]+)*$' THEN
        RAISE EXCEPTION 'Invalid tenant details' USING ERRCODE = '22023';
    END IF;

    new_tenant_id := gen_random_uuid();

    INSERT INTO public.tenants (id, name, slug) VALUES (new_tenant_id, p_name, p_slug);
    INSERT INTO public.tenant_memberships (tenant_id, user_id, role)
    VALUES (new_tenant_id, owner_id, 'owner');
    INSERT INTO public.tenant_settings (tenant_id) VALUES (new_tenant_id);
    INSERT INTO public.ai_employees (tenant_id, name, system_prompt, model_name, is_active)
    VALUES (new_tenant_id, 'AI Assistant', 'Help customers with this business.',
            'gpt-4o-mini', false);
    INSERT INTO public.audit_logs (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    VALUES (new_tenant_id, owner_id, 'staff', 'tenant.create', 'tenant', new_tenant_id);

    RETURN new_tenant_id;
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.create_tenant(text, text, text)
    FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_authorization.create_tenant(text, text, text) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_tenant_creator FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_tenant_creator;

COMMIT;
