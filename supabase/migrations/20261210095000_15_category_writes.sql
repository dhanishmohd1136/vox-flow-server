BEGIN;

CREATE ROLE voxflow_category_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_category_writer;
GRANT USAGE ON SCHEMA public, app_private TO voxflow_category_writer;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid) TO voxflow_category_writer;

-- Row locks require an UPDATE grant. These policies allow the locks and reject actual updates.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id) ON public.users TO voxflow_category_writer;
GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_category_writer;
GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_category_writer;

CREATE POLICY category_writer_user_read ON public.users
    FOR SELECT TO voxflow_category_writer USING (is_active);
CREATE POLICY category_writer_user_lock ON public.users
    FOR UPDATE TO voxflow_category_writer USING (is_active) WITH CHECK (false);
CREATE POLICY category_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_category_writer USING (is_active);
CREATE POLICY category_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_category_writer USING (is_active) WITH CHECK (false);
CREATE POLICY category_writer_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_category_writer USING (is_active);
CREATE POLICY category_writer_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_category_writer USING (is_active) WITH CHECK (false);

GRANT SELECT, INSERT (tenant_id, name, slug, description, image_url, display_order),
      UPDATE (name, slug, description, image_url, display_order, is_active)
    ON public.categories TO voxflow_category_writer;
CREATE POLICY category_writer_select ON public.categories
    FOR SELECT TO voxflow_category_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY category_writer_insert ON public.categories
    FOR INSERT TO voxflow_category_writer WITH CHECK (app_private.is_tenant_admin(tenant_id));
CREATE POLICY category_writer_update ON public.categories
    FOR UPDATE TO voxflow_category_writer
    USING (app_private.is_tenant_admin(tenant_id))
    WITH CHECK (app_private.is_tenant_admin(tenant_id));

GRANT EXECUTE ON FUNCTION app_private.current_user_id() TO voxflow_category_writer;
GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    ON public.audit_logs TO voxflow_category_writer;
CREATE POLICY category_writer_insert_audit ON public.audit_logs
    FOR INSERT TO voxflow_category_writer
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff'
        AND resource_type = 'category'
        AND action IN ('category.create', 'category.update')
    );

GRANT voxflow_category_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_category_writer;

CREATE FUNCTION app_authorization.write_category(
    p_clerk_user_id text,
    p_tenant_id uuid,
    p_category_id uuid,
    p_fields jsonb
)
RETURNS TABLE (outcome text, category jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
    stored_category public.categories%ROWTYPE;
    audit_action text;
BEGIN
    SELECT u.id INTO actor_id
    FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active
    FOR SHARE;

    IF actor_id IS NULL THEN
        RETURN QUERY SELECT 'inactive_user'::text, NULL::jsonb;
        RETURN;
    END IF;

    -- Hold account, tenant, and membership locks until the write commits.
    -- A disable or demotion that commits first is observed before any writes.
    SELECT m.role INTO actor_role
    FROM public.tenant_memberships AS m
    JOIN public.tenants AS t ON t.id = m.tenant_id
    WHERE m.user_id = actor_id AND m.tenant_id = p_tenant_id AND m.is_active AND t.is_active
    FOR SHARE OF m, t;

    IF actor_role IS NULL THEN
        RETURN QUERY SELECT 'tenant_missing'::text, NULL::jsonb;
        RETURN;
    END IF;
    IF actor_role NOT IN ('owner', 'admin') THEN
        RETURN QUERY SELECT 'role_denied'::text, NULL::jsonb;
        RETURN;
    END IF;

    IF jsonb_typeof(p_fields) IS DISTINCT FROM 'object' OR p_fields = '{}'::jsonb
       OR p_fields - ARRAY['name', 'slug', 'description', 'image_url', 'display_order', 'is_active'] <> '{}'::jsonb
       OR (p_category_id IS NULL AND p_fields ? 'is_active') THEN
        RAISE EXCEPTION 'Invalid category fields' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    IF p_category_id IS NULL THEN
        INSERT INTO public.categories (tenant_id, name, slug, description, image_url, display_order)
        VALUES (
            p_tenant_id, p_fields->>'name', p_fields->>'slug', p_fields->>'description',
            p_fields->>'image_url', COALESCE((p_fields->>'display_order')::integer, 0)
        )
        RETURNING * INTO stored_category;
        audit_action := 'category.create';
    ELSE
        -- Key presence distinguishes omitted fields from explicit JSON null.
        UPDATE public.categories AS c
        SET name = CASE WHEN p_fields ? 'name' THEN p_fields->>'name' ELSE c.name END,
            slug = CASE WHEN p_fields ? 'slug' THEN p_fields->>'slug' ELSE c.slug END,
            description = CASE WHEN p_fields ? 'description' THEN p_fields->>'description' ELSE c.description END,
            image_url = CASE WHEN p_fields ? 'image_url' THEN p_fields->>'image_url' ELSE c.image_url END,
            display_order = CASE WHEN p_fields ? 'display_order'
                THEN (p_fields->>'display_order')::integer ELSE c.display_order END,
            is_active = CASE WHEN p_fields ? 'is_active'
                THEN (p_fields->>'is_active')::boolean ELSE c.is_active END
        WHERE c.tenant_id = p_tenant_id AND c.id = p_category_id
        RETURNING * INTO stored_category;

        IF NOT FOUND THEN
            RETURN QUERY SELECT 'category_missing'::text, NULL::jsonb;
            RETURN;
        END IF;
        audit_action := 'category.update';
    END IF;

    INSERT INTO public.audit_logs (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    VALUES (p_tenant_id, actor_id, 'staff', audit_action, 'category', stored_category.id);

    RETURN QUERY SELECT 'ok'::text, to_jsonb(stored_category);
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.write_category(text, uuid, uuid, jsonb)
    FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_authorization.write_category(text, uuid, uuid, jsonb) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_category_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_category_writer;

COMMIT;
