BEGIN;

CREATE ROLE voxflow_product_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_product_writer;
GRANT USAGE ON SCHEMA public, app_private TO voxflow_product_writer;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid) TO voxflow_product_writer;

-- Row locks require an UPDATE grant. These policies allow the locks and reject actual updates.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id) ON public.users TO voxflow_product_writer;
GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_product_writer;
GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_product_writer;

CREATE POLICY product_writer_user_read ON public.users
    FOR SELECT TO voxflow_product_writer USING (is_active);
CREATE POLICY product_writer_user_lock ON public.users
    FOR UPDATE TO voxflow_product_writer USING (is_active) WITH CHECK (false);
CREATE POLICY product_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_product_writer USING (is_active);
CREATE POLICY product_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_product_writer USING (is_active) WITH CHECK (false);
CREATE POLICY product_writer_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_product_writer USING (is_active);
CREATE POLICY product_writer_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_product_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (tenant_id, id, is_active), UPDATE (id) ON public.categories TO voxflow_product_writer;
CREATE POLICY product_writer_category_read ON public.categories
    FOR SELECT TO voxflow_product_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY product_writer_category_lock ON public.categories
    FOR UPDATE TO voxflow_product_writer USING (app_private.is_tenant_admin(tenant_id)) WITH CHECK (false);

GRANT SELECT (tenant_id, currency), UPDATE (tenant_id) ON public.tenant_settings TO voxflow_product_writer;
CREATE POLICY product_writer_settings_read ON public.tenant_settings
    FOR SELECT TO voxflow_product_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY product_writer_settings_lock ON public.tenant_settings
    FOR UPDATE TO voxflow_product_writer USING (app_private.is_tenant_admin(tenant_id)) WITH CHECK (false);

GRANT SELECT, INSERT (tenant_id, category_id, name, slug, sku, description, price, currency,
                      low_stock_threshold, image_url, attributes),
      UPDATE (category_id, name, slug, sku, description, price, low_stock_threshold, image_url, attributes, is_active)
    ON public.products TO voxflow_product_writer;
CREATE POLICY product_writer_select ON public.products
    FOR SELECT TO voxflow_product_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY product_writer_insert ON public.products
    FOR INSERT TO voxflow_product_writer WITH CHECK (app_private.is_tenant_admin(tenant_id));
CREATE POLICY product_writer_update ON public.products
    FOR UPDATE TO voxflow_product_writer
    USING (app_private.is_tenant_admin(tenant_id))
    WITH CHECK (app_private.is_tenant_admin(tenant_id));

GRANT EXECUTE ON FUNCTION app_private.current_user_id() TO voxflow_product_writer;
GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    ON public.audit_logs TO voxflow_product_writer;
CREATE POLICY product_writer_insert_audit ON public.audit_logs
    FOR INSERT TO voxflow_product_writer
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff'
        AND resource_type = 'product'
        AND action IN ('product.create', 'product.update')
    );

GRANT voxflow_product_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_product_writer;

CREATE FUNCTION app_authorization.write_product(
    p_clerk_user_id text,
    p_tenant_id uuid,
    p_product_id uuid,
    p_fields jsonb
)
RETURNS TABLE (outcome text, product jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
    stored_product public.products%ROWTYPE;
    audit_action text;
    requested_category uuid;
    workspace_currency text;
    requested_price numeric;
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
       OR p_fields - ARRAY['category_id', 'name', 'slug', 'sku', 'description', 'price', 'currency',
                           'low_stock_threshold', 'image_url', 'attributes', 'is_active'] <> '{}'::jsonb
       OR (p_product_id IS NULL AND p_fields ? 'is_active')
       OR (p_product_id IS NOT NULL AND p_fields ? 'currency') THEN
        RAISE EXCEPTION 'Invalid product fields' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    requested_category := (p_fields->>'category_id')::uuid;
    IF requested_category IS NOT NULL THEN
        -- Lock a newly assigned category against deactivation until commit.
        PERFORM 1 FROM public.categories AS c
        WHERE c.tenant_id = p_tenant_id AND c.id = requested_category AND c.is_active
        FOR SHARE;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'category_unavailable'::text, NULL::jsonb;
            RETURN;
        END IF;
    END IF;

    requested_price := (p_fields->>'price')::numeric;
    IF p_fields ? 'price' AND (
        requested_price IS NULL OR requested_price < 0 OR requested_price > 9999999999.99
        OR requested_price <> trunc(requested_price, 2)
    ) THEN
        RETURN QUERY SELECT 'invalid_price'::text, NULL::jsonb;
        RETURN;
    END IF;

    IF p_product_id IS NULL THEN
        SELECT ts.currency INTO workspace_currency
        FROM public.tenant_settings AS ts WHERE ts.tenant_id = p_tenant_id
        FOR SHARE;
        IF workspace_currency IS NULL THEN
            RETURN QUERY SELECT 'settings_missing'::text, NULL::jsonb;
            RETURN;
        END IF;
        IF p_fields ? 'currency' AND p_fields->>'currency' IS DISTINCT FROM workspace_currency THEN
            RETURN QUERY SELECT 'currency_mismatch'::text, NULL::jsonb;
            RETURN;
        END IF;

        INSERT INTO public.products (
            tenant_id, category_id, name, slug, sku, description, price, currency,
            low_stock_threshold, image_url, attributes
        )
        VALUES (
            p_tenant_id, requested_category, p_fields->>'name', p_fields->>'slug', p_fields->>'sku',
            p_fields->>'description', requested_price, workspace_currency,
            COALESCE((p_fields->>'low_stock_threshold')::integer, 5),
            p_fields->>'image_url', COALESCE(p_fields->'attributes', '{}'::jsonb)
        )
        RETURNING * INTO stored_product;
        audit_action := 'product.create';
    ELSE
        -- Key presence preserves omitted fields, while explicit null clears nullable metadata.
        UPDATE public.products AS p
        SET category_id = CASE WHEN p_fields ? 'category_id' THEN requested_category ELSE p.category_id END,
            name = CASE WHEN p_fields ? 'name' THEN p_fields->>'name' ELSE p.name END,
            slug = CASE WHEN p_fields ? 'slug' THEN p_fields->>'slug' ELSE p.slug END,
            sku = CASE WHEN p_fields ? 'sku' THEN p_fields->>'sku' ELSE p.sku END,
            description = CASE WHEN p_fields ? 'description' THEN p_fields->>'description' ELSE p.description END,
            price = CASE WHEN p_fields ? 'price' THEN requested_price ELSE p.price END,
            low_stock_threshold = CASE WHEN p_fields ? 'low_stock_threshold'
                THEN (p_fields->>'low_stock_threshold')::integer ELSE p.low_stock_threshold END,
            image_url = CASE WHEN p_fields ? 'image_url' THEN p_fields->>'image_url' ELSE p.image_url END,
            attributes = CASE WHEN p_fields ? 'attributes' THEN p_fields->'attributes' ELSE p.attributes END,
            is_active = CASE WHEN p_fields ? 'is_active' THEN (p_fields->>'is_active')::boolean ELSE p.is_active END
        WHERE p.tenant_id = p_tenant_id AND p.id = p_product_id
        RETURNING * INTO stored_product;

        IF NOT FOUND THEN
            RETURN QUERY SELECT 'product_missing'::text, NULL::jsonb;
            RETURN;
        END IF;
        audit_action := 'product.update';
    END IF;

    INSERT INTO public.audit_logs (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id)
    VALUES (p_tenant_id, actor_id, 'staff', audit_action, 'product', stored_product.id);

    -- A JSON string avoids a floating-point conversion in the Python JSON decoder.
    RETURN QUERY SELECT 'ok'::text,
        to_jsonb(stored_product) || jsonb_build_object('price', stored_product.price::text);
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.write_product(text, uuid, uuid, jsonb)
    FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_authorization.write_product(text, uuid, uuid, jsonb) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_product_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_product_writer;

COMMIT;
