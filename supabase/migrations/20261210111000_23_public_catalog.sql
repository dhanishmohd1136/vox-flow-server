BEGIN;

CREATE ROLE voxflow_public_catalog_reader
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_public_catalog_reader;
GRANT USAGE ON SCHEMA public TO voxflow_public_catalog_reader;
GRANT SELECT (id, slug, is_active) ON public.tenants TO voxflow_public_catalog_reader;
GRANT SELECT (id, tenant_id, name, description, is_active)
    ON public.categories TO voxflow_public_catalog_reader;
GRANT SELECT (id, tenant_id, category_id, name, description, price, currency, stock_quantity, is_active)
    ON public.products TO voxflow_public_catalog_reader;

-- The function owner may only see active catalog rows from active stores.
-- Each function additionally limits its own query to the selected store slug.
CREATE POLICY public_catalog_tenant_read ON public.tenants
    FOR SELECT TO voxflow_public_catalog_reader USING (is_active);
CREATE POLICY public_catalog_category_read ON public.categories
    FOR SELECT TO voxflow_public_catalog_reader USING (
        is_active AND EXISTS (SELECT 1 FROM public.tenants AS t WHERE t.id = categories.tenant_id)
    );
CREATE POLICY public_catalog_product_read ON public.products
    FOR SELECT TO voxflow_public_catalog_reader USING (
        is_active AND EXISTS (SELECT 1 FROM public.tenants AS t WHERE t.id = products.tenant_id)
    );

GRANT voxflow_public_catalog_reader TO CURRENT_USER WITH SET TRUE, INHERIT FALSE;
SET LOCAL ROLE voxflow_public_catalog_reader;

CREATE FUNCTION app_authorization.public_store_exists(p_slug text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM public.tenants AS t WHERE t.slug = p_slug AND t.is_active);
$$;

CREATE FUNCTION app_authorization.list_public_categories(p_slug text, p_after_id uuid, p_fetch_count integer)
RETURNS TABLE (id uuid, name text, description text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT c.id, c.name::text, c.description
    FROM public.tenants AS t
    JOIN public.categories AS c ON c.tenant_id = t.id
    WHERE t.slug = p_slug AND t.is_active AND c.is_active
      AND (p_after_id IS NULL OR c.id > p_after_id)
    ORDER BY c.id
    LIMIT greatest(1, least(coalesce(p_fetch_count, 1), 101));
$$;

CREATE FUNCTION app_authorization.list_public_products(
    p_slug text, p_product_id uuid, p_category_id uuid, p_query text, p_after_id uuid, p_fetch_count integer
)
RETURNS TABLE (
    id uuid, category_id uuid, name text, description text, unit_price numeric, currency text, is_available boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    -- Joining the active category hides its ID after deactivation while keeping
    -- the active product visible. Exact stock and SKU stay inside the database.
    SELECT p.id, c.id, p.name::text, p.description, p.price, p.currency::text, p.stock_quantity > 0
    FROM public.tenants AS t
    JOIN public.products AS p ON p.tenant_id = t.id
    LEFT JOIN public.categories AS c ON c.tenant_id = p.tenant_id AND c.id = p.category_id AND c.is_active
    WHERE t.slug = p_slug AND t.is_active AND p.is_active
      AND (p_product_id IS NULL OR p.id = p_product_id)
      AND (p_category_id IS NULL OR c.id = p_category_id)
      AND (p_after_id IS NULL OR p.id > p_after_id)
      AND (p_query IS NULL OR strpos(lower(p.name), lower(p_query)) > 0
           OR strpos(lower(p.description), lower(p_query)) > 0)
    ORDER BY p.id
    LIMIT greatest(1, least(coalesce(p_fetch_count, 1), 101));
$$;

REVOKE ALL ON FUNCTION app_authorization.public_store_exists(text),
    app_authorization.list_public_categories(text, uuid, integer),
    app_authorization.list_public_products(text, uuid, uuid, text, uuid, integer)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.public_store_exists(text),
    app_authorization.list_public_categories(text, uuid, integer),
    app_authorization.list_public_products(text, uuid, uuid, text, uuid, integer)
    TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_public_catalog_reader FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_public_catalog_reader;

COMMIT;
