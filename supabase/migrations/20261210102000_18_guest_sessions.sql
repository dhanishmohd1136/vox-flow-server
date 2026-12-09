BEGIN;

CREATE ROLE voxflow_guest_session_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_guest_session_writer;
GRANT USAGE ON SCHEMA public TO voxflow_guest_session_writer;
GRANT SELECT (id, slug, is_active), UPDATE (id) ON public.tenants TO voxflow_guest_session_writer;
GRANT SELECT (id, tenant_id, customer_id, session_token_hash, status, expires_at, revoked_at),
      INSERT (tenant_id, session_token_hash), UPDATE (last_activity_at, status, revoked_at)
    ON public.guest_sessions TO voxflow_guest_session_writer;

CREATE POLICY guest_session_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_guest_session_writer USING (is_active);
-- The UPDATE privilege allows FOR SHARE, while this policy prevents changes.
CREATE POLICY guest_session_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_guest_session_writer USING (is_active) WITH CHECK (false);
CREATE POLICY guest_session_writer_read ON public.guest_sessions
    FOR SELECT TO voxflow_guest_session_writer USING (true);
CREATE POLICY guest_session_writer_insert ON public.guest_sessions
    FOR INSERT TO voxflow_guest_session_writer WITH CHECK (customer_id IS NULL AND status = 'active');
CREATE POLICY guest_session_writer_update ON public.guest_sessions
    FOR UPDATE TO voxflow_guest_session_writer USING (status = 'active')
    WITH CHECK (status IN ('active', 'revoked'));

GRANT voxflow_guest_session_writer TO CURRENT_USER WITH SET TRUE, INHERIT FALSE;
SET LOCAL ROLE voxflow_guest_session_writer;

CREATE FUNCTION app_authorization.create_guest_session(p_slug text, p_hash text)
RETURNS TABLE (session_id uuid, tenant_id uuid, customer_id uuid, store_slug text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    selected_tenant uuid;
BEGIN
    SELECT t.id INTO selected_tenant FROM public.tenants AS t
    WHERE t.slug = p_slug AND t.is_active
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY
    INSERT INTO public.guest_sessions AS s (tenant_id, session_token_hash)
    VALUES (selected_tenant, p_hash)
    RETURNING s.id, s.tenant_id, s.customer_id, p_slug, s.expires_at;
END;
$$;

CREATE FUNCTION app_authorization.access_guest_session(p_hash text, p_slug text, p_revoke boolean)
RETURNS TABLE (session_id uuid, tenant_id uuid, customer_id uuid, store_slug text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    selected_tenant uuid;
    selected_slug text;
    selected_session uuid;
    selected_customer uuid;
    selected_expiry timestamptz;
    checked_at timestamptz;
BEGIN
    -- Always lock tenant first, then session. The tenant stays active until commit.
    SELECT t.id, t.slug INTO selected_tenant, selected_slug
    FROM public.tenants AS t
    JOIN public.guest_sessions AS s ON s.tenant_id = t.id
    WHERE s.session_token_hash = p_hash AND t.is_active
    FOR SHARE OF t;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT s.id, s.customer_id, s.expires_at
    INTO selected_session, selected_customer, selected_expiry
    FROM public.guest_sessions AS s
    WHERE s.tenant_id = selected_tenant AND s.session_token_hash = p_hash
      AND s.status = 'active' AND s.revoked_at IS NULL
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    -- Check against the clock after any wait for a competing operation.
    checked_at := clock_timestamp();
    IF selected_expiry <= checked_at THEN
        RETURN;
    END IF;

    IF p_revoke THEN
        IF p_slug IS DISTINCT FROM selected_slug THEN
            RETURN;
        END IF;
        UPDATE public.guest_sessions AS s
        SET status = 'revoked', revoked_at = checked_at, last_activity_at = checked_at
        WHERE s.id = selected_session;
    ELSIF p_slug IS NULL OR p_slug = selected_slug THEN
        UPDATE public.guest_sessions AS s
        SET last_activity_at = checked_at WHERE s.id = selected_session;
    END IF;

    RETURN QUERY SELECT selected_session, selected_tenant, selected_customer, selected_slug, selected_expiry;
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.create_guest_session(text, text),
    app_authorization.access_guest_session(text, text, boolean)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app;
GRANT EXECUTE ON FUNCTION app_authorization.create_guest_session(text, text),
    app_authorization.access_guest_session(text, text, boolean) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_guest_session_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_guest_session_writer;

COMMIT;
