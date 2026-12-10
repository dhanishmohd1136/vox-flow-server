BEGIN;

CREATE INDEX idx_orders_guest_tracking_page
    ON public.orders (tenant_id, guest_session_id, created_at DESC, id DESC);
CREATE INDEX idx_orders_staff_tracking_page
    ON public.orders (tenant_id, created_at DESC, id DESC);

CREATE ROLE voxflow_order_reader
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE voxflow_order_status_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_order_reader, voxflow_order_status_writer;
GRANT USAGE ON SCHEMA public TO voxflow_order_reader, voxflow_order_status_writer;

GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_order_reader;
CREATE POLICY order_reader_tenant_read ON public.tenants
    FOR SELECT TO voxflow_order_reader USING (
        is_active AND id = nullif(current_setting('app.order_read_tenant_id', true), '')::uuid
    );
CREATE POLICY order_reader_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_order_reader USING (
        is_active AND id = nullif(current_setting('app.order_read_tenant_id', true), '')::uuid
    ) WITH CHECK (false);

GRANT SELECT (id, tenant_id, status, expires_at, revoked_at), UPDATE (id)
    ON public.guest_sessions TO voxflow_order_reader;
CREATE POLICY order_reader_guest_read ON public.guest_sessions
    FOR SELECT TO voxflow_order_reader USING (
        tenant_id = nullif(current_setting('app.order_read_tenant_id', true), '')::uuid
        AND id = nullif(current_setting('app.order_read_session_id', true), '')::uuid
        AND status = 'active' AND revoked_at IS NULL
    );
CREATE POLICY order_reader_guest_lock ON public.guest_sessions
    FOR UPDATE TO voxflow_order_reader USING (
        tenant_id = nullif(current_setting('app.order_read_tenant_id', true), '')::uuid
        AND id = nullif(current_setting('app.order_read_session_id', true), '')::uuid
        AND status = 'active' AND revoked_at IS NULL
    ) WITH CHECK (false);

GRANT SELECT (id, tenant_id, guest_session_id, order_number, status, payment_status,
              currency, subtotal, shipping_fee, discount_amount, total_amount,
              shipping_address, created_at, updated_at)
    ON public.orders TO voxflow_order_reader;
CREATE POLICY order_reader_order_read ON public.orders
    FOR SELECT TO voxflow_order_reader USING (
        tenant_id = nullif(current_setting('app.order_read_tenant_id', true), '')::uuid
        AND guest_session_id = nullif(current_setting('app.order_read_session_id', true), '')::uuid
    );

GRANT SELECT (tenant_id, order_id, product_id, product_name, product_sku, quantity, unit_price, line_total)
    ON public.order_items TO voxflow_order_reader;
CREATE POLICY order_reader_item_read ON public.order_items
    FOR SELECT TO voxflow_order_reader USING (
        EXISTS (
            SELECT 1 FROM public.orders AS o
            WHERE o.tenant_id = order_items.tenant_id AND o.id = order_items.order_id
              AND o.guest_session_id = nullif(current_setting('app.order_read_session_id', true), '')::uuid
        )
    );

GRANT voxflow_order_reader TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_order_reader;

-- The API authenticates the cookie first. These locks recheck that the
-- authorized tenant and exact session stay active during the order read.
CREATE FUNCTION app_authorization.order_read_guest_is_active(p_tenant_id uuid, p_guest_session_id uuid)
RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    guest_expiry timestamptz;
BEGIN
    PERFORM t.id FROM public.tenants AS t
    WHERE t.id = p_tenant_id AND t.is_active
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    SELECT s.expires_at INTO guest_expiry FROM public.guest_sessions AS s
    WHERE s.tenant_id = p_tenant_id AND s.id = p_guest_session_id
      AND s.status = 'active' AND s.revoked_at IS NULL
    FOR SHARE;
    RETURN guest_expiry IS NOT NULL AND guest_expiry > clock_timestamp();
END;
$$;

CREATE FUNCTION app_authorization.list_guest_orders(
    p_tenant_id uuid, p_guest_session_id uuid, p_before timestamptz, p_before_id uuid, p_fetch_count integer
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    page jsonb;
BEGIN
    PERFORM set_config('app.order_read_tenant_id', p_tenant_id::text, true);
    PERFORM set_config('app.order_read_session_id', p_guest_session_id::text, true);
    IF NOT app_authorization.order_read_guest_is_active(p_tenant_id, p_guest_session_id) THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    IF p_fetch_count IS NULL OR p_fetch_count NOT BETWEEN 1 AND 101
       OR (p_before IS NULL) <> (p_before_id IS NULL) THEN
        RAISE EXCEPTION 'Invalid order page arguments' USING ERRCODE = '22023';
    END IF;

    SELECT coalesce(jsonb_agg(
        jsonb_build_object(
            'id', o.id, 'order_number', o.order_number, 'status', o.status,
            'payment_method', 'simulated_cod', 'payment_status', o.payment_status,
            'currency', o.currency, 'total', o.total_amount::text,
            'item_count', (SELECT count(*) FROM public.order_items AS i
                           WHERE i.tenant_id = p_tenant_id AND i.order_id = o.id),
            'created_at', o.created_at, 'updated_at', o.updated_at
        ) ORDER BY o.created_at DESC, o.id DESC
    ), '[]'::jsonb) INTO page
    FROM (
        SELECT ord.id, ord.order_number, ord.status, ord.payment_status, ord.currency,
               ord.total_amount, ord.created_at, ord.updated_at
        FROM public.orders AS ord
        WHERE ord.tenant_id = p_tenant_id AND ord.guest_session_id = p_guest_session_id
          AND (p_before IS NULL OR (ord.created_at, ord.id) < (p_before, p_before_id))
        ORDER BY ord.created_at DESC, ord.id DESC
        LIMIT p_fetch_count
    ) AS o;
    RETURN jsonb_build_object('code', 'OK', 'items', page);
END;
$$;

CREATE FUNCTION app_authorization.get_guest_order(p_tenant_id uuid, p_guest_session_id uuid, p_order_id uuid)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    detail jsonb;
BEGIN
    PERFORM set_config('app.order_read_tenant_id', p_tenant_id::text, true);
    PERFORM set_config('app.order_read_session_id', p_guest_session_id::text, true);
    IF NOT app_authorization.order_read_guest_is_active(p_tenant_id, p_guest_session_id) THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;

    SELECT jsonb_build_object(
        'id', o.id, 'order_number', o.order_number, 'status', o.status,
        'payment_method', 'simulated_cod', 'payment_status', o.payment_status, 'currency', o.currency,
        'subtotal', o.subtotal::text, 'shipping_fee', o.shipping_fee::text,
        'discount_amount', o.discount_amount::text, 'total', o.total_amount::text,
        'created_at', o.created_at, 'updated_at', o.updated_at,
        'delivery', (
            SELECT coalesce(jsonb_object_agg(address.key, address.value), '{}'::jsonb)
            FROM jsonb_each(o.shipping_address) AS address
            WHERE address.key IN (
                'recipient_name', 'address_line_1', 'address_line_2', 'city', 'region', 'postal_code', 'country_code'
            ) AND jsonb_typeof(address.value) = 'string'
        ),
        'items', (
            SELECT coalesce(jsonb_agg(jsonb_build_object(
                'product_id', i.product_id, 'name', i.product_name, 'sku', i.product_sku,
                'quantity', i.quantity, 'unit_price', i.unit_price::text, 'line_total', i.line_total::text
            ) ORDER BY i.product_id), '[]'::jsonb)
            FROM public.order_items AS i
            WHERE i.tenant_id = o.tenant_id AND i.order_id = o.id
        )
    ) INTO detail
    FROM public.orders AS o
    WHERE o.tenant_id = p_tenant_id AND o.guest_session_id = p_guest_session_id AND o.id = p_order_id;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;
    RETURN jsonb_build_object('code', 'OK', 'order', detail);
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.order_read_guest_is_active(uuid, uuid),
    app_authorization.list_guest_orders(uuid, uuid, timestamptz, uuid, integer),
    app_authorization.get_guest_order(uuid, uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.list_guest_orders(uuid, uuid, timestamptz, uuid, integer),
    app_authorization.get_guest_order(uuid, uuid, uuid) TO voxflow_backend;
RESET ROLE;
REVOKE SET OPTION FOR voxflow_order_reader FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_order_reader;

GRANT USAGE ON SCHEMA app_private TO voxflow_order_status_writer;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid), app_private.current_user_id()
    TO voxflow_order_status_writer;

-- As with inventory writes, column-level UPDATE grants permit row locks while
-- the corresponding identity policies forbid updates to the locked rows.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id) ON public.users TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_user_read ON public.users
    FOR SELECT TO voxflow_order_status_writer USING (is_active);
CREATE POLICY order_status_writer_user_lock ON public.users
    FOR UPDATE TO voxflow_order_status_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_order_status_writer USING (is_active);
CREATE POLICY order_status_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_order_status_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_order_status_writer USING (is_active);
CREATE POLICY order_status_writer_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_order_status_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (id, tenant_id, status, confirmed_at, delivered_at, updated_at),
      UPDATE (status, confirmed_at, delivered_at) ON public.orders TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_order_read ON public.orders
    FOR SELECT TO voxflow_order_status_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY order_status_writer_order_update ON public.orders
    FOR UPDATE TO voxflow_order_status_writer
    USING (app_private.is_tenant_admin(tenant_id))
    WITH CHECK (app_private.is_tenant_admin(tenant_id) AND status IN ('confirmed', 'processing', 'shipped', 'delivered'));

GRANT INSERT (tenant_id, order_id, previous_status, new_status, changed_by, changed_by_type, reason, created_at)
    ON public.order_status_history TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_history_insert ON public.order_status_history
    FOR INSERT TO voxflow_order_status_writer WITH CHECK (
        app_private.is_tenant_admin(tenant_id) AND changed_by = app_private.current_user_id()
        AND changed_by_type = 'staff'
        AND (previous_status, new_status) IN (
            ('pending', 'confirmed'), ('confirmed', 'processing'), ('processing', 'shipped'), ('shipped', 'delivered')
        )
    );

GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, old_values, new_values, created_at)
    ON public.audit_logs TO voxflow_order_status_writer;
CREATE POLICY order_status_writer_audit_insert ON public.audit_logs
    FOR INSERT TO voxflow_order_status_writer WITH CHECK (
        app_private.is_tenant_admin(tenant_id) AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff' AND action = 'order.status.update' AND resource_type = 'order'
    );

GRANT voxflow_order_status_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_order_status_writer;

CREATE FUNCTION app_authorization.update_order_status(
    p_clerk_user_id text, p_tenant_id uuid, p_order_id uuid,
    p_expected_status text, p_target_status text, p_reason text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
    current_status text;
    allowed_next_status text;
    normalized_reason text;
    changed_at timestamptz;
    actual_updated_at timestamptz;
BEGIN
    -- Resolve and lock the authenticated actor and their membership before the
    -- order. This agrees with inventory writes and serializes with demotion.
    SELECT u.id INTO actor_id FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active FOR SHARE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'PERMISSION_DENIED');
    END IF;

    SELECT m.role INTO actor_role
    FROM public.tenant_memberships AS m JOIN public.tenants AS t ON t.id = m.tenant_id
    WHERE m.user_id = actor_id AND m.tenant_id = p_tenant_id AND m.is_active AND t.is_active
    FOR SHARE OF m, t;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;
    IF actor_role NOT IN ('owner', 'admin') THEN
        RETURN jsonb_build_object('code', 'PERMISSION_DENIED');
    END IF;

    normalized_reason := regexp_replace(p_reason, '^[[:space:]]+|[[:space:]]+$', '', 'g');
    IF normalized_reason IS NOT NULL AND char_length(normalized_reason) NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'Invalid order status reason' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);
    SELECT o.status INTO current_status FROM public.orders AS o
    WHERE o.tenant_id = p_tenant_id AND o.id = p_order_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;

    allowed_next_status := CASE current_status
        WHEN 'pending' THEN 'confirmed'
        WHEN 'confirmed' THEN 'processing'
        WHEN 'processing' THEN 'shipped'
        WHEN 'shipped' THEN 'delivered'
    END;
    IF current_status IS DISTINCT FROM p_expected_status OR allowed_next_status IS NULL
       OR p_target_status IS DISTINCT FROM allowed_next_status THEN
        RETURN jsonb_build_object('code', 'STATUS_CONFLICT');
    END IF;

    changed_at := clock_timestamp();
    UPDATE public.orders AS o
    SET status = allowed_next_status,
        confirmed_at = CASE WHEN allowed_next_status = 'confirmed' THEN changed_at ELSE o.confirmed_at END,
        delivered_at = CASE WHEN allowed_next_status = 'delivered' THEN changed_at ELSE o.delivered_at END
    WHERE o.tenant_id = p_tenant_id AND o.id = p_order_id
    RETURNING o.updated_at INTO actual_updated_at;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Order status update did not complete';
    END IF;

    INSERT INTO public.order_status_history (
        tenant_id, order_id, previous_status, new_status, changed_by, changed_by_type, reason, created_at
    ) VALUES (p_tenant_id, p_order_id, current_status, allowed_next_status, actor_id, 'staff', normalized_reason, changed_at);

    INSERT INTO public.audit_logs (
        tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, old_values, new_values, created_at
    ) VALUES (
        p_tenant_id, actor_id, 'staff', 'order.status.update', 'order', p_order_id,
        jsonb_build_object('status', current_status), jsonb_build_object('status', allowed_next_status), changed_at
    );

    RETURN jsonb_build_object('code', 'OK', 'order', jsonb_build_object(
        'id', p_order_id, 'status', allowed_next_status, 'updated_at', actual_updated_at
    ));
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.update_order_status(text, uuid, uuid, text, text, text)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.update_order_status(text, uuid, uuid, text, text, text) TO voxflow_backend;
RESET ROLE;
REVOKE SET OPTION FOR voxflow_order_status_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_order_status_writer;

COMMIT;
