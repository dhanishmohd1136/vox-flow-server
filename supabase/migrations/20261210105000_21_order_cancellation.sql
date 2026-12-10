BEGIN;

CREATE ROLE voxflow_order_cancellation_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

CREATE TABLE app_authorization.order_cancellation_receipts (
    tenant_id uuid NOT NULL,
    idempotency_key uuid NOT NULL,
    order_id uuid NOT NULL,
    actor_type text NOT NULL CHECK (actor_type IN ('customer', 'staff')),
    actor_id uuid NOT NULL,
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (tenant_id, idempotency_key),
    UNIQUE (tenant_id, order_id),
    FOREIGN KEY (tenant_id, order_id) REFERENCES public.orders (tenant_id, id) ON DELETE RESTRICT
);
ALTER TABLE app_authorization.order_cancellation_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_authorization.order_cancellation_receipts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON app_authorization.order_cancellation_receipts
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_order_cancellation_writer;
GRANT USAGE ON SCHEMA public TO voxflow_order_cancellation_writer;

-- Identity UPDATE column grants allow row locks. RLS forbids identity changes.
GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_tenant_read ON public.tenants
    FOR SELECT TO voxflow_order_cancellation_writer USING (is_active);
CREATE POLICY cancellation_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_order_cancellation_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (id, tenant_id, status, expires_at, revoked_at), UPDATE (id)
    ON public.guest_sessions TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_guest_read ON public.guest_sessions
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND id::text = current_setting('app.cancellation_actor_id', true)
        AND status = 'active' AND revoked_at IS NULL
    );
CREATE POLICY cancellation_guest_lock ON public.guest_sessions
    FOR UPDATE TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND id::text = current_setting('app.cancellation_actor_id', true)
        AND status = 'active' AND revoked_at IS NULL
    ) WITH CHECK (false);

GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id) ON public.users TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_user_read ON public.users
    FOR SELECT TO voxflow_order_cancellation_writer USING (is_active);
CREATE POLICY cancellation_user_lock ON public.users
    FOR UPDATE TO voxflow_order_cancellation_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_order_cancellation_writer USING (is_active);
CREATE POLICY cancellation_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_order_cancellation_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (tenant_id, id, guest_session_id, order_number, status, payment_method, payment_status),
      UPDATE (status, payment_status, cancelled_at)
    ON public.orders TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_order_read ON public.orders
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND id::text = current_setting('app.cancellation_order_id', true)
        AND (current_setting('app.cancellation_actor_type', true) = 'staff'
             OR guest_session_id::text = current_setting('app.cancellation_actor_id', true))
    );
CREATE POLICY cancellation_order_update ON public.orders
    FOR UPDATE TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND id::text = current_setting('app.cancellation_order_id', true)
        AND (current_setting('app.cancellation_actor_type', true) = 'staff'
             OR guest_session_id::text = current_setting('app.cancellation_actor_id', true))
    ) WITH CHECK (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND id::text = current_setting('app.cancellation_order_id', true)
        AND (current_setting('app.cancellation_actor_type', true) = 'staff'
             OR guest_session_id::text = current_setting('app.cancellation_actor_id', true))
        AND status = 'cancelled' AND payment_status = 'cancelled'
    );

GRANT SELECT (tenant_id, order_id, product_id, quantity)
    ON public.order_items TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_item_read ON public.order_items
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND order_id::text = current_setting('app.cancellation_order_id', true)
    );

GRANT SELECT (tenant_id, id, stock_quantity), UPDATE (stock_quantity)
    ON public.products TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_product_read ON public.products
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND EXISTS (
            SELECT 1 FROM public.order_items AS i
            WHERE i.tenant_id = products.tenant_id AND i.product_id = products.id
              AND i.order_id::text = current_setting('app.cancellation_order_id', true)
        )
    );
CREATE POLICY cancellation_product_update ON public.products
    FOR UPDATE TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND EXISTS (
            SELECT 1 FROM public.order_items AS i
            WHERE i.tenant_id = products.tenant_id AND i.product_id = products.id
              AND i.order_id::text = current_setting('app.cancellation_order_id', true)
        )
    ) WITH CHECK (tenant_id::text = current_setting('app.cancellation_tenant_id', true));

GRANT SELECT (tenant_id, order_id, product_id, movement_type, quantity_change),
      INSERT (tenant_id, order_id, product_id, movement_type, quantity_change, stock_before, stock_after,
              performed_by, metadata, created_at)
    ON public.inventory_movements TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_movement_read ON public.inventory_movements
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND order_id::text = current_setting('app.cancellation_order_id', true)
        AND movement_type IN ('sale', 'cancellation', 'return')
    );
CREATE POLICY cancellation_movement_insert ON public.inventory_movements
    FOR INSERT TO voxflow_order_cancellation_writer WITH CHECK (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND order_id::text = current_setting('app.cancellation_order_id', true)
        AND movement_type = 'cancellation'
        AND performed_by IS NOT DISTINCT FROM CASE WHEN current_setting('app.cancellation_actor_type', true) = 'staff'
            THEN nullif(current_setting('app.cancellation_actor_id', true), '')::uuid END
    );

GRANT INSERT (tenant_id, order_id, previous_status, new_status, changed_by, changed_by_type, reason, metadata, created_at)
    ON public.order_status_history TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_history_insert ON public.order_status_history
    FOR INSERT TO voxflow_order_cancellation_writer WITH CHECK (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND order_id::text = current_setting('app.cancellation_order_id', true)
        AND previous_status IN ('pending', 'confirmed', 'processing') AND new_status = 'cancelled'
        AND changed_by_type = current_setting('app.cancellation_actor_type', true)
        AND changed_by IS NOT DISTINCT FROM CASE WHEN changed_by_type = 'staff'
            THEN nullif(current_setting('app.cancellation_actor_id', true), '')::uuid END
    );

GRANT INSERT (tenant_id, actor_user_id, guest_session_id, actor_type, action, resource_type, resource_id, old_values,
              new_values, created_at)
    ON public.audit_logs TO voxflow_order_cancellation_writer;
CREATE POLICY cancellation_audit_insert ON public.audit_logs
    FOR INSERT TO voxflow_order_cancellation_writer WITH CHECK (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND resource_id::text = current_setting('app.cancellation_order_id', true)
        AND actor_type = current_setting('app.cancellation_actor_type', true)
        AND coalesce(actor_user_id, guest_session_id)::text = current_setting('app.cancellation_actor_id', true)
        AND action = 'order.cancel' AND resource_type = 'order'
    );

GRANT SELECT, INSERT ON app_authorization.order_cancellation_receipts TO voxflow_order_cancellation_writer;
-- A tenant-wide read detects key collisions across actors. The replay helper
-- returns a stored receipt only when the current authorized actor matches.
CREATE POLICY cancellation_receipt_read ON app_authorization.order_cancellation_receipts
    FOR SELECT TO voxflow_order_cancellation_writer USING (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
    );
CREATE POLICY cancellation_receipt_insert ON app_authorization.order_cancellation_receipts
    FOR INSERT TO voxflow_order_cancellation_writer WITH CHECK (
        tenant_id::text = current_setting('app.cancellation_tenant_id', true)
        AND order_id::text = current_setting('app.cancellation_order_id', true)
        AND actor_id::text = current_setting('app.cancellation_actor_id', true)
        AND actor_type = current_setting('app.cancellation_actor_type', true)
    );

GRANT voxflow_order_cancellation_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_order_cancellation_writer;

CREATE FUNCTION app_authorization.lock_cancellation_guest(p_tenant_id uuid, p_guest_session_id uuid)
RETURNS timestamptz
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    guest_expiry timestamptz;
BEGIN
    PERFORM set_config('app.cancellation_tenant_id', p_tenant_id::text, true);
    PERFORM set_config('app.cancellation_actor_id', p_guest_session_id::text, true);
    PERFORM set_config('app.cancellation_actor_type', 'customer', true);

    -- Revocation and checkout use the same tenant-before-session lock order.
    PERFORM t.id FROM public.tenants AS t
    WHERE t.id = p_tenant_id AND t.is_active FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    SELECT s.expires_at INTO guest_expiry FROM public.guest_sessions AS s
    WHERE s.tenant_id = p_tenant_id AND s.id = p_guest_session_id
      AND s.status = 'active' AND s.revoked_at IS NULL
    FOR SHARE;
    IF guest_expiry <= clock_timestamp() THEN
        RETURN NULL;
    END IF;
    RETURN guest_expiry;
END;
$$;

CREATE FUNCTION app_authorization.preview_guest_order_cancellation(
    p_tenant_id uuid, p_guest_session_id uuid, p_order_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    order_state record;
BEGIN
    IF app_authorization.lock_cancellation_guest(p_tenant_id, p_guest_session_id) IS NULL THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;

    PERFORM set_config('app.cancellation_order_id', p_order_id::text, true);
    SELECT o.order_number, o.status, o.payment_method, o.payment_status INTO order_state
    FROM public.orders AS o
    WHERE o.tenant_id = p_tenant_id AND o.guest_session_id = p_guest_session_id AND o.id = p_order_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;
    IF order_state.status <> 'pending' THEN
        RETURN jsonb_build_object('code', 'STATUS_CONFLICT');
    END IF;
    IF order_state.payment_method <> 'cash_on_delivery' OR order_state.payment_status <> 'pending' THEN
        RETURN jsonb_build_object('code', 'UNSUPPORTED_PAYMENT_STATE');
    END IF;
    RETURN jsonb_build_object('code', 'OK', 'order_number', order_state.order_number);
END;
$$;

CREATE FUNCTION app_authorization.cancel_authorized_order(
    p_tenant_id uuid, p_actor_id uuid, p_actor_type text, p_order_id uuid, p_key uuid,
    p_expected_status text, p_guest_expiry timestamptz, p_proof_expiry timestamptz, p_proof_sha256 text, p_reason text
)
RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET TimeZone = 'UTC'
AS $$
DECLARE
    normalized_reason text;
    request_digest bytea;
    replay record;
    order_state record;
    item_count integer;
    locked_product_count integer := 0;
    restored_units bigint := 0;
    product record;
    stock_after integer;
    changed_at timestamptz;
    staff_id uuid;
    guest_id uuid;
    guest_metadata jsonb := '{}'::jsonb;
    result jsonb;
BEGIN
    normalized_reason := regexp_replace(p_reason, '^[[:space:]]+|[[:space:]]+$', '', 'g');
    IF p_key IS NULL OR normalized_reason IS NULL
       OR char_length(normalized_reason) NOT BETWEEN 1 AND 300 OR normalized_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Invalid cancellation arguments' USING ERRCODE = '22023';
    END IF;
    IF p_actor_type = 'customer' THEN
        guest_id := p_actor_id;
        guest_metadata := jsonb_build_object('guest_session_id', guest_id);
        IF p_proof_expiry IS NULL OR p_proof_sha256 IS NULL OR p_proof_sha256 !~ '^[0-9a-f]{64}$' THEN
            RETURN jsonb_build_object('code', 'CANCELLATION_STALE');
        END IF;
    ELSE
        staff_id := p_actor_id;
    END IF;

    -- JSON array order is fixed and preserves component boundaries. Persist
    -- the fingerprint and receipt without duplicating the cancellation reason.
    request_digest := sha256(convert_to(jsonb_build_array(
        p_tenant_id, p_actor_type, p_actor_id, p_order_id, p_expected_status, p_proof_sha256, normalized_reason
    )::text, 'UTF8'));
    PERFORM pg_advisory_xact_lock(hashtextextended('cancellation:' || p_tenant_id || ':' || p_key, 0));

    IF p_guest_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    SELECT r.actor_type, r.actor_id, r.order_id, r.request_fingerprint,
           CASE WHEN r.actor_id = p_actor_id AND r.actor_type = p_actor_type AND r.order_id = p_order_id
                THEN r.receipt END AS receipt
    INTO replay FROM app_authorization.order_cancellation_receipts AS r
    WHERE r.tenant_id = p_tenant_id AND r.idempotency_key = p_key;
    IF FOUND THEN
        IF replay.receipt IS NULL OR replay.request_fingerprint IS DISTINCT FROM request_digest THEN
            RETURN jsonb_build_object('code', 'IDEMPOTENCY_CONFLICT');
        END IF;
        RETURN jsonb_build_object('code', 'OK', 'cancellation', replay.receipt);
    END IF;

    PERFORM set_config('app.cancellation_order_id', p_order_id::text, true);
    SELECT o.order_number, o.status, o.payment_method, o.payment_status INTO order_state
    FROM public.orders AS o
    WHERE o.tenant_id = p_tenant_id AND o.id = p_order_id
      AND (staff_id IS NOT NULL OR o.guest_session_id = guest_id)
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;
    IF p_guest_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    IF p_proof_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'CANCELLATION_STALE');
    END IF;
    IF order_state.status IS DISTINCT FROM p_expected_status
       OR order_state.status NOT IN ('pending', 'confirmed', 'processing')
       OR (guest_id IS NOT NULL AND order_state.status <> 'pending') THEN
        RETURN jsonb_build_object('code', 'STATUS_CONFLICT');
    END IF;
    IF order_state.payment_method <> 'cash_on_delivery' OR order_state.payment_status <> 'pending' THEN
        RETURN jsonb_build_object('code', 'UNSUPPORTED_PAYMENT_STATE');
    END IF;

    -- Order snapshots supply the requested restoration. Every item must
    -- match exactly one original sale, with no extra sale or prior restoration.
    SELECT count(*) INTO item_count FROM public.order_items AS i
    WHERE i.tenant_id = p_tenant_id AND i.order_id = p_order_id;
    IF item_count = 0 OR EXISTS (
        SELECT 1
        FROM (
            SELECT i.product_id, i.quantity FROM public.order_items AS i
            WHERE i.tenant_id = p_tenant_id AND i.order_id = p_order_id
        ) AS items
        FULL JOIN (
            SELECT m.product_id, m.quantity_change FROM public.inventory_movements AS m
            WHERE m.tenant_id = p_tenant_id AND m.order_id = p_order_id AND m.movement_type = 'sale'
        ) AS sales USING (product_id)
        WHERE items.product_id IS NULL OR sales.product_id IS NULL OR items.quantity <> -sales.quantity_change::bigint
    ) OR EXISTS (
        SELECT 1 FROM public.inventory_movements AS m
        WHERE m.tenant_id = p_tenant_id AND m.order_id = p_order_id AND m.movement_type IN ('cancellation', 'return')
    ) THEN
        RETURN jsonb_build_object('code', 'RESTORATION_UNAVAILABLE');
    END IF;

    -- Hold all product locks before the first write. UUID ordering matches
    -- checkout, and BIGINT arithmetic avoids an overflowing integer addition.
    FOR product IN
        SELECT p.id, p.stock_quantity, i.quantity
        FROM public.order_items AS i JOIN public.products AS p
          ON p.tenant_id = i.tenant_id AND p.id = i.product_id
        WHERE i.tenant_id = p_tenant_id AND i.order_id = p_order_id
        ORDER BY p.id FOR UPDATE OF p
    LOOP
        locked_product_count := locked_product_count + 1;
        restored_units := restored_units + product.quantity;
        IF product.stock_quantity::bigint + product.quantity > 2147483647 THEN
            RETURN jsonb_build_object('code', 'STOCK_OVERFLOW');
        END IF;
    END LOOP;
    IF locked_product_count <> item_count THEN
        RETURN jsonb_build_object('code', 'RESTORATION_UNAVAILABLE');
    END IF;

    changed_at := clock_timestamp();
    IF p_guest_expiry <= changed_at THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    IF p_proof_expiry <= changed_at THEN
        RETURN jsonb_build_object('code', 'CANCELLATION_STALE');
    END IF;

    UPDATE public.orders AS o SET status = 'cancelled', payment_status = 'cancelled', cancelled_at = changed_at
    WHERE o.tenant_id = p_tenant_id AND o.id = p_order_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Order cancellation update did not complete';
    END IF;

    FOR product IN
        SELECT i.product_id, i.quantity FROM public.order_items AS i
        WHERE i.tenant_id = p_tenant_id AND i.order_id = p_order_id ORDER BY i.product_id
    LOOP
        UPDATE public.products AS p SET stock_quantity = p.stock_quantity + product.quantity
        WHERE p.tenant_id = p_tenant_id AND p.id = product.product_id
        RETURNING p.stock_quantity INTO stock_after;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Order stock restoration did not complete';
        END IF;
        INSERT INTO public.inventory_movements (
            tenant_id, order_id, product_id, movement_type, quantity_change,
            stock_before, stock_after, performed_by, metadata, created_at
        ) VALUES (
            p_tenant_id, p_order_id, product.product_id, 'cancellation', product.quantity,
            stock_after - product.quantity, stock_after, staff_id, guest_metadata, changed_at
        );
    END LOOP;

    INSERT INTO public.order_status_history (
        tenant_id, order_id, previous_status, new_status, changed_by, changed_by_type, reason, metadata, created_at
    ) VALUES (
        p_tenant_id, p_order_id, order_state.status, 'cancelled', staff_id, p_actor_type, normalized_reason,
        guest_metadata, changed_at
    );
    INSERT INTO public.audit_logs (
        tenant_id, actor_user_id, guest_session_id, actor_type, action, resource_type, resource_id,
        old_values, new_values, created_at
    ) VALUES (
        p_tenant_id, staff_id, guest_id, p_actor_type, 'order.cancel', 'order', p_order_id,
        jsonb_build_object('status', order_state.status, 'payment_status', order_state.payment_status),
        jsonb_build_object('status', 'cancelled', 'payment_status', 'cancelled',
                           'restored_product_count', item_count, 'restored_unit_count', restored_units),
        changed_at
    );

    result := jsonb_build_object(
        'id', p_order_id, 'order_number', order_state.order_number, 'previous_status', order_state.status,
        'status', 'cancelled', 'payment_method', 'simulated_cod', 'payment_status', 'cancelled', 'cancelled_at', changed_at
    );
    INSERT INTO app_authorization.order_cancellation_receipts (
        tenant_id, idempotency_key, order_id, actor_type, actor_id, request_fingerprint, receipt
    ) VALUES (p_tenant_id, p_key, p_order_id, p_actor_type, p_actor_id, request_digest, result);
    RETURN jsonb_build_object('code', 'OK', 'cancellation', result);
END;
$$;

CREATE FUNCTION app_authorization.cancel_guest_order(
    p_tenant_id uuid, p_guest_session_id uuid, p_order_id uuid, p_key uuid,
    p_proof_expiry timestamptz, p_proof_sha256 text, p_reason text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    guest_expiry timestamptz;
BEGIN
    guest_expiry := app_authorization.lock_cancellation_guest(p_tenant_id, p_guest_session_id);
    IF guest_expiry IS NULL THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    RETURN app_authorization.cancel_authorized_order(
        p_tenant_id, p_guest_session_id, 'customer', p_order_id, p_key, 'pending',
        guest_expiry, p_proof_expiry, p_proof_sha256, p_reason
    );
END;
$$;

CREATE FUNCTION app_authorization.cancel_staff_order(
    p_clerk_user_id text, p_tenant_id uuid, p_order_id uuid, p_key uuid, p_expected_status text, p_reason text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
BEGIN
    -- Follow status updates and stock adjustments: user, then membership
    -- and tenant, then the operation-specific key and order.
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
    PERFORM set_config('app.cancellation_tenant_id', p_tenant_id::text, true);
    PERFORM set_config('app.cancellation_actor_id', actor_id::text, true);
    PERFORM set_config('app.cancellation_actor_type', 'staff', true);
    RETURN app_authorization.cancel_authorized_order(
        p_tenant_id, actor_id, 'staff', p_order_id, p_key, p_expected_status, NULL, NULL, NULL, p_reason
    );
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.lock_cancellation_guest(uuid, uuid),
    app_authorization.cancel_authorized_order(uuid, uuid, text, uuid, uuid, text, timestamptz, timestamptz, text, text),
    app_authorization.preview_guest_order_cancellation(uuid, uuid, uuid),
    app_authorization.cancel_guest_order(uuid, uuid, uuid, uuid, timestamptz, text, text),
    app_authorization.cancel_staff_order(text, uuid, uuid, uuid, text, text)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.preview_guest_order_cancellation(uuid, uuid, uuid),
    app_authorization.cancel_guest_order(uuid, uuid, uuid, uuid, timestamptz, text, text),
    app_authorization.cancel_staff_order(text, uuid, uuid, uuid, text, text) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_order_cancellation_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_order_cancellation_writer;

COMMIT;
