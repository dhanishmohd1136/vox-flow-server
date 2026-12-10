BEGIN;

-- Preserve existing orders. New website confirmations carry their quote identity
-- and the original response with the delivery snapshot stored only in its order column.
ALTER TABLE public.orders
    ADD COLUMN quote_id uuid,
    ADD COLUMN creation_token_digest text,
    ADD COLUMN creation_response jsonb,
    ADD CONSTRAINT order_creation_identity_complete CHECK (
        (quote_id IS NULL AND creation_token_digest IS NULL AND creation_response IS NULL)
        OR (quote_id IS NOT NULL AND creation_token_digest IS NOT NULL
            AND creation_token_digest ~ '^[0-9a-f]{64}$'
            AND jsonb_typeof(creation_response) IS NOT DISTINCT FROM 'object')
    );

CREATE UNIQUE INDEX idx_order_confirmation_once ON public.orders (tenant_id, quote_id)
    WHERE quote_id IS NOT NULL;

-- Preserve the staff role's existing column access and tenant policy. A
-- table-level SELECT grant would automatically include the new retry data.
REVOKE SELECT ON public.orders FROM voxflow_app;
GRANT SELECT (id, tenant_id, customer_id, guest_session_id, conversation_id,
              order_number, idempotency_key, status, payment_method, payment_status,
              currency, subtotal, shipping_fee, discount_amount, total_amount,
              customer_snapshot, shipping_address, source, notes, confirmed_at,
              cancelled_at, delivered_at, created_at, updated_at)
    ON public.orders TO voxflow_app;

CREATE ROLE voxflow_order_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_order_writer;
GRANT USAGE ON SCHEMA public TO voxflow_order_writer;

-- The writer has no login and the runtime cannot assume it. The functions pin a
-- tenant and guest scope for RLS, then authorize them under row locks.
GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_order_writer;
CREATE POLICY order_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_order_writer
    USING (is_active AND id::text = current_setting('app.order_tenant_id', true));
CREATE POLICY order_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_order_writer
    USING (is_active AND id::text = current_setting('app.order_tenant_id', true)) WITH CHECK (false);

GRANT SELECT (tenant_id, currency), UPDATE (tenant_id)
    ON public.tenant_settings TO voxflow_order_writer;
CREATE POLICY order_writer_settings_read ON public.tenant_settings
    FOR SELECT TO voxflow_order_writer USING (tenant_id::text = current_setting('app.order_tenant_id', true));
CREATE POLICY order_writer_settings_lock ON public.tenant_settings
    FOR UPDATE TO voxflow_order_writer USING (tenant_id::text = current_setting('app.order_tenant_id', true))
    WITH CHECK (false);

GRANT SELECT (id, tenant_id, status, revoked_at, expires_at, customer_id), UPDATE (customer_id)
    ON public.guest_sessions TO voxflow_order_writer;
CREATE POLICY order_writer_guest_read ON public.guest_sessions
    FOR SELECT TO voxflow_order_writer USING (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND id::text = current_setting('app.order_guest_session_id', true)
        AND status = 'active' AND revoked_at IS NULL
    );
CREATE POLICY order_writer_guest_lock_and_attach ON public.guest_sessions
    FOR UPDATE TO voxflow_order_writer USING (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND id::text = current_setting('app.order_guest_session_id', true)
        AND status = 'active' AND revoked_at IS NULL
    ) WITH CHECK (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND id::text = current_setting('app.order_guest_session_id', true)
        AND status = 'active' AND revoked_at IS NULL AND customer_id IS NOT NULL
    );

GRANT SELECT (id, tenant_id, is_active), INSERT (id, tenant_id, full_name), UPDATE (id)
    ON public.customers TO voxflow_order_writer;
CREATE POLICY order_writer_customer_read ON public.customers
    FOR SELECT TO voxflow_order_writer
    USING (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true));
CREATE POLICY order_writer_customer_lock ON public.customers
    FOR UPDATE TO voxflow_order_writer
    USING (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true)) WITH CHECK (false);
CREATE POLICY order_writer_customer_create ON public.customers
    FOR INSERT TO voxflow_order_writer
    WITH CHECK (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true));

GRANT SELECT (id, tenant_id, name, sku, price, currency, stock_quantity, is_active), UPDATE (stock_quantity)
    ON public.products TO voxflow_order_writer;
CREATE POLICY order_writer_product_read ON public.products
    FOR SELECT TO voxflow_order_writer
    USING (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true));
CREATE POLICY order_writer_product_update ON public.products
    FOR UPDATE TO voxflow_order_writer
    USING (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true))
    WITH CHECK (is_active AND tenant_id::text = current_setting('app.order_tenant_id', true));

-- The key is tenant-wide, so the lookup can detect a collision from another
-- session. The function tests original ownership before building a response.
GRANT SELECT (tenant_id, guest_session_id, idempotency_key, quote_id, creation_token_digest,
              creation_response, shipping_address),
      INSERT (id, tenant_id, guest_session_id, customer_id, order_number, idempotency_key,
              status, payment_method, payment_status, currency, subtotal, shipping_fee,
              discount_amount, customer_snapshot, shipping_address, source, created_at,
              updated_at, quote_id, creation_token_digest, creation_response)
    ON public.orders TO voxflow_order_writer;
CREATE POLICY order_writer_order_read ON public.orders
    FOR SELECT TO voxflow_order_writer USING (tenant_id::text = current_setting('app.order_tenant_id', true));
CREATE POLICY order_writer_order_create ON public.orders
    FOR INSERT TO voxflow_order_writer WITH CHECK (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND guest_session_id::text = current_setting('app.order_guest_session_id', true)
        AND source = 'website' AND status = 'pending'
        AND payment_method = 'cash_on_delivery' AND payment_status = 'pending'
        AND conversation_id IS NULL AND quote_id IS NOT NULL
    );

GRANT INSERT (tenant_id, order_id, product_id, product_name, product_sku, unit_price, quantity, product_snapshot,
              created_at)
    ON public.order_items TO voxflow_order_writer;
CREATE POLICY order_writer_item_create ON public.order_items
    FOR INSERT TO voxflow_order_writer WITH CHECK (tenant_id::text = current_setting('app.order_tenant_id', true));

GRANT INSERT (tenant_id, order_id, product_id, movement_type, quantity_change, stock_before, stock_after,
              metadata, created_at)
    ON public.inventory_movements TO voxflow_order_writer;
CREATE POLICY order_writer_movement_create ON public.inventory_movements
    FOR INSERT TO voxflow_order_writer WITH CHECK (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND movement_type = 'sale' AND order_id IS NOT NULL AND performed_by IS NULL
    );

GRANT INSERT (tenant_id, order_id, new_status, changed_by_type, metadata, created_at)
    ON public.order_status_history TO voxflow_order_writer;
CREATE POLICY order_writer_history_create ON public.order_status_history
    FOR INSERT TO voxflow_order_writer WITH CHECK (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND previous_status IS NULL AND new_status = 'pending'
        AND changed_by_type = 'customer' AND changed_by IS NULL
    );

GRANT INSERT (tenant_id, guest_session_id, actor_type, action, resource_type, resource_id, new_values, created_at)
    ON public.audit_logs TO voxflow_order_writer;
CREATE POLICY order_writer_audit_create ON public.audit_logs
    FOR INSERT TO voxflow_order_writer WITH CHECK (
        tenant_id::text = current_setting('app.order_tenant_id', true)
        AND guest_session_id::text = current_setting('app.order_guest_session_id', true)
        AND actor_type = 'customer' AND actor_user_id IS NULL
        AND action = 'order.create' AND resource_type = 'order'
    );

GRANT voxflow_order_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_order_writer;

-- The callers have already checked the opaque cookie and pass its verified IDs.
-- Recheck the active tenant and original guest under the same lock order as revocation.
CREATE FUNCTION app_authorization.lock_order_guest(p_tenant_id uuid, p_guest_session_id uuid)
RETURNS TABLE (customer_id uuid, expires_at timestamptz)
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM set_config('app.order_tenant_id', p_tenant_id::text, true);
    PERFORM set_config('app.order_guest_session_id', p_guest_session_id::text, true);

    PERFORM t.id FROM public.tenants AS t
    WHERE t.id = p_tenant_id AND t.is_active
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.customer_id, s.expires_at FROM public.guest_sessions AS s
    WHERE s.tenant_id = p_tenant_id AND s.id = p_guest_session_id
      AND s.status = 'active' AND s.revoked_at IS NULL
    FOR UPDATE;
END;
$$;

CREATE FUNCTION app_authorization.quote_guest_order(
    p_tenant_id uuid, p_guest_session_id uuid, p_products uuid[]
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    guest_expiry timestamptz;
    workspace_currency text;
    published_products jsonb;
BEGIN
    SELECT s.expires_at INTO guest_expiry
    FROM app_authorization.lock_order_guest(p_tenant_id, p_guest_session_id) AS s;
    IF guest_expiry IS NULL OR guest_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    IF p_products IS NULL OR cardinality(p_products) NOT BETWEEN 1 AND 50
       OR cardinality(p_products) <> (SELECT count(DISTINCT product_id) FROM unnest(p_products) AS product_id) THEN
        RETURN jsonb_build_object('code', 'QUOTE_INVALID');
    END IF;

    -- Read the settings and products in one snapshot, without reserving stock.
    SELECT ts.currency, coalesce(jsonb_agg(jsonb_build_object(
        'product_id', p.id, 'name', p.name, 'sku', p.sku, 'unit_price', p.price::text,
        'currency', p.currency, 'stock_quantity', p.stock_quantity
    ) ORDER BY p.id) FILTER (WHERE p.id IS NOT NULL), '[]'::jsonb)
    INTO workspace_currency, published_products
    FROM public.tenant_settings AS ts
    LEFT JOIN public.products AS p
        ON p.tenant_id = ts.tenant_id AND p.id = ANY(p_products) AND p.is_active AND p.currency = ts.currency
    WHERE ts.tenant_id = p_tenant_id
    GROUP BY ts.currency;

    IF workspace_currency IS NULL OR jsonb_array_length(published_products) <> cardinality(p_products) THEN
        RETURN jsonb_build_object('code', 'NOT_FOUND');
    END IF;
    RETURN jsonb_build_object('code', 'OK', 'currency', workspace_currency, 'products', published_products);
END;
$$;

CREATE FUNCTION app_authorization.confirm_guest_order(
    p_tenant_id uuid, p_guest_session_id uuid, p_key uuid, p_claims jsonb, p_token_digest text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    guest_expiry timestamptz;
    quote_expiry timestamptz;
    order_customer_id uuid;
    order_id uuid;
    order_number text;
    quoted_id uuid;
    saved_guest_id uuid;
    saved_quote_id uuid;
    saved_digest text;
    saved_response jsonb;
    saved_delivery jsonb;
    delivery jsonb;
    workspace_currency text;
    quote_line jsonb;
    current_product record;
    purchased_items jsonb := '[]'::jsonb;
    calculated_subtotal numeric := 0;
    calculated_line_total numeric;
    insufficient_stock boolean := false;
    product_count integer;
    created_at timestamptz;
    creation_result jsonb;
BEGIN
    SELECT s.customer_id, s.expires_at INTO order_customer_id, guest_expiry
    FROM app_authorization.lock_order_guest(p_tenant_id, p_guest_session_id) AS s;
    IF guest_expiry IS NULL OR guest_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;

    IF p_key IS NULL OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
       OR p_claims->'version' IS DISTINCT FROM '1'::jsonb
       OR p_claims->>'tenant_id' IS DISTINCT FROM p_tenant_id::text
       OR p_claims->>'guest_session_id' IS DISTINCT FROM p_guest_session_id::text
       OR p_claims->>'payment_method' IS DISTINCT FROM 'simulated_cod'
       OR p_claims->>'quote_id' IS NULL THEN
        RETURN jsonb_build_object('code', 'QUOTE_INVALID');
    END IF;
    quoted_id := (p_claims->>'quote_id')::uuid;

    -- Lock the exact tenant-wide key across sessions. A hash collision can
    -- delay another key, but only the exact tenant/key pair determines replay.
    PERFORM pg_advisory_xact_lock(hashtextextended('order:' || p_tenant_id || ':' || p_key, 0));

    IF guest_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;

    SELECT
        o.guest_session_id,
        o.quote_id,
        o.creation_token_digest,
        CASE WHEN o.guest_session_id = p_guest_session_id THEN o.creation_response END,
        CASE WHEN o.guest_session_id = p_guest_session_id THEN o.shipping_address END
    INTO saved_guest_id, saved_quote_id, saved_digest, saved_response, saved_delivery
    FROM public.orders AS o
    WHERE o.tenant_id = p_tenant_id AND o.idempotency_key = p_key::text;
    IF FOUND THEN
        IF saved_guest_id IS DISTINCT FROM p_guest_session_id
           OR saved_quote_id IS DISTINCT FROM quoted_id OR saved_digest IS DISTINCT FROM p_token_digest THEN
            RETURN jsonb_build_object('code', 'IDEMPOTENCY_CONFLICT');
        END IF;
        RETURN jsonb_build_object(
            'code', 'OK', 'replayed', true, 'order', saved_response || jsonb_build_object('delivery', saved_delivery)
        );
    END IF;

    -- A quote belongs to one guest. Its row lock serializes retries using
    -- different keys, and the partial unique index is the final backstop.
    IF EXISTS (
        SELECT 1 FROM public.orders AS o
        WHERE o.tenant_id = p_tenant_id AND o.quote_id = quoted_id
    ) THEN
        RETURN jsonb_build_object('code', 'IDEMPOTENCY_CONFLICT');
    END IF;

    quote_expiry := (p_claims->>'expires_at')::timestamptz;
    IF quote_expiry IS NULL OR quote_expiry <= clock_timestamp() THEN
        RETURN jsonb_build_object('code', 'QUOTE_STALE');
    END IF;

    delivery := p_claims->'delivery';
    IF jsonb_typeof(delivery) IS DISTINCT FROM 'object'
       OR char_length(delivery->>'recipient_name') IS NULL
       OR char_length(delivery->>'recipient_name') NOT BETWEEN 1 AND 150
       OR jsonb_typeof(p_claims->'items') IS DISTINCT FROM 'array' THEN
        RETURN jsonb_build_object('code', 'QUOTE_INVALID');
    END IF;
    product_count := jsonb_array_length(p_claims->'items');
    IF product_count NOT BETWEEN 1 AND 50 OR product_count <> (
        SELECT count(DISTINCT (item->>'product_id')::uuid)
        FROM jsonb_array_elements(p_claims->'items') AS item
    ) THEN
        RETURN jsonb_build_object('code', 'QUOTE_INVALID');
    END IF;

    -- Settings before products matches staff product creation. The currency
    -- cannot change until commit after we acquire this lock.
    SELECT ts.currency INTO workspace_currency
    FROM public.tenant_settings AS ts WHERE ts.tenant_id = p_tenant_id FOR SHARE;
    IF workspace_currency IS NULL OR workspace_currency IS DISTINCT FROM p_claims->>'currency' THEN
        RETURN jsonb_build_object('code', 'QUOTE_STALE');
    END IF;

    -- Acquire product locks one at a time in UUID order across all customers.
    -- Staff adjustments and edits acquire the same product row lock.
    FOR quote_line IN
        SELECT item FROM jsonb_array_elements(p_claims->'items') AS item ORDER BY (item->>'product_id')::uuid
    LOOP
        IF coalesce(quote_line->>'quantity', '') !~ '^([1-9][0-9]?|100)$' THEN
            RETURN jsonb_build_object('code', 'QUOTE_INVALID');
        END IF;
        SELECT p.id, p.name, p.sku, p.price, p.currency, p.stock_quantity INTO current_product
        FROM public.products AS p
        WHERE p.tenant_id = p_tenant_id AND p.id = (quote_line->>'product_id')::uuid AND p.is_active
        FOR UPDATE;

        IF guest_expiry <= clock_timestamp() THEN
            RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
        END IF;
        IF quote_expiry <= clock_timestamp() THEN
            RETURN jsonb_build_object('code', 'QUOTE_STALE');
        END IF;
        IF NOT FOUND OR current_product.name IS DISTINCT FROM quote_line->>'name'
           OR current_product.sku IS DISTINCT FROM quote_line->>'sku'
           OR current_product.currency IS DISTINCT FROM workspace_currency
           OR current_product.price::text IS DISTINCT FROM quote_line->>'unit_price' THEN
            RETURN jsonb_build_object('code', 'QUOTE_STALE');
        END IF;

        calculated_line_total := current_product.price * (quote_line->>'quantity')::integer;
        calculated_subtotal := calculated_subtotal + calculated_line_total;
        IF calculated_subtotal > 999999999999.99 THEN
            RETURN jsonb_build_object('code', 'AMOUNT_LIMIT');
        END IF;
        IF calculated_line_total::numeric(14,2)::text IS DISTINCT FROM quote_line->>'line_total' THEN
            RETURN jsonb_build_object('code', 'QUOTE_STALE');
        END IF;

        IF current_product.stock_quantity < (quote_line->>'quantity')::integer THEN
            insufficient_stock := true;
        END IF;
        purchased_items := purchased_items || jsonb_build_array(jsonb_build_object(
            'product_id', current_product.id, 'name', current_product.name, 'sku', current_product.sku,
            'quantity', (quote_line->>'quantity')::integer, 'unit_price', current_product.price::text,
            'line_total', calculated_line_total::numeric(14,2)::text
        ));
    END LOOP;

    IF calculated_subtotal::numeric(14,2)::text IS DISTINCT FROM p_claims->>'subtotal'
       OR calculated_subtotal::numeric(14,2)::text IS DISTINCT FROM p_claims->>'total'
       OR p_claims->>'shipping_fee' IS DISTINCT FROM '0.00'
       OR p_claims->>'discount_amount' IS DISTINCT FROM '0.00' THEN
        RETURN jsonb_build_object('code', 'QUOTE_STALE');
    END IF;
    IF insufficient_stock THEN
        RETURN jsonb_build_object('code', 'INSUFFICIENT_STOCK');
    END IF;

    -- Identity comes only from the locked original guest. A newly seen name
    -- cannot match or merge another customer profile.
    IF order_customer_id IS NOT NULL THEN
        PERFORM c.id FROM public.customers AS c
        WHERE c.tenant_id = p_tenant_id AND c.id = order_customer_id AND c.is_active
        FOR SHARE;
        IF NOT FOUND THEN
            RETURN jsonb_build_object('code', 'NOT_FOUND');
        END IF;
    END IF;

    created_at := clock_timestamp();
    IF guest_expiry <= created_at THEN
        RETURN jsonb_build_object('code', 'SESSION_EXPIRED');
    END IF;
    IF quote_expiry <= created_at THEN
        RETURN jsonb_build_object('code', 'QUOTE_STALE');
    END IF;

    IF order_customer_id IS NULL THEN
        order_customer_id := gen_random_uuid();
        INSERT INTO public.customers (id, tenant_id, full_name)
        VALUES (order_customer_id, p_tenant_id, delivery->>'recipient_name');

        UPDATE public.guest_sessions AS s SET customer_id = order_customer_id
        WHERE s.tenant_id = p_tenant_id AND s.id = p_guest_session_id AND s.customer_id IS NULL;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Guest customer association did not complete';
        END IF;
    END IF;

    order_id := gen_random_uuid();
    order_number := 'VF-' || upper(replace(order_id::text, '-', ''));
    creation_result := jsonb_build_object(
        'id', order_id, 'order_number', order_number, 'status', 'pending',
        'payment_method', 'simulated_cod', 'payment_status', 'pending',
        'items', purchased_items, 'currency', workspace_currency,
        'subtotal', calculated_subtotal::numeric(14,2)::text,
        'shipping_fee', '0.00', 'discount_amount', '0.00', 'total', calculated_subtotal::numeric(14,2)::text,
        'created_at', created_at, 'updated_at', created_at
    );

    INSERT INTO public.orders (
        id, tenant_id, guest_session_id, customer_id, order_number, idempotency_key,
        status, payment_method, payment_status, currency, subtotal, shipping_fee, discount_amount,
        customer_snapshot, shipping_address, source, created_at, updated_at,
        quote_id, creation_token_digest, creation_response
    ) VALUES (
        order_id, p_tenant_id, p_guest_session_id, order_customer_id, order_number, p_key::text,
        'pending', 'cash_on_delivery', 'pending', workspace_currency, calculated_subtotal, 0, 0,
        jsonb_build_object('full_name', delivery->>'recipient_name'), delivery, 'website', created_at, created_at,
        quoted_id, p_token_digest, creation_result
    );

    FOR quote_line IN SELECT item FROM jsonb_array_elements(purchased_items) AS item LOOP
        INSERT INTO public.order_items (
            tenant_id, order_id, product_id, product_name, product_sku, unit_price, quantity,
            product_snapshot, created_at
        ) VALUES (
            p_tenant_id, order_id, (quote_line->>'product_id')::uuid, quote_line->>'name', quote_line->>'sku',
            (quote_line->>'unit_price')::numeric, (quote_line->>'quantity')::integer,
            jsonb_build_object('name', quote_line->>'name', 'sku', quote_line->>'sku', 'currency', workspace_currency),
            created_at
        );

        -- The row is already locked and checked. RETURNING captures the actual
        -- balance for the movement, including a successful exact-stock sale.
        UPDATE public.products AS p
        SET stock_quantity = p.stock_quantity - (quote_line->>'quantity')::integer
        WHERE p.tenant_id = p_tenant_id AND p.id = (quote_line->>'product_id')::uuid
        RETURNING p.stock_quantity INTO current_product;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Order stock update did not complete';
        END IF;
        INSERT INTO public.inventory_movements (
            tenant_id, order_id, product_id, movement_type, quantity_change, stock_before, stock_after,
            metadata, created_at
        ) VALUES (
            p_tenant_id, order_id, (quote_line->>'product_id')::uuid, 'sale', -(quote_line->>'quantity')::integer,
            current_product.stock_quantity + (quote_line->>'quantity')::integer, current_product.stock_quantity,
            jsonb_build_object('guest_session_id', p_guest_session_id), created_at
        );
    END LOOP;

    INSERT INTO public.order_status_history (tenant_id, order_id, new_status, changed_by_type, metadata, created_at)
    VALUES (
        p_tenant_id, order_id, 'pending', 'customer', jsonb_build_object('guest_session_id', p_guest_session_id),
        created_at
    );

    INSERT INTO public.audit_logs (
        tenant_id, guest_session_id, actor_type, action, resource_type, resource_id, new_values, created_at
    )
    VALUES (
        p_tenant_id, p_guest_session_id, 'customer', 'order.create', 'order', order_id,
        jsonb_build_object('order_number', order_number, 'status', 'pending'), created_at
    );
    RETURN jsonb_build_object(
        'code', 'OK', 'replayed', false, 'order', creation_result || jsonb_build_object('delivery', delivery)
    );
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.lock_order_guest(uuid, uuid),
    app_authorization.quote_guest_order(uuid, uuid, uuid[]),
    app_authorization.confirm_guest_order(uuid, uuid, uuid, jsonb, text)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app, voxflow_backend;
GRANT EXECUTE ON FUNCTION app_authorization.quote_guest_order(uuid, uuid, uuid[]),
    app_authorization.confirm_guest_order(uuid, uuid, uuid, jsonb, text)
    TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_order_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_order_writer;

COMMIT;
