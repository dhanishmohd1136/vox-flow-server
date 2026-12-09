BEGIN;

-- Legacy and future order movements do not need a staff adjustment key.
ALTER TABLE public.inventory_movements
    ADD COLUMN idempotency_key uuid,
    ADD CONSTRAINT inventory_staff_adjustment_key
        CHECK (
            idempotency_key IS NULL
            OR (performed_by IS NOT NULL AND order_id IS NULL AND movement_type IN ('restock', 'adjustment'))
        );

CREATE UNIQUE INDEX idx_inventory_staff_adjustment_key
    ON public.inventory_movements (tenant_id, performed_by, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_inventory_product_cursor
    ON public.inventory_movements (tenant_id, product_id, id);

CREATE ROLE voxflow_inventory_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_inventory_writer;
GRANT USAGE ON SCHEMA public, app_private TO voxflow_inventory_writer;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid), app_private.current_user_id()
    TO voxflow_inventory_writer;

-- UPDATE grants permit row locks. WITH CHECK (false) forbids changes to authorization rows.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id) ON public.users TO voxflow_inventory_writer;
GRANT SELECT (id, is_active), UPDATE (id) ON public.tenants TO voxflow_inventory_writer;
GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_inventory_writer;

CREATE POLICY inventory_writer_user_read ON public.users
    FOR SELECT TO voxflow_inventory_writer USING (is_active);
CREATE POLICY inventory_writer_user_lock ON public.users
    FOR UPDATE TO voxflow_inventory_writer USING (is_active) WITH CHECK (false);
CREATE POLICY inventory_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_inventory_writer USING (is_active);
CREATE POLICY inventory_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_inventory_writer USING (is_active) WITH CHECK (false);
CREATE POLICY inventory_writer_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_inventory_writer USING (is_active);
CREATE POLICY inventory_writer_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_inventory_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (tenant_id, id, stock_quantity), UPDATE (stock_quantity)
    ON public.products TO voxflow_inventory_writer;
CREATE POLICY inventory_writer_product_read ON public.products
    FOR SELECT TO voxflow_inventory_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY inventory_writer_product_update ON public.products
    FOR UPDATE TO voxflow_inventory_writer
    USING (app_private.is_tenant_admin(tenant_id))
    WITH CHECK (app_private.is_tenant_admin(tenant_id));

GRANT SELECT, INSERT (tenant_id, product_id, movement_type, quantity_change, stock_before, stock_after,
                      performed_by, reason, idempotency_key, created_at)
    ON public.inventory_movements TO voxflow_inventory_writer;
CREATE POLICY inventory_writer_read_movement ON public.inventory_movements
    FOR SELECT TO voxflow_inventory_writer
    USING (
        app_private.is_tenant_admin(tenant_id)
        AND performed_by = app_private.current_user_id()
        AND idempotency_key IS NOT NULL
    );
CREATE POLICY inventory_writer_insert_movement ON public.inventory_movements
    FOR INSERT TO voxflow_inventory_writer
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND performed_by = app_private.current_user_id()
        AND idempotency_key IS NOT NULL
    );

GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, old_values, new_values)
    ON public.audit_logs TO voxflow_inventory_writer;
CREATE POLICY inventory_writer_insert_audit ON public.audit_logs
    FOR INSERT TO voxflow_inventory_writer
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff'
        AND resource_type = 'inventory_movement'
        AND action = 'inventory.adjustment'
    );

GRANT voxflow_inventory_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_inventory_writer;

CREATE FUNCTION app_authorization.adjust_inventory(
    p_clerk_user_id text,
    p_tenant_id uuid,
    p_product_id uuid,
    p_movement_type text,
    p_quantity_delta integer,
    p_reason text,
    p_idempotency_key uuid
)
RETURNS TABLE (outcome text, movement jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
    normalized_reason text;
    stored_movement public.inventory_movements%ROWTYPE;
    previous_stock integer;
    next_stock bigint;
BEGIN
    -- Use the same authorization lock order as product metadata writes.
    SELECT u.id INTO actor_id
    FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active
    FOR SHARE;

    IF actor_id IS NULL THEN
        RETURN QUERY SELECT 'inactive_user'::text, NULL::jsonb;
        RETURN;
    END IF;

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

    normalized_reason := regexp_replace(p_reason, '^[[:space:]]+|[[:space:]]+$', '', 'g');
    IF p_product_id IS NULL OR p_idempotency_key IS NULL
       OR p_movement_type IS NULL OR p_movement_type NOT IN ('restock', 'adjustment')
       OR p_quantity_delta IS NULL OR p_quantity_delta = 0
       OR (p_movement_type = 'restock' AND p_quantity_delta < 0)
       OR normalized_reason IS NULL OR char_length(normalized_reason) NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'Invalid inventory adjustment' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    -- Serialize a key even if retries target different products. A hash collision
    -- only causes an extra wait. The exact tuple below determines request identity.
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'inventory:' || p_tenant_id::text || ':' || actor_id::text || ':' || p_idempotency_key::text, 0
    ));

    SELECT im.* INTO stored_movement
    FROM public.inventory_movements AS im
    WHERE im.tenant_id = p_tenant_id AND im.performed_by = actor_id AND im.idempotency_key = p_idempotency_key;

    IF FOUND THEN
        IF stored_movement.product_id IS DISTINCT FROM p_product_id
           OR stored_movement.movement_type IS DISTINCT FROM p_movement_type
           OR stored_movement.quantity_change IS DISTINCT FROM p_quantity_delta
           OR stored_movement.reason IS DISTINCT FROM normalized_reason THEN
            RETURN QUERY SELECT 'idempotency_conflict'::text, NULL::jsonb;
            RETURN;
        END IF;
        RETURN QUERY SELECT 'replay'::text, to_jsonb(stored_movement) - ARRAY['metadata', 'idempotency_key'];
        RETURN;
    END IF;

    SELECT p.stock_quantity INTO previous_stock
    FROM public.products AS p
    WHERE p.tenant_id = p_tenant_id AND p.id = p_product_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'product_missing'::text, NULL::jsonb;
        RETURN;
    END IF;

    -- Widen before adding so integer overflow can be reported as a business error.
    next_stock := previous_stock::bigint + p_quantity_delta;
    IF next_stock < 0 THEN
        RETURN QUERY SELECT 'stock_underflow'::text, NULL::jsonb;
        RETURN;
    END IF;
    IF next_stock > 2147483647 THEN
        RETURN QUERY SELECT 'stock_overflow'::text, NULL::jsonb;
        RETURN;
    END IF;

    UPDATE public.products AS p
    SET stock_quantity = next_stock::integer
    WHERE p.tenant_id = p_tenant_id AND p.id = p_product_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Inventory stock update did not complete';
    END IF;

    INSERT INTO public.inventory_movements (
        tenant_id, product_id, movement_type, quantity_change, stock_before, stock_after,
        performed_by, reason, idempotency_key, created_at
    )
    VALUES (
        p_tenant_id, p_product_id, p_movement_type, p_quantity_delta, previous_stock, next_stock::integer,
        actor_id, normalized_reason, p_idempotency_key, clock_timestamp()
    )
    RETURNING * INTO stored_movement;

    INSERT INTO public.audit_logs (
        tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, old_values, new_values
    )
    VALUES (
        p_tenant_id, actor_id, 'staff', 'inventory.adjustment', 'inventory_movement', stored_movement.id,
        jsonb_build_object('stock_quantity', previous_stock), jsonb_build_object('stock_quantity', next_stock)
    );

    RETURN QUERY SELECT 'ok'::text, to_jsonb(stored_movement) - ARRAY['metadata', 'idempotency_key'];
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.adjust_inventory(text, uuid, uuid, text, integer, text, uuid)
    FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_authorization.adjust_inventory(text, uuid, uuid, text, integer, text, uuid)
    TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_inventory_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_inventory_writer;

COMMIT;
