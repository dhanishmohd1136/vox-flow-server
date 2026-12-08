BEGIN;

-- ============================================
-- 1. CREATE RESTRICTED APPLICATION ROLE
-- ============================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'voxflow_app'
    ) THEN

        CREATE ROLE voxflow_app
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;

    END IF;

    -- Supabase's local migration role cannot alter superuser attributes.
    -- Reject an existing role with unsafe settings before granting access.
    IF EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'voxflow_app'
          AND (
              rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
              OR rolinherit OR rolreplication OR rolbypassrls
          )
    ) THEN
        RAISE EXCEPTION 'voxflow_app must be configured as a restricted application role';
    END IF;
END;
$$;

-- ============================================
-- 2. PRIVATE SECURITY SCHEMA
-- ============================================

CREATE SCHEMA IF NOT EXISTS app_private;

REVOKE ALL ON SCHEMA app_private
FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE ON SCHEMA app_private
TO voxflow_app;

GRANT USAGE ON SCHEMA public
TO voxflow_app;


-- ============================================
-- 3. CURRENT USER CONTEXT
-- ============================================

CREATE FUNCTION app_private.current_user_id()
RETURNS UUID
LANGUAGE sql
STABLE
SET search_path = ''
AS $$
    SELECT NULLIF(
        current_setting('app.user_id', TRUE),
        ''
    )::UUID;
$$;


-- ============================================
-- 4. CURRENT TENANT CONTEXT
-- ============================================

CREATE FUNCTION app_private.current_tenant_id()
RETURNS UUID
LANGUAGE sql
STABLE
SET search_path = ''
AS $$
    SELECT NULLIF(
        current_setting('app.tenant_id', TRUE),
        ''
    )::UUID;
$$;


-- ============================================
-- 5. VERIFY ACTIVE TENANT MEMBERSHIP
-- ============================================

CREATE FUNCTION app_private.is_tenant_member(
    target_tenant_id UUID
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.tenant_memberships AS tm

        JOIN public.users AS u
            ON u.id = tm.user_id

        JOIN public.tenants AS t
            ON t.id = tm.tenant_id

        WHERE tm.tenant_id = target_tenant_id

          AND tm.tenant_id =
              app_private.current_tenant_id()

          AND tm.user_id =
              app_private.current_user_id()

          AND tm.is_active = TRUE
          AND u.is_active = TRUE
          AND t.is_active = TRUE
    );
$$;


-- ============================================
-- 6. VERIFY OWNER OR ADMIN ROLE
-- ============================================

CREATE FUNCTION app_private.is_tenant_admin(
    target_tenant_id UUID
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT
        app_private.is_tenant_member(
            target_tenant_id
        )

        AND EXISTS (
            SELECT 1
            FROM public.tenant_memberships AS tm

            WHERE tm.tenant_id = target_tenant_id

              AND tm.user_id =
                  app_private.current_user_id()

              AND tm.role IN ('owner', 'admin')

              AND tm.is_active = TRUE
        );
$$;


-- ============================================
-- 7. RESTRICT SECURITY FUNCTION ACCESS
-- ============================================

REVOKE ALL ON ALL FUNCTIONS
IN SCHEMA app_private
FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION
    app_private.current_user_id()
TO voxflow_app;

GRANT EXECUTE ON FUNCTION
    app_private.current_tenant_id()
TO voxflow_app;

GRANT EXECUTE ON FUNCTION
    app_private.is_tenant_member(UUID)
TO voxflow_app;

GRANT EXECUTE ON FUNCTION
    app_private.is_tenant_admin(UUID)
TO voxflow_app;


-- ============================================
-- 8. RESTRICT TABLE PERMISSIONS
-- ============================================

REVOKE ALL ON ALL TABLES
IN SCHEMA public
FROM voxflow_app;

GRANT SELECT ON TABLE
    public.tenants,
    public.users,
    public.tenant_memberships,
    public.tenant_settings,
    public.ai_employees,
    public.workflow_configs,
    public.knowledge_documents,
    public.knowledge_chunks,
    public.customers,
    public.conversations,
    public.messages,
    public.categories,
    public.products,
    public.orders,
    public.order_items,
    public.order_status_history,
    public.inventory_movements,
    public.tool_runs,
    public.escalations,
    public.audit_logs
TO voxflow_app;

-- Do not expose session token hashes.

GRANT SELECT (
    id,
    tenant_id,
    customer_id,
    status,
    last_activity_at,
    expires_at,
    revoked_at,
    created_at,
    updated_at
)
ON public.guest_sessions
TO voxflow_app;


-- ============================================
-- 9. TENANTS POLICY
-- ============================================

CREATE POLICY tenants_select_policy
ON public.tenants
FOR SELECT
TO voxflow_app
USING (
    app_private.is_tenant_member(id)
);


-- ============================================
-- 10. USERS POLICY
-- ============================================

CREATE POLICY users_select_policy
ON public.users
FOR SELECT
TO voxflow_app
USING (
    is_active = TRUE

    AND id = app_private.current_user_id()

    AND app_private.is_tenant_member(
        app_private.current_tenant_id()
    )
);


-- ============================================
-- 11. TENANT MEMBERSHIPS POLICY
-- ============================================

CREATE POLICY memberships_select_policy
ON public.tenant_memberships
FOR SELECT
TO voxflow_app
USING (
    app_private.is_tenant_member(tenant_id)

    AND (
        user_id = app_private.current_user_id()

        OR app_private.is_tenant_admin(tenant_id)
    )
);


-- ============================================
-- 12. STANDARD TENANT READ POLICIES
-- ============================================

DO $$
DECLARE
    table_name TEXT;

BEGIN

    FOREACH table_name IN ARRAY ARRAY[
        'tenant_settings',
        'customers',
        'conversations',
        'messages',
        'categories',
        'products',
        'orders',
        'order_items',
        'order_status_history',
        'inventory_movements',
        'escalations'
    ]

    LOOP

        EXECUTE format(
            'CREATE POLICY tenant_select_policy
             ON public.%I
             FOR SELECT
             TO voxflow_app
             USING (
                 app_private.is_tenant_member(tenant_id)
             )',
            table_name
        );

    END LOOP;

END;
$$;


-- ============================================
-- 13. ADMIN-ONLY READ POLICIES
-- ============================================

DO $$
DECLARE
    table_name TEXT;

BEGIN

    FOREACH table_name IN ARRAY ARRAY[
        'ai_employees',
        'workflow_configs',
        'knowledge_documents',
        'knowledge_chunks',
        'guest_sessions',
        'tool_runs',
        'audit_logs'
    ]

    LOOP

        EXECUTE format(
            'CREATE POLICY admin_select_policy
             ON public.%I
             FOR SELECT
             TO voxflow_app
             USING (
                 app_private.is_tenant_admin(tenant_id)
             )',
            table_name
        );

    END LOOP;

END;
$$;


-- ============================================
-- 14. VERIFY RLS ON ALL APPLICATION TABLES
-- ============================================

DO $$
DECLARE
    table_name TEXT;

BEGIN

    FOREACH table_name IN ARRAY ARRAY[
        'tenants',
        'users',
        'tenant_memberships',
        'tenant_settings',
        'ai_employees',
        'workflow_configs',
        'knowledge_documents',
        'knowledge_chunks',
        'customers',
        'guest_sessions',
        'conversations',
        'messages',
        'categories',
        'products',
        'orders',
        'order_items',
        'order_status_history',
        'inventory_movements',
        'tool_runs',
        'escalations',
        'audit_logs'
    ]

    LOOP

        EXECUTE format(
            'ALTER TABLE public.%I
             ENABLE ROW LEVEL SECURITY',
            table_name
        );

    END LOOP;

END;
$$;

COMMIT;
