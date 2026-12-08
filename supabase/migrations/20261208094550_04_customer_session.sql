BEGIN;

-- ============================================
-- 1. CUSTOMERS
-- ============================================

CREATE TABLE public.customers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    full_name VARCHAR(150),

    email VARCHAR(255),

    phone VARCHAR(30),

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_customer_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT unique_tenant_customer
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_customer_email
        CHECK (
            email IS NULL
            OR length(trim(email)) > 0
        ),

    CONSTRAINT valid_customer_phone
        CHECK (
            phone IS NULL
            OR length(trim(phone)) > 0
        ),

    CONSTRAINT valid_customer_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 2. GUEST SESSIONS
-- ============================================

CREATE TABLE public.guest_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    customer_id UUID,

    session_token_hash VARCHAR(64) NOT NULL UNIQUE,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ NOT NULL
        DEFAULT (NOW() + INTERVAL '24 hours'),

    revoked_at TIMESTAMPTZ,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_guest_session_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_guest_session_customer
        FOREIGN KEY (tenant_id, customer_id)
        REFERENCES public.customers(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_guest_session
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_session_token_hash
        CHECK (
            session_token_hash ~ '^[a-f0-9]{64}$'
        ),

    CONSTRAINT valid_guest_session_status
        CHECK (
            status IN ('active', 'expired', 'revoked')
        ),

    CONSTRAINT valid_guest_session_expiry
        CHECK (expires_at > created_at),

    CONSTRAINT valid_guest_session_activity
        CHECK (last_activity_at >= created_at),

    CONSTRAINT valid_guest_session_revocation
        CHECK (
            (status = 'revoked' AND revoked_at IS NOT NULL)
            OR
            (status <> 'revoked' AND revoked_at IS NULL)
        ),

    CONSTRAINT valid_guest_session_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 3. INDEXES
-- ============================================

CREATE INDEX idx_customers_tenant_email
    ON public.customers(tenant_id, LOWER(email))
    WHERE email IS NOT NULL;

CREATE INDEX idx_customers_tenant_phone
    ON public.customers(tenant_id, phone)
    WHERE phone IS NOT NULL;

CREATE INDEX idx_guest_sessions_customer
    ON public.guest_sessions(tenant_id, customer_id)
    WHERE customer_id IS NOT NULL;

CREATE INDEX idx_guest_sessions_expiry
    ON public.guest_sessions(expires_at)
    WHERE status = 'active';

CREATE INDEX idx_guest_sessions_tenant_status
    ON public.guest_sessions(tenant_id, status);


-- ============================================
-- 4. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_customers_updated_at
BEFORE UPDATE ON public.customers
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_guest_sessions_updated_at
BEFORE UPDATE ON public.guest_sessions
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 5. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.customers
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.guest_sessions
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 6. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.customers,
    public.guest_sessions
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;