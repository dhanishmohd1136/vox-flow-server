BEGIN;

-- ============================================
-- 1. TENANTS
-- ============================================

CREATE TABLE public.tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    name VARCHAR(150) NOT NULL,
    slug VARCHAR(100) NOT NULL UNIQUE,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_tenant_slug
        CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$')
);


-- ============================================
-- 2. USERS
-- ============================================

CREATE TABLE public.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    clerk_user_id TEXT NOT NULL UNIQUE,

    full_name VARCHAR(150),
    email VARCHAR(255) NOT NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ============================================
-- 3. TENANT MEMBERSHIPS
-- ============================================

CREATE TABLE public.tenant_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,

    role VARCHAR(20) NOT NULL DEFAULT 'staff',

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_membership_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_membership_user
        FOREIGN KEY (user_id)
        REFERENCES public.users(id)
        ON DELETE CASCADE,

    CONSTRAINT unique_tenant_membership
        UNIQUE (tenant_id, user_id),

    CONSTRAINT valid_membership_role
        CHECK (role IN ('owner', 'admin', 'staff'))
);


-- ============================================
-- 4. TENANT SETTINGS
-- ============================================

CREATE TABLE public.tenant_settings (
    tenant_id UUID PRIMARY KEY,

    timezone VARCHAR(100) NOT NULL DEFAULT 'Asia/Kolkata',
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    language VARCHAR(10) NOT NULL DEFAULT 'en',

    business_hours JSONB NOT NULL DEFAULT '{}'::JSONB,

    escalation_email VARCHAR(255),

    settings JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_settings_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT valid_currency
        CHECK (currency ~ '^[A-Z]{3}$'),

    CONSTRAINT valid_business_hours
        CHECK (jsonb_typeof(business_hours) = 'object'),

    CONSTRAINT valid_settings
        CHECK (jsonb_typeof(settings) = 'object')
);


-- ============================================
-- 5. INDEXES
-- ============================================

CREATE INDEX idx_memberships_user_id
    ON public.tenant_memberships(user_id);

CREATE INDEX idx_users_email
    ON public.users(email);


-- ============================================
-- 6. AUTOMATIC UPDATED_AT FUNCTION
-- ============================================

CREATE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;


-- ============================================
-- 7. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_tenants_updated_at
BEFORE UPDATE ON public.tenants
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_users_updated_at
BEFORE UPDATE ON public.users
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_memberships_updated_at
BEFORE UPDATE ON public.tenant_memberships
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_settings_updated_at
BEFORE UPDATE ON public.tenant_settings
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 8. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.tenants
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.users
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_memberships
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_settings
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 9. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.tenants,
    public.users,
    public.tenant_memberships,
    public.tenant_settings
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;