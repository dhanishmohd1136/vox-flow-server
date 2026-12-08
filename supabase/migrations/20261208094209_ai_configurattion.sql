BEGIN;

-- ============================================
-- 1. AI EMPLOYEES
-- ============================================

CREATE TABLE public.ai_employees (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL UNIQUE,

    name VARCHAR(100) NOT NULL,

    description TEXT,

    system_prompt TEXT NOT NULL,

    model_provider VARCHAR(50) NOT NULL DEFAULT 'openai',

    model_name VARCHAR(100) NOT NULL,

    temperature NUMERIC(3,2) NOT NULL DEFAULT 0.30,

    max_tokens INTEGER NOT NULL DEFAULT 2048,

    language VARCHAR(10) NOT NULL DEFAULT 'en',

    voice_enabled BOOLEAN NOT NULL DEFAULT FALSE,

    voice_config JSONB NOT NULL DEFAULT '{}'::JSONB,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_ai_employee_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT unique_tenant_ai_employee
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_temperature
        CHECK (temperature BETWEEN 0 AND 2),

    CONSTRAINT valid_max_tokens
        CHECK (max_tokens > 0),

    CONSTRAINT valid_voice_config
        CHECK (jsonb_typeof(voice_config) = 'object')
);


-- ============================================
-- 2. WORKFLOW CONFIGURATIONS
-- ============================================

CREATE TABLE public.workflow_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    ai_employee_id UUID NOT NULL,

    workflow_type VARCHAR(50) NOT NULL,

    name VARCHAR(100) NOT NULL,

    description TEXT,

    instructions TEXT,

    config JSONB NOT NULL DEFAULT '{}'::JSONB,

    requires_confirmation BOOLEAN NOT NULL DEFAULT TRUE,

    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_workflow_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_workflow_ai_employee
        FOREIGN KEY (tenant_id, ai_employee_id)
        REFERENCES public.ai_employees(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT unique_employee_workflow
        UNIQUE (tenant_id, ai_employee_id, workflow_type),

    CONSTRAINT valid_workflow_type
        CHECK (
            workflow_type IN (
                'faq_rag',
                'ordering',
                'human_handoff'
            )
        ),

    CONSTRAINT valid_workflow_config
        CHECK (jsonb_typeof(config) = 'object'),

    CONSTRAINT ordering_requires_confirmation
        CHECK (
            workflow_type <> 'ordering'
            OR requires_confirmation = TRUE
        )
);


-- ============================================
-- 3. INDEXES
-- ============================================

CREATE INDEX idx_workflow_enabled
    ON public.workflow_configs(tenant_id, workflow_type)
    WHERE is_enabled = TRUE;


-- ============================================
-- 4. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_ai_employees_updated_at
BEFORE UPDATE ON public.ai_employees
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_workflow_configs_updated_at
BEFORE UPDATE ON public.workflow_configs
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 5. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.ai_employees
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.workflow_configs
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 6. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.ai_employees,
    public.workflow_configs
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;