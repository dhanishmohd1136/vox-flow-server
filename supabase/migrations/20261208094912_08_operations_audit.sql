BEGIN;

-- ============================================
-- 1. TOOL RUNS
-- ============================================

CREATE TABLE public.tool_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    conversation_id UUID NOT NULL,

    message_id UUID,

    workflow_config_id UUID,

    tool_name VARCHAR(100) NOT NULL,

    tool_call_id TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    input_data JSONB NOT NULL DEFAULT '{}'::JSONB,

    output_data JSONB,

    error_code VARCHAR(100),

    error_message TEXT,

    latency_ms INTEGER,

    langsmith_run_id UUID,

    started_at TIMESTAMPTZ,

    completed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_tool_run_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_tool_run_conversation
        FOREIGN KEY (tenant_id, conversation_id)
        REFERENCES public.conversations(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT fk_tool_run_message
        FOREIGN KEY (tenant_id, message_id)
        REFERENCES public.messages(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_tool_run
        UNIQUE (tenant_id, id),

    CONSTRAINT unique_tool_call
        UNIQUE (
            tenant_id,
            conversation_id,
            tool_call_id
        ),

    CONSTRAINT valid_tool_name
        CHECK (length(trim(tool_name)) > 0),

    CONSTRAINT valid_tool_status
        CHECK (
            status IN (
                'pending',
                'running',
                'success',
                'failed',
                'cancelled'
            )
        ),

    CONSTRAINT valid_tool_input
        CHECK (jsonb_typeof(input_data) = 'object'),

    CONSTRAINT valid_tool_latency
        CHECK (latency_ms >= 0),

    CONSTRAINT valid_tool_start
        CHECK (
            status NOT IN ('running', 'success', 'failed')
            OR started_at IS NOT NULL
        ),

    CONSTRAINT valid_tool_completion
        CHECK (
            (
                status IN ('success', 'failed', 'cancelled')
                AND completed_at IS NOT NULL
            )
            OR
            (
                status IN ('pending', 'running')
                AND completed_at IS NULL
            )
        ),

    CONSTRAINT valid_tool_execution_time
        CHECK (
            completed_at IS NULL
            OR started_at IS NULL
            OR completed_at >= started_at
        )
);


-- Add tenant-scoped uniqueness to workflow configs
-- for composite foreign key references.

ALTER TABLE public.workflow_configs
ADD CONSTRAINT unique_tenant_workflow_config
UNIQUE (tenant_id, id);


ALTER TABLE public.tool_runs
ADD CONSTRAINT fk_tool_run_workflow
FOREIGN KEY (tenant_id, workflow_config_id)
REFERENCES public.workflow_configs(tenant_id, id)
ON DELETE RESTRICT;


-- ============================================
-- 2. ESCALATIONS
-- ============================================

CREATE TABLE public.escalations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    conversation_id UUID NOT NULL,

    assigned_to UUID,

    resolved_by UUID,

    reason_type VARCHAR(50) NOT NULL,

    reason TEXT NOT NULL,

    summary TEXT,

    priority VARCHAR(20) NOT NULL DEFAULT 'medium',

    status VARCHAR(20) NOT NULL DEFAULT 'open',

    resolution_notes TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    assigned_at TIMESTAMPTZ,

    resolved_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_escalation_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_escalation_conversation
        FOREIGN KEY (tenant_id, conversation_id)
        REFERENCES public.conversations(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT fk_escalation_assigned_staff
        FOREIGN KEY (tenant_id, assigned_to)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT fk_escalation_resolved_staff
        FOREIGN KEY (tenant_id, resolved_by)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_escalation
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_escalation_reason_type
        CHECK (
            reason_type IN (
                'customer_request',
                'low_confidence',
                'tool_failure',
                'order_issue',
                'payment_issue',
                'unsupported_request',
                'other'
            )
        ),

    CONSTRAINT valid_escalation_reason
        CHECK (length(trim(reason)) > 0),

    CONSTRAINT valid_escalation_priority
        CHECK (
            priority IN (
                'low',
                'medium',
                'high',
                'urgent'
            )
        ),

    CONSTRAINT valid_escalation_status
        CHECK (
            status IN (
                'open',
                'assigned',
                'in_progress',
                'resolved',
                'cancelled'
            )
        ),

    CONSTRAINT valid_escalation_assignment
        CHECK (
            status NOT IN ('assigned', 'in_progress')
            OR (
                assigned_to IS NOT NULL
                AND assigned_at IS NOT NULL
            )
        ),

    CONSTRAINT valid_escalation_resolution
        CHECK (
            (
                status = 'resolved'
                AND resolved_at IS NOT NULL
                AND resolved_by IS NOT NULL
            )
            OR
            (
                status <> 'resolved'
                AND resolved_at IS NULL
                AND resolved_by IS NULL
            )
        ),

    CONSTRAINT valid_escalation_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- Only one unresolved escalation per conversation.

CREATE UNIQUE INDEX idx_unique_active_escalation
ON public.escalations (
    tenant_id,
    conversation_id
)
WHERE status IN (
    'open',
    'assigned',
    'in_progress'
);


-- ============================================
-- 3. AUDIT LOGS
-- ============================================

CREATE TABLE public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    actor_user_id UUID,

    guest_session_id UUID,

    actor_type VARCHAR(20) NOT NULL,

    action VARCHAR(100) NOT NULL,

    resource_type VARCHAR(100) NOT NULL,

    resource_id UUID,

    old_values JSONB,

    new_values JSONB,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    request_id UUID,

    ip_address INET,

    user_agent TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_audit_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_staff
        FOREIGN KEY (tenant_id, actor_user_id)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_guest_session
        FOREIGN KEY (tenant_id, guest_session_id)
        REFERENCES public.guest_sessions(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT valid_audit_actor
        CHECK (
            actor_type IN (
                'staff',
                'customer',
                'ai',
                'system'
            )
        ),

    CONSTRAINT valid_audit_actor_identity
        CHECK (
            (
                actor_type = 'staff'
                AND actor_user_id IS NOT NULL
                AND guest_session_id IS NULL
            )
            OR
            (
                actor_type = 'customer'
                AND actor_user_id IS NULL
                AND guest_session_id IS NOT NULL
            )
            OR
            (
                actor_type IN ('ai', 'system')
                AND actor_user_id IS NULL
            )
        ),

    CONSTRAINT valid_audit_action
        CHECK (length(trim(action)) > 0),

    CONSTRAINT valid_audit_resource
        CHECK (length(trim(resource_type)) > 0),

    CONSTRAINT valid_audit_old_values
        CHECK (jsonb_typeof(old_values) = 'object'),

    CONSTRAINT valid_audit_new_values
        CHECK (jsonb_typeof(new_values) = 'object'),

    CONSTRAINT valid_audit_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 4. INDEXES
-- ============================================

CREATE INDEX idx_tool_runs_conversation
    ON public.tool_runs(
        tenant_id,
        conversation_id,
        created_at DESC
    );

CREATE INDEX idx_tool_runs_status
    ON public.tool_runs(tenant_id, status);

CREATE INDEX idx_tool_runs_tool_name
    ON public.tool_runs(
        tenant_id,
        tool_name,
        created_at DESC
    );

CREATE INDEX idx_tool_runs_langsmith
    ON public.tool_runs(langsmith_run_id)
    WHERE langsmith_run_id IS NOT NULL;

CREATE INDEX idx_escalations_conversation
    ON public.escalations(
        tenant_id,
        conversation_id
    );

CREATE INDEX idx_escalations_status_priority
    ON public.escalations(
        tenant_id,
        status,
        priority
    );

CREATE INDEX idx_escalations_assigned_staff
    ON public.escalations(
        tenant_id,
        assigned_to
    )
    WHERE assigned_to IS NOT NULL;

CREATE INDEX idx_audit_logs_created_at
    ON public.audit_logs(
        tenant_id,
        created_at DESC
    );

CREATE INDEX idx_audit_logs_resource
    ON public.audit_logs(
        tenant_id,
        resource_type,
        resource_id
    );

CREATE INDEX idx_audit_logs_actor
    ON public.audit_logs(
        tenant_id,
        actor_user_id
    )
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX idx_audit_logs_action
    ON public.audit_logs(
        tenant_id,
        action
    );

CREATE INDEX idx_audit_logs_request
    ON public.audit_logs(request_id)
    WHERE request_id IS NOT NULL;


-- ============================================
-- 5. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_tool_runs_updated_at
BEFORE UPDATE ON public.tool_runs
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_escalations_updated_at
BEFORE UPDATE ON public.escalations
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 6. PROTECT AUDIT LOGS
-- ============================================

CREATE FUNCTION public.prevent_audit_log_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION
        'Audit logs are append-only records';
END;
$$;


CREATE TRIGGER trg_protect_audit_logs
BEFORE UPDATE OR DELETE ON public.audit_logs
FOR EACH ROW
EXECUTE FUNCTION
    public.prevent_audit_log_modification();


-- ============================================
-- 7. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.tool_runs
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.escalations
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.audit_logs
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 8. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.tool_runs,
    public.escalations,
    public.audit_logs
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;