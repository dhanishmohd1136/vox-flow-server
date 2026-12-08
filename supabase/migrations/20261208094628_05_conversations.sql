BEGIN;

-- ============================================
-- 1. CONVERSATIONS
-- ============================================

CREATE TABLE public.conversations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    guest_session_id UUID NOT NULL,

    ai_employee_id UUID NOT NULL,

    thread_id UUID NOT NULL UNIQUE
        DEFAULT gen_random_uuid(),

    title VARCHAR(255),

    channel VARCHAR(20) NOT NULL DEFAULT 'text',

    status VARCHAR(30) NOT NULL DEFAULT 'active',

    assigned_to UUID,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    last_message_at TIMESTAMPTZ,

    closed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_conversation_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_conversation_guest_session
        FOREIGN KEY (tenant_id, guest_session_id)
        REFERENCES public.guest_sessions(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_conversation_ai_employee
        FOREIGN KEY (tenant_id, ai_employee_id)
        REFERENCES public.ai_employees(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_conversation_assigned_staff
        FOREIGN KEY (tenant_id, assigned_to)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_conversation
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_conversation_channel
        CHECK (
            channel IN ('text', 'voice')
        ),

    CONSTRAINT valid_conversation_status
        CHECK (
            status IN (
                'active',
                'waiting_for_human',
                'human_handling',
                'closed'
            )
        ),

    CONSTRAINT valid_conversation_metadata
        CHECK (jsonb_typeof(metadata) = 'object'),

    CONSTRAINT valid_conversation_closure
        CHECK (
            (status = 'closed' AND closed_at IS NOT NULL)
            OR
            (status <> 'closed' AND closed_at IS NULL)
        ),

    CONSTRAINT valid_human_assignment
        CHECK (
            status <> 'human_handling'
            OR assigned_to IS NOT NULL
        )
);


-- ============================================
-- 2. MESSAGES
-- ============================================

CREATE TABLE public.messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    conversation_id UUID NOT NULL,

    sender_type VARCHAR(20) NOT NULL,

    sender_user_id UUID,

    content TEXT NOT NULL,

    message_type VARCHAR(20) NOT NULL DEFAULT 'text',

    client_message_id UUID,

    model_name VARCHAR(100),

    input_tokens INTEGER,

    output_tokens INTEGER,

    latency_ms INTEGER,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_message_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_message_conversation
        FOREIGN KEY (tenant_id, conversation_id)
        REFERENCES public.conversations(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT fk_message_staff_sender
        FOREIGN KEY (tenant_id, sender_user_id)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_message
        UNIQUE (tenant_id, id),

    CONSTRAINT unique_client_message
        UNIQUE (
            tenant_id,
            conversation_id,
            client_message_id
        ),

    CONSTRAINT valid_sender_type
        CHECK (
            sender_type IN (
                'customer',
                'assistant',
                'human',
                'system'
            )
        ),

    CONSTRAINT valid_message_type
        CHECK (
            message_type IN ('text', 'voice', 'event')
        ),

    CONSTRAINT valid_message_content
        CHECK (length(trim(content)) > 0),

    CONSTRAINT valid_staff_sender
        CHECK (
            (sender_type = 'human'
                AND sender_user_id IS NOT NULL)
            OR
            (sender_type <> 'human'
                AND sender_user_id IS NULL)
        ),

    CONSTRAINT valid_input_tokens
        CHECK (input_tokens >= 0),

    CONSTRAINT valid_output_tokens
        CHECK (output_tokens >= 0),

    CONSTRAINT valid_latency
        CHECK (latency_ms >= 0),

    CONSTRAINT valid_message_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 3. INDEXES
-- ============================================

CREATE INDEX idx_conversations_guest_session
    ON public.conversations(
        tenant_id,
        guest_session_id
    );


CREATE INDEX idx_conversations_status
    ON public.conversations(
        tenant_id,
        status
    );


CREATE INDEX idx_conversations_last_message
    ON public.conversations(
        tenant_id,
        last_message_at DESC NULLS LAST
    );


CREATE INDEX idx_conversations_assigned_staff
    ON public.conversations(
        tenant_id,
        assigned_to
    )
    WHERE assigned_to IS NOT NULL;


CREATE INDEX idx_messages_conversation_history
    ON public.messages(
        tenant_id,
        conversation_id,
        created_at,
        id
    );


-- ============================================
-- 4. UPDATED_AT TRIGGER
-- ============================================

CREATE TRIGGER trg_conversations_updated_at
BEFORE UPDATE ON public.conversations
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 5. UPDATE LAST MESSAGE TIMESTAMP
-- ============================================

CREATE FUNCTION public.update_conversation_last_message()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN

    UPDATE public.conversations
    SET last_message_at = GREATEST(
        last_message_at,
        NEW.created_at
    )
    WHERE id = NEW.conversation_id
      AND tenant_id = NEW.tenant_id;

    RETURN NEW;

END;
$$;


CREATE TRIGGER trg_update_conversation_last_message
AFTER INSERT ON public.messages
FOR EACH ROW
EXECUTE FUNCTION
    public.update_conversation_last_message();


-- ============================================
-- 6. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.conversations
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.messages
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 7. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.conversations,
    public.messages
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;
