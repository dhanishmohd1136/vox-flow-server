BEGIN;

-- ============================================
-- 1. ENABLE PGVECTOR EXTENSION
-- ============================================

CREATE EXTENSION IF NOT EXISTS vector
WITH SCHEMA extensions;


-- ============================================
-- 2. KNOWLEDGE DOCUMENTS
-- ============================================

CREATE TABLE public.knowledge_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    uploaded_by UUID,

    title VARCHAR(255) NOT NULL,

    description TEXT,

    source_type VARCHAR(30) NOT NULL DEFAULT 'file',

    file_name TEXT,

    file_type VARCHAR(100),

    file_size BIGINT,

    storage_key TEXT,

    source_url TEXT,

    content_hash VARCHAR(64),

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    error_message TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    processed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_document_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_document_uploader
        FOREIGN KEY (tenant_id, uploaded_by)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_document
        UNIQUE (tenant_id, id),

    CONSTRAINT valid_document_source
        CHECK (
            source_type IN ('file', 'url', 'text')
        ),

    CONSTRAINT valid_document_status
        CHECK (
            status IN (
                'pending',
                'processing',
                'completed',
                'failed'
            )
        ),

    CONSTRAINT valid_file_size
        CHECK (file_size >= 0),

    CONSTRAINT valid_content_hash
        CHECK (content_hash ~ '^[a-f0-9]{64}$'),

    CONSTRAINT valid_document_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 3. KNOWLEDGE CHUNKS
-- ============================================

CREATE TABLE public.knowledge_chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    document_id UUID NOT NULL,

    chunk_index INTEGER NOT NULL,

    content TEXT NOT NULL,

    embedding extensions.vector(1536) NOT NULL,

    embedding_model VARCHAR(100) NOT NULL
        DEFAULT 'text-embedding-3-small',

    token_count INTEGER,

    page_number INTEGER,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_chunk_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_chunk_document
        FOREIGN KEY (tenant_id, document_id)
        REFERENCES public.knowledge_documents(
            tenant_id, id
        )
        ON DELETE CASCADE,

    CONSTRAINT unique_document_chunk
        UNIQUE (tenant_id, document_id, chunk_index),

    CONSTRAINT valid_chunk_index
        CHECK (chunk_index >= 0),

    CONSTRAINT valid_chunk_content
        CHECK (length(trim(content)) > 0),

    CONSTRAINT valid_token_count
        CHECK (token_count > 0),

    CONSTRAINT valid_page_number
        CHECK (page_number > 0),

    CONSTRAINT valid_chunk_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 4. STANDARD INDEXES
-- ============================================

CREATE INDEX idx_documents_tenant_status
    ON public.knowledge_documents(tenant_id, status);

CREATE INDEX idx_documents_uploader
    ON public.knowledge_documents(tenant_id, uploaded_by);

CREATE INDEX idx_documents_content_hash
    ON public.knowledge_documents(tenant_id, content_hash)
    WHERE content_hash IS NOT NULL;


-- ============================================
-- 5. VECTOR INDEX (HNSW)
-- ============================================

CREATE INDEX idx_knowledge_chunks_embedding
ON public.knowledge_chunks
USING hnsw (
    embedding extensions.vector_cosine_ops
)
WITH (
    m = 16,
    ef_construction = 64
);


-- ============================================
-- 6. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_knowledge_documents_updated_at
BEFORE UPDATE ON public.knowledge_documents
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_knowledge_chunks_updated_at
BEFORE UPDATE ON public.knowledge_chunks
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 7. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.knowledge_documents
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.knowledge_chunks
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 8. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.knowledge_documents,
    public.knowledge_chunks
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;