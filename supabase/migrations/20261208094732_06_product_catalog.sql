BEGIN;

-- ============================================
-- 1. CATEGORIES
-- ============================================

CREATE TABLE public.categories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    name VARCHAR(150) NOT NULL,

    slug VARCHAR(150) NOT NULL,

    description TEXT,

    image_url TEXT,

    display_order INTEGER NOT NULL DEFAULT 0,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_category_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT unique_tenant_category
        UNIQUE (tenant_id, id),

    CONSTRAINT unique_category_slug
        UNIQUE (tenant_id, slug),

    CONSTRAINT valid_category_name
        CHECK (length(trim(name)) > 0),

    CONSTRAINT valid_category_slug
        CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),

    CONSTRAINT valid_category_display_order
        CHECK (display_order >= 0)
);


-- ============================================
-- 2. PRODUCTS
-- ============================================

CREATE TABLE public.products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    category_id UUID,

    name VARCHAR(255) NOT NULL,

    slug VARCHAR(255) NOT NULL,

    sku VARCHAR(100) NOT NULL,

    description TEXT,

    price NUMERIC(12,2) NOT NULL,

    currency VARCHAR(3) NOT NULL DEFAULT 'INR',

    stock_quantity INTEGER NOT NULL DEFAULT 0,

    low_stock_threshold INTEGER NOT NULL DEFAULT 5,

    image_url TEXT,

    attributes JSONB NOT NULL DEFAULT '{}'::JSONB,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_product_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_product_category
        FOREIGN KEY (tenant_id, category_id)
        REFERENCES public.categories(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_product
        UNIQUE (tenant_id, id),

    CONSTRAINT unique_product_sku
        UNIQUE (tenant_id, sku),

    CONSTRAINT unique_product_slug
        UNIQUE (tenant_id, slug),

    CONSTRAINT valid_product_name
        CHECK (length(trim(name)) > 0),

    CONSTRAINT valid_product_sku
        CHECK (length(trim(sku)) > 0),

    CONSTRAINT valid_product_slug
        CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),

    CONSTRAINT valid_product_price
        CHECK (price >= 0),

    CONSTRAINT valid_product_currency
        CHECK (currency ~ '^[A-Z]{3}$'),

    CONSTRAINT valid_stock_quantity
        CHECK (stock_quantity >= 0),

    CONSTRAINT valid_low_stock_threshold
        CHECK (low_stock_threshold >= 0),

    CONSTRAINT valid_product_attributes
        CHECK (jsonb_typeof(attributes) = 'object')
);


-- ============================================
-- 3. INDEXES
-- ============================================

CREATE INDEX idx_categories_tenant_active
    ON public.categories(tenant_id, display_order)
    WHERE is_active = TRUE;


CREATE INDEX idx_products_category
    ON public.products(tenant_id, category_id);


CREATE INDEX idx_products_tenant_active
    ON public.products(tenant_id, name)
    WHERE is_active = TRUE;


CREATE INDEX idx_products_price
    ON public.products(tenant_id, price)
    WHERE is_active = TRUE;


CREATE INDEX idx_products_low_stock
    ON public.products(tenant_id, stock_quantity)
    WHERE stock_quantity <= low_stock_threshold
      AND is_active = TRUE;


-- ============================================
-- 4. FULL-TEXT SEARCH INDEX
-- ============================================

CREATE INDEX idx_products_search
ON public.products
USING GIN (
    to_tsvector(
        'simple',
        name || ' ' ||
        COALESCE(description, '') || ' ' ||
        sku
    )
);


-- ============================================
-- 5. UPDATED_AT TRIGGERS
-- ============================================

CREATE TRIGGER trg_categories_updated_at
BEFORE UPDATE ON public.categories
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


CREATE TRIGGER trg_products_updated_at
BEFORE UPDATE ON public.products
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 6. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.categories
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.products
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 7. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.categories,
    public.products
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;