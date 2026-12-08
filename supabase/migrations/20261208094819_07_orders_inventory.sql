BEGIN;

-- ============================================
-- 1. ORDERS
-- ============================================

CREATE TABLE public.orders (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    customer_id UUID NOT NULL,

    guest_session_id UUID NOT NULL,

    conversation_id UUID,

    order_number VARCHAR(50) NOT NULL,

    idempotency_key VARCHAR(100) NOT NULL,

    status VARCHAR(30) NOT NULL DEFAULT 'pending',

    payment_method VARCHAR(30) NOT NULL
        DEFAULT 'cash_on_delivery',

    payment_status VARCHAR(30) NOT NULL
        DEFAULT 'pending',

    currency VARCHAR(3) NOT NULL DEFAULT 'INR',

    subtotal NUMERIC(14,2) NOT NULL,

    shipping_fee NUMERIC(14,2) NOT NULL DEFAULT 0,

    discount_amount NUMERIC(14,2) NOT NULL DEFAULT 0,

    total_amount NUMERIC(14,2)
        GENERATED ALWAYS AS (
            subtotal + shipping_fee - discount_amount
        ) STORED,

    customer_snapshot JSONB NOT NULL,

    shipping_address JSONB NOT NULL,

    source VARCHAR(20) NOT NULL DEFAULT 'ai',

    notes TEXT,

    confirmed_at TIMESTAMPTZ,

    cancelled_at TIMESTAMPTZ,

    delivered_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_order_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_order_customer
        FOREIGN KEY (tenant_id, customer_id)
        REFERENCES public.customers(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_order_guest_session
        FOREIGN KEY (tenant_id, guest_session_id)
        REFERENCES public.guest_sessions(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_order_conversation
        FOREIGN KEY (tenant_id, conversation_id)
        REFERENCES public.conversations(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT unique_tenant_order
        UNIQUE (tenant_id, id),

    CONSTRAINT unique_order_number
        UNIQUE (tenant_id, order_number),

    CONSTRAINT unique_order_idempotency
        UNIQUE (tenant_id, idempotency_key),

    CONSTRAINT valid_order_status
        CHECK (
            status IN (
                'pending',
                'confirmed',
                'processing',
                'shipped',
                'delivered',
                'cancelled'
            )
        ),

    CONSTRAINT valid_payment_method
        CHECK (payment_method = 'cash_on_delivery'),

    CONSTRAINT valid_payment_status
        CHECK (
            payment_status IN (
                'pending',
                'paid',
                'failed',
                'refunded',
                'cancelled'
            )
        ),

    CONSTRAINT valid_order_source
        CHECK (source IN ('ai', 'website', 'staff')),

    CONSTRAINT valid_order_currency
        CHECK (currency ~ '^[A-Z]{3}$'),

    CONSTRAINT valid_order_amounts
        CHECK (
            subtotal >= 0
            AND shipping_fee >= 0
            AND discount_amount >= 0
            AND discount_amount <= subtotal
        ),

    CONSTRAINT valid_customer_snapshot
        CHECK (
            jsonb_typeof(customer_snapshot) = 'object'
        ),

    CONSTRAINT valid_shipping_address
        CHECK (
            jsonb_typeof(shipping_address) = 'object'
        ),

    CONSTRAINT valid_order_confirmation
        CHECK (
            status NOT IN (
                'confirmed',
                'processing',
                'shipped',
                'delivered'
            )
            OR confirmed_at IS NOT NULL
        ),

    CONSTRAINT valid_order_cancellation
        CHECK (
            (status = 'cancelled'
                AND cancelled_at IS NOT NULL)
            OR
            (status <> 'cancelled'
                AND cancelled_at IS NULL)
        ),

    CONSTRAINT valid_order_delivery
        CHECK (
            (status = 'delivered'
                AND delivered_at IS NOT NULL)
            OR
            (status <> 'delivered'
                AND delivered_at IS NULL)
        )
);


-- ============================================
-- 2. ORDER ITEMS
-- ============================================

CREATE TABLE public.order_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    order_id UUID NOT NULL,

    product_id UUID NOT NULL,

    product_name VARCHAR(255) NOT NULL,

    product_sku VARCHAR(100) NOT NULL,

    unit_price NUMERIC(12,2) NOT NULL,

    quantity INTEGER NOT NULL,

    line_total NUMERIC(14,2)
        GENERATED ALWAYS AS (
            unit_price * quantity
        ) STORED,

    product_snapshot JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_order_item_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_order_item_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES public.orders(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT fk_order_item_product
        FOREIGN KEY (tenant_id, product_id)
        REFERENCES public.products(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT unique_order_product
        UNIQUE (tenant_id, order_id, product_id),

    CONSTRAINT valid_order_item_quantity
        CHECK (quantity > 0),

    CONSTRAINT valid_order_item_price
        CHECK (unit_price >= 0),

    CONSTRAINT valid_product_snapshot
        CHECK (
            jsonb_typeof(product_snapshot) = 'object'
        )
);


-- ============================================
-- 3. ORDER STATUS HISTORY
-- ============================================

CREATE TABLE public.order_status_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    order_id UUID NOT NULL,

    previous_status VARCHAR(30),

    new_status VARCHAR(30) NOT NULL,

    changed_by UUID,

    changed_by_type VARCHAR(20) NOT NULL
        DEFAULT 'system',

    reason TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_status_history_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_status_history_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES public.orders(tenant_id, id)
        ON DELETE CASCADE,

    CONSTRAINT fk_status_history_staff
        FOREIGN KEY (tenant_id, changed_by)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT valid_previous_order_status
        CHECK (
            previous_status IN (
                'pending',
                'confirmed',
                'processing',
                'shipped',
                'delivered',
                'cancelled'
            )
        ),

    CONSTRAINT valid_new_order_status
        CHECK (
            new_status IN (
                'pending',
                'confirmed',
                'processing',
                'shipped',
                'delivered',
                'cancelled'
            )
        ),

    CONSTRAINT valid_status_change
        CHECK (
            previous_status IS DISTINCT FROM new_status
        ),

    CONSTRAINT valid_status_actor
        CHECK (
            changed_by_type IN (
                'system',
                'ai',
                'staff',
                'customer'
            )
        ),

    CONSTRAINT valid_status_staff_actor
        CHECK (
            (changed_by_type = 'staff'
                AND changed_by IS NOT NULL)
            OR
            (changed_by_type <> 'staff'
                AND changed_by IS NULL)
        ),

    CONSTRAINT valid_status_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 4. INVENTORY MOVEMENTS
-- ============================================

CREATE TABLE public.inventory_movements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    product_id UUID NOT NULL,

    order_id UUID,

    movement_type VARCHAR(30) NOT NULL,

    quantity_change INTEGER NOT NULL,

    stock_before INTEGER NOT NULL,

    stock_after INTEGER NOT NULL,

    performed_by UUID,

    reason TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_inventory_tenant
        FOREIGN KEY (tenant_id)
        REFERENCES public.tenants(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_inventory_product
        FOREIGN KEY (tenant_id, product_id)
        REFERENCES public.products(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_inventory_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES public.orders(tenant_id, id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_inventory_staff
        FOREIGN KEY (tenant_id, performed_by)
        REFERENCES public.tenant_memberships(
            tenant_id, user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT valid_movement_type
        CHECK (
            movement_type IN (
                'restock',
                'sale',
                'cancellation',
                'return',
                'adjustment'
            )
        ),

    CONSTRAINT valid_quantity_change
        CHECK (quantity_change <> 0),

    CONSTRAINT valid_inventory_balance
        CHECK (
            stock_before >= 0
            AND stock_after >= 0
            AND stock_after =
                stock_before + quantity_change
        ),

    CONSTRAINT valid_movement_direction
        CHECK (
            (movement_type = 'sale'
                AND quantity_change < 0)
            OR
            (movement_type IN (
                'restock',
                'cancellation',
                'return'
            ) AND quantity_change > 0)
            OR
            movement_type = 'adjustment'
        ),

    CONSTRAINT valid_movement_order
        CHECK (
            movement_type NOT IN (
                'sale',
                'cancellation',
                'return'
            )
            OR order_id IS NOT NULL
        ),

    CONSTRAINT valid_inventory_metadata
        CHECK (jsonb_typeof(metadata) = 'object')
);


-- ============================================
-- 5. INDEXES
-- ============================================

CREATE INDEX idx_orders_customer
    ON public.orders(tenant_id, customer_id);

CREATE INDEX idx_orders_guest_session
    ON public.orders(tenant_id, guest_session_id);

CREATE INDEX idx_orders_conversation
    ON public.orders(tenant_id, conversation_id)
    WHERE conversation_id IS NOT NULL;

CREATE INDEX idx_orders_status
    ON public.orders(tenant_id, status);

CREATE INDEX idx_orders_created_at
    ON public.orders(tenant_id, created_at DESC);

CREATE INDEX idx_order_items_product
    ON public.order_items(tenant_id, product_id);

CREATE INDEX idx_order_status_history
    ON public.order_status_history(
        tenant_id, order_id, created_at
    );

CREATE INDEX idx_inventory_product_history
    ON public.inventory_movements(
        tenant_id, product_id, created_at
    );

CREATE INDEX idx_inventory_order
    ON public.inventory_movements(
        tenant_id, order_id
    )
    WHERE order_id IS NOT NULL;


-- Prevent duplicate sale or cancellation
-- movements for the same order and product.

CREATE UNIQUE INDEX idx_unique_order_stock_movement
    ON public.inventory_movements(
        tenant_id,
        order_id,
        product_id,
        movement_type
    )
    WHERE movement_type IN ('sale', 'cancellation');


-- ============================================
-- 6. UPDATED_AT TRIGGER
-- ============================================

CREATE TRIGGER trg_orders_updated_at
BEFORE UPDATE ON public.orders
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- ============================================
-- 7. ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.orders
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.order_items
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.order_status_history
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.inventory_movements
    ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 8. RESTRICT DEFAULT ACCESS
-- ============================================

REVOKE ALL ON TABLE
    public.orders,
    public.order_items,
    public.order_status_history,
    public.inventory_movements
FROM PUBLIC, anon, authenticated, service_role;

COMMIT;