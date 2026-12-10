BEGIN;

-- Staff read the management projection under existing owner/admin tenant RLS.
REVOKE SELECT ON public.knowledge_documents FROM voxflow_app;
GRANT SELECT (
    tenant_id, id, title, description, source_type, file_name, file_type,
    file_size, status, is_active, processed_at, created_at, updated_at
) ON public.knowledge_documents TO voxflow_app;

CREATE ROLE voxflow_knowledge_document_writer
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_knowledge_document_writer;
GRANT USAGE ON SCHEMA public, app_private TO voxflow_knowledge_document_writer;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid), app_private.current_user_id()
    TO voxflow_knowledge_document_writer;

-- Locking a row requires an UPDATE grant. RLS permits locks and rejects writes to identity rows.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id)
    ON public.users TO voxflow_knowledge_document_writer;
GRANT SELECT (id, is_active), UPDATE (id)
    ON public.tenants TO voxflow_knowledge_document_writer;
GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_knowledge_document_writer;

CREATE POLICY knowledge_writer_user_read ON public.users
    FOR SELECT TO voxflow_knowledge_document_writer USING (is_active);
CREATE POLICY knowledge_writer_user_lock ON public.users
    FOR UPDATE TO voxflow_knowledge_document_writer USING (is_active) WITH CHECK (false);
CREATE POLICY knowledge_writer_tenant_read ON public.tenants
    FOR SELECT TO voxflow_knowledge_document_writer USING (is_active);
CREATE POLICY knowledge_writer_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_knowledge_document_writer USING (is_active) WITH CHECK (false);
CREATE POLICY knowledge_writer_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_knowledge_document_writer USING (is_active);
CREATE POLICY knowledge_writer_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_knowledge_document_writer USING (is_active) WITH CHECK (false);

GRANT SELECT (
    tenant_id, id, title, description, source_type, file_name, file_type,
    file_size, status, is_active, processed_at, created_at, updated_at
), UPDATE (title, description, is_active)
    ON public.knowledge_documents TO voxflow_knowledge_document_writer;
CREATE POLICY knowledge_writer_document_read ON public.knowledge_documents
    FOR SELECT TO voxflow_knowledge_document_writer USING (app_private.is_tenant_admin(tenant_id));
CREATE POLICY knowledge_writer_document_update ON public.knowledge_documents
    FOR UPDATE TO voxflow_knowledge_document_writer
    USING (app_private.is_tenant_admin(tenant_id))
    WITH CHECK (app_private.is_tenant_admin(tenant_id));

GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, metadata)
    ON public.audit_logs TO voxflow_knowledge_document_writer;
CREATE POLICY knowledge_writer_insert_audit ON public.audit_logs
    FOR INSERT TO voxflow_knowledge_document_writer
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff'
        AND resource_type = 'knowledge_document'
        AND action = 'knowledge_document.update'
    );

GRANT voxflow_knowledge_document_writer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_knowledge_document_writer;

CREATE FUNCTION app_authorization.write_knowledge_document(
    p_clerk_user_id text,
    p_tenant_id uuid,
    p_document_id uuid,
    p_fields jsonb
)
RETURNS TABLE (outcome text, document jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor_id uuid;
    actor_role text;
    stored_document jsonb;
BEGIN
    SELECT u.id INTO actor_id
    FROM public.users AS u
    WHERE u.clerk_user_id = p_clerk_user_id AND u.is_active
    FOR SHARE;

    IF actor_id IS NULL THEN
        RETURN QUERY SELECT 'inactive_user'::text, NULL::jsonb;
        RETURN;
    END IF;

    -- Keep authorization stable through document update and audit commit.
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

    IF jsonb_typeof(p_fields) IS DISTINCT FROM 'object' OR p_fields = '{}'::jsonb
       OR p_fields - ARRAY['title', 'description', 'is_active'] <> '{}'::jsonb
       OR (p_fields ? 'title' AND (
            jsonb_typeof(p_fields->'title') <> 'string'
            OR char_length(p_fields->>'title') NOT BETWEEN 1 AND 255
            OR btrim(p_fields->>'title') <> p_fields->>'title'
            OR p_fields->>'title' ~ '[[:cntrl:]]'
       ))
       OR (p_fields ? 'description' AND (
            jsonb_typeof(p_fields->'description') NOT IN ('string', 'null')
            OR char_length(p_fields->>'description') > 2000
       ))
       OR (p_fields ? 'is_active' AND jsonb_typeof(p_fields->'is_active') <> 'boolean') THEN
        RAISE EXCEPTION 'Invalid knowledge document fields' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    -- Missing keys preserve existing values. An explicit null may clear the description.
    UPDATE public.knowledge_documents AS d
    SET title = CASE WHEN p_fields ? 'title' THEN p_fields->>'title' ELSE d.title END,
        description = CASE WHEN p_fields ? 'description' THEN p_fields->>'description' ELSE d.description END,
        is_active = CASE WHEN p_fields ? 'is_active' THEN (p_fields->>'is_active')::boolean ELSE d.is_active END
    WHERE d.tenant_id = p_tenant_id AND d.id = p_document_id
    RETURNING jsonb_build_object(
        'id', d.id,
        'title', d.title,
        'description', d.description,
        'source_type', d.source_type,
        'file_name', d.file_name,
        'file_type', d.file_type,
        'file_size', d.file_size,
        'status', d.status,
        'is_active', d.is_active,
        'processed_at', d.processed_at,
        'created_at', d.created_at,
        'updated_at', d.updated_at
    ) INTO stored_document;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'document_missing'::text, NULL::jsonb;
        RETURN;
    END IF;

    -- Record which fields were supplied and the requested activation state, without copying free text.
    INSERT INTO public.audit_logs (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, metadata)
    VALUES (
        p_tenant_id, actor_id, 'staff', 'knowledge_document.update', 'knowledge_document', p_document_id,
        jsonb_strip_nulls(jsonb_build_object(
            'title', CASE WHEN p_fields ? 'title' THEN true END,
            'description', CASE WHEN p_fields ? 'description' THEN true END,
            'is_active', p_fields->'is_active'
        ))
    );

    RETURN QUERY SELECT 'ok'::text, stored_document;
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.write_knowledge_document(text, uuid, uuid, jsonb)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app;
GRANT EXECUTE ON FUNCTION app_authorization.write_knowledge_document(text, uuid, uuid, jsonb)
    TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_knowledge_document_writer FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_knowledge_document_writer;

COMMIT;
