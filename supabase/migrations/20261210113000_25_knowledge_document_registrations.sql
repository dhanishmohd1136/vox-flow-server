BEGIN;

CREATE ROLE voxflow_knowledge_document_registrar
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA app_authorization TO voxflow_knowledge_document_registrar;
GRANT USAGE ON SCHEMA public, app_private TO voxflow_knowledge_document_registrar;
GRANT EXECUTE ON FUNCTION app_private.is_tenant_admin(uuid), app_private.current_user_id()
    TO voxflow_knowledge_document_registrar;

-- The same identity locks used by management writes stabilize authorization until commit.
GRANT SELECT (id, clerk_user_id, is_active), UPDATE (id)
    ON public.users TO voxflow_knowledge_document_registrar;
GRANT SELECT (id, is_active), UPDATE (id)
    ON public.tenants TO voxflow_knowledge_document_registrar;
GRANT SELECT (tenant_id, user_id, role, is_active), UPDATE (id)
    ON public.tenant_memberships TO voxflow_knowledge_document_registrar;

CREATE POLICY knowledge_registrar_user_read ON public.users
    FOR SELECT TO voxflow_knowledge_document_registrar USING (is_active);
CREATE POLICY knowledge_registrar_user_lock ON public.users
    FOR UPDATE TO voxflow_knowledge_document_registrar USING (is_active) WITH CHECK (false);
CREATE POLICY knowledge_registrar_tenant_read ON public.tenants
    FOR SELECT TO voxflow_knowledge_document_registrar USING (is_active);
CREATE POLICY knowledge_registrar_tenant_lock ON public.tenants
    FOR UPDATE TO voxflow_knowledge_document_registrar USING (is_active) WITH CHECK (false);
CREATE POLICY knowledge_registrar_membership_read ON public.tenant_memberships
    FOR SELECT TO voxflow_knowledge_document_registrar USING (is_active);
CREATE POLICY knowledge_registrar_membership_lock ON public.tenant_memberships
    FOR UPDATE TO voxflow_knowledge_document_registrar USING (is_active) WITH CHECK (false);

GRANT SELECT (
    tenant_id, uploaded_by, id, title, description, source_type, file_name, file_type,
    file_size, status, is_active, processed_at, created_at, updated_at, metadata
), INSERT (
    tenant_id, uploaded_by, id, title, description, source_type, file_name, file_type,
    file_size, storage_key, content_hash, status, metadata
) ON public.knowledge_documents TO voxflow_knowledge_document_registrar;

CREATE POLICY knowledge_registrar_document_read ON public.knowledge_documents
    FOR SELECT TO voxflow_knowledge_document_registrar
    USING (app_private.is_tenant_admin(tenant_id) AND uploaded_by = app_private.current_user_id());
CREATE POLICY knowledge_registrar_document_insert ON public.knowledge_documents
    FOR INSERT TO voxflow_knowledge_document_registrar
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id) AND uploaded_by = app_private.current_user_id()
        AND source_type = 'file' AND status = 'pending'
    );

GRANT INSERT (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, metadata)
    ON public.audit_logs TO voxflow_knowledge_document_registrar;
CREATE POLICY knowledge_registrar_audit_insert ON public.audit_logs
    FOR INSERT TO voxflow_knowledge_document_registrar
    WITH CHECK (
        app_private.is_tenant_admin(tenant_id)
        AND actor_user_id = app_private.current_user_id()
        AND actor_type = 'staff'
        AND resource_type = 'knowledge_document'
        AND action = 'knowledge_document.register'
    );

GRANT voxflow_knowledge_document_registrar TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_knowledge_document_registrar;

CREATE FUNCTION app_authorization.register_knowledge_document(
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
    expected_file_type text;
    inserted boolean;
    stored_fingerprint text;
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

    IF p_document_id IS NULL OR jsonb_typeof(p_fields) IS DISTINCT FROM 'object'
       OR NOT p_fields ?& ARRAY[
           'title', 'file_name', 'file_type', 'file_size', 'storage_key', 'content_hash', 'request_fingerprint'
       ]
       OR p_fields - ARRAY[
           'title', 'description', 'file_name', 'file_type', 'file_size', 'storage_key',
           'content_hash', 'request_fingerprint'
       ] <> '{}'::jsonb THEN
        RAISE EXCEPTION 'Invalid knowledge document registration fields' USING ERRCODE = '22023';
    END IF;

    expected_file_type := CASE lower(substring(p_fields->>'file_name' FROM '[.]([^.]+)$'))
        WHEN 'pdf' THEN 'application/pdf'
        WHEN 'docx' THEN 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        WHEN 'pptx' THEN 'application/vnd.openxmlformats-officedocument.presentationml.presentation'
        WHEN 'xlsx' THEN 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        WHEN 'html' THEN 'text/html'
        WHEN 'txt' THEN 'text/plain'
    END;

    IF jsonb_typeof(p_fields->'title') <> 'string'
       OR char_length(p_fields->>'title') NOT BETWEEN 1 AND 255
       OR btrim(p_fields->>'title') <> p_fields->>'title'
       OR p_fields->>'title' ~ '[[:cntrl:]]'
       OR (p_fields ? 'description' AND (
           jsonb_typeof(p_fields->'description') NOT IN ('string', 'null')
           OR char_length(p_fields->>'description') > 2000
       ))
       OR jsonb_typeof(p_fields->'file_name') <> 'string'
       OR char_length(p_fields->>'file_name') NOT BETWEEN 1 AND 255
       OR p_fields->>'file_name' ~ '[[:cntrl:]/]'
       OR strpos(p_fields->>'file_name', chr(92)) > 0
       OR strpos(p_fields->>'file_name', ':') > 0
       OR jsonb_typeof(p_fields->'file_type') <> 'string'
       OR expected_file_type IS NULL
       OR p_fields->>'file_type' IS DISTINCT FROM expected_file_type
       OR jsonb_typeof(p_fields->'file_size') <> 'number'
       OR p_fields->>'file_size' !~ '^[1-9][0-9]{0,17}$'
       OR jsonb_typeof(p_fields->'storage_key') <> 'string'
       OR p_fields->>'storage_key' !~ (
           '^tenants/' || p_tenant_id || '/knowledge/documents/' || p_document_id ||
           '/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       )
       OR jsonb_typeof(p_fields->'content_hash') <> 'string'
       OR p_fields->>'content_hash' !~ '^[0-9a-f]{64}$'
       OR jsonb_typeof(p_fields->'request_fingerprint') <> 'string'
       OR p_fields->>'request_fingerprint' !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid knowledge document registration metadata' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.user_id', actor_id::text, true);
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    -- The server-derived document UUID serializes same-key requests at the primary key.
    INSERT INTO public.knowledge_documents (
        tenant_id, uploaded_by, id, title, description, source_type, file_name, file_type,
        file_size, storage_key, content_hash, status, metadata
    ) VALUES (
        p_tenant_id, actor_id, p_document_id, p_fields->>'title', p_fields->>'description',
        'file', p_fields->>'file_name', expected_file_type, (p_fields->>'file_size')::bigint,
        p_fields->>'storage_key', p_fields->>'content_hash', 'pending',
        jsonb_build_object('request_fingerprint', p_fields->>'request_fingerprint')
    ) ON CONFLICT (id) DO NOTHING;
    inserted := FOUND;

    -- In READ COMMITTED this statement sees a concurrent insert that won the conflict.
    SELECT d.metadata->>'request_fingerprint', jsonb_build_object(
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
    ) INTO stored_fingerprint, stored_document
    FROM public.knowledge_documents AS d
    WHERE d.tenant_id = p_tenant_id AND d.uploaded_by = actor_id AND d.id = p_document_id;

    IF stored_fingerprint IS DISTINCT FROM p_fields->>'request_fingerprint' THEN
        IF inserted THEN
            RAISE EXCEPTION 'Could not confirm inserted knowledge document';
        END IF;
        RETURN QUERY SELECT 'conflict'::text, NULL::jsonb;
        RETURN;
    END IF;
    IF NOT inserted THEN
        RETURN QUERY SELECT 'replayed'::text, stored_document;
        RETURN;
    END IF;

    INSERT INTO public.audit_logs (tenant_id, actor_user_id, actor_type, action, resource_type, resource_id, metadata)
    VALUES (
        p_tenant_id, actor_id, 'staff', 'knowledge_document.register', 'knowledge_document', p_document_id,
        jsonb_build_object('file_type', expected_file_type, 'file_size', (p_fields->>'file_size')::bigint)
    );

    RETURN QUERY SELECT 'created'::text, stored_document;
END;
$$;

REVOKE ALL ON FUNCTION app_authorization.register_knowledge_document(text, uuid, uuid, jsonb)
    FROM PUBLIC, anon, authenticated, service_role, voxflow_app;
GRANT EXECUTE ON FUNCTION app_authorization.register_knowledge_document(text, uuid, uuid, jsonb)
    TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_knowledge_document_registrar FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_authorization FROM voxflow_knowledge_document_registrar;

COMMIT;
