BEGIN;

CREATE ROLE voxflow_user_provisioner
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

CREATE SCHEMA app_provisioning;
REVOKE ALL ON SCHEMA app_provisioning FROM PUBLIC;
GRANT USAGE ON SCHEMA app_provisioning TO voxflow_backend;
GRANT USAGE, CREATE ON SCHEMA app_provisioning TO voxflow_user_provisioner;
GRANT USAGE ON SCHEMA public TO voxflow_user_provisioner;
GRANT SELECT (id, clerk_user_id, email, full_name, is_active),
      INSERT (clerk_user_id, email, full_name), UPDATE (email, full_name)
ON public.users TO voxflow_user_provisioner;

CREATE POLICY provisioner_select_identity ON public.users
FOR SELECT TO voxflow_user_provisioner USING (true);

CREATE POLICY provisioner_insert_identity ON public.users
FOR INSERT TO voxflow_user_provisioner WITH CHECK (is_active);

CREATE POLICY provisioner_update_active_profile ON public.users
FOR UPDATE TO voxflow_user_provisioner USING (is_active) WITH CHECK (is_active);

-- The migration login needs SET briefly to create the routine under its narrow owner.
GRANT voxflow_user_provisioner TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_user_provisioner;

CREATE FUNCTION app_provisioning.sync_clerk_user(
    external_id text,
    verified_email text,
    profile_name text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    internal_id uuid;
BEGIN
    IF external_id IS NULL OR length(external_id) > 128
        OR external_id !~ '^user_[A-Za-z0-9]+$'
        OR verified_email IS NULL OR length(verified_email) > 255 OR btrim(verified_email) = ''
        OR length(profile_name) > 150 THEN
        RAISE EXCEPTION 'Invalid Clerk profile' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.users AS u (clerk_user_id, email, full_name)
    VALUES (external_id, verified_email, profile_name)
    ON CONFLICT (clerk_user_id) DO UPDATE
    SET email = EXCLUDED.email, full_name = EXCLUDED.full_name
    WHERE u.is_active AND (u.email, u.full_name) IS DISTINCT FROM (EXCLUDED.email, EXCLUDED.full_name)
    RETURNING u.id INTO internal_id;

    IF internal_id IS NULL THEN
        SELECT u.id INTO internal_id FROM public.users AS u
        WHERE u.clerk_user_id = external_id AND u.is_active;
    END IF;
    RETURN internal_id;
END;
$$;

REVOKE ALL ON FUNCTION app_provisioning.sync_clerk_user(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_provisioning.sync_clerk_user(text, text, text) TO voxflow_backend;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_user_provisioner FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_provisioning FROM voxflow_user_provisioner;

COMMIT;
