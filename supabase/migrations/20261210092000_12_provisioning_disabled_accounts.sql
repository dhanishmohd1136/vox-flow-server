BEGIN;

GRANT CREATE ON SCHEMA app_provisioning TO voxflow_user_provisioner;
GRANT voxflow_user_provisioner TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
SET LOCAL ROLE voxflow_user_provisioner;

CREATE OR REPLACE FUNCTION app_provisioning.sync_clerk_user(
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

    INSERT INTO public.users (clerk_user_id, email, full_name)
    VALUES (external_id, verified_email, profile_name)
    ON CONFLICT (clerk_user_id) DO NOTHING
    RETURNING id INTO internal_id;

    IF internal_id IS NOT NULL THEN
        RETURN internal_id;
    END IF;

    -- A separate UPDATE can skip disabled rows under RLS. An upsert UPDATE
    -- can raise an RLS error on the conflicting row before it can be skipped.
    UPDATE public.users AS u SET email = verified_email, full_name = profile_name
    WHERE u.clerk_user_id = external_id AND u.is_active
        AND (u.email, u.full_name) IS DISTINCT FROM (verified_email, profile_name);

    SELECT u.id INTO internal_id FROM public.users AS u
    WHERE u.clerk_user_id = external_id AND u.is_active;
    RETURN internal_id;
END;
$$;

RESET ROLE;
REVOKE SET OPTION FOR voxflow_user_provisioner FROM CURRENT_USER;
REVOKE CREATE ON SCHEMA app_provisioning FROM voxflow_user_provisioner;

COMMIT;
