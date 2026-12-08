BEGIN;

-- Set the runtime password separately through the administrator's secret workflow.
CREATE ROLE voxflow_backend
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD NULL;

-- Keep application privileges behind an explicit, transaction-local SET ROLE.
GRANT voxflow_app TO voxflow_backend WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;

COMMIT;
