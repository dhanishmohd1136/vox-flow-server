# VoxFlow AI backend

This independent repository contains the FastAPI service scaffold and thirteen Supabase SQL migrations. The migrations have been verified on the local `voxflow-ai` stack and establish 21 application tables, a read-only staff RLS baseline, a restricted runtime login scoped Clerk user provisioning, and restricted staff tenant reads. LangGraph workflows and the Celery worker are planned. The primary branch is `main`.

The storefront, guest chat and staff dashboard live in the [VoxFlow AI frontend repository](https://github.com/dhanishmohd1136/voxflow-ai-client.git), also on `main`. In the shared local workspace, this checkout is `server/`, the frontend is `client/`, and the API contracts and project decisions are in the parent `docs/` directory. Codex specialist configurations are in the parent `.codex/` directory.

## Python environment

Use uv from this checkout. The project pins Python 3.12.

```sh
uv sync --locked
uv run --locked python --version
uv run --locked uvicorn app.main:app --reload
```

With the server running, `curl --fail http://127.0.0.1:8000/health` checks that the API process responds. API documentation is available at `http://127.0.0.1:8000/docs`.

## Clerk staff authentication

Set `CLERK_ISSUER` to the exact Clerk session issuer and `CLERK_JWKS_URL` to the development instance's public `/.well-known/jwks.json` URL. Set `CLERK_AUTHORIZED_PARTIES` to a JSON array of exact frontend origins, such as `["http://localhost:3000"]`. Set `CLERK_AUDIENCE` only when the session token has an audience intended for this API. See [.env.example](.env.example) for the format.

Send a Clerk session token in the Bearer Authorization header to `GET /auth/me`. The response contains the verified `clerk_user_id`. Missing, invalid and expired credentials return HTTP 401. Unavailable verification returns HTTP 503. This endpoint reports Clerk identity without provisioning a local user or granting tenant access.

For `POST /auth/sync`, apply migrations 11 and 12 and set the same Clerk development instance's `CLERK_SECRET_KEY` in the ignored backend environment. The backend obtains the profile directly from Clerk and requires a verified primary email. The dashboard calls this endpoint server-to-server using `VOXFLOW_API_URL`, which defaults to `http://127.0.0.1:8000`. Use HTTPS for a non-loopback override.

To verify with a real development user, start FastAPI and the frontend, sign in, and open `/dashboard`. Once the account status is ready, verify in local Supabase Studio that the corresponding `public.users` row exists. Reload the dashboard and confirm the row count and internal UUID are unchanged. Check that no `tenant_memberships` row was created. Keep session tokens and profile data out of shared output.

## Staff tenant reads

Apply migration 13 to enable membership reads. Use a valid Clerk session Bearer token for `GET /api/v1/tenants/me` and `GET /api/v1/tenants/{tenant_id}`. The user needs an active internal profile, and tenant detail requires an active PostgreSQL membership. Discovery returns an empty collection for a user without memberships. Tenant detail returns the same 404 for missing, inactive and unauthorized tenants.

Apply migration 14 to enable `POST /api/v1/tenants`. The route requires a verified Clerk Bearer token and an active internal profile. It accepts `name` and `slug`, then returns `201` with the tenant details and the `owner` role. The transaction creates the workspace, owner membership, default settings, inactive AI employee and audit entry together.

## Local Supabase

Run `npx supabase start` from this checkout to start the dedicated `voxflow-ai` stack. Its API is on `127.0.0.1:56321`, direct PostgreSQL is on port `56322`, and Studio is at `http://127.0.0.1:56323`. Use the local API URL, local API keys and a `voxflow_backend` PostgreSQL connection string in `.env`. See `.env.example` and keep credentials out of Git and shared output.

### Restricted database login

1. Run `supabase migration up --local` from `server/` against the dedicated local stack. Migration 10 creates `voxflow_backend` without a password and grants explicit `SET ROLE` membership in `voxflow_app`.
2. Use a separate administrative `psql` session to run `\password voxflow_backend` and enter a generated runtime password at the prompt. Put the runtime DSN in the ignored `server/.env` and restart FastAPI. The pool requires the `voxflow_backend` login.
3. Check `/health/db`. If the new login must be disabled, use the administrator to set `ALTER ROLE voxflow_backend NOLOGIN` and stop or restart any existing runtime pool. Re-enable login or rotate the credential before retrying the cutover.

Use `staff_transaction` with internal UUIDs already resolved by trusted server code. It assumes `voxflow_app` and sets the existing RLS context for one transaction. The pool login itself has no application-table grants. Keep administrative connection strings out of the FastAPI environment.

Use `npx supabase migration new <name>` to create a versioned SQL file under `supabase/migrations/`. Run `npx supabase migration up` to apply pending migrations to the local stack, then check `npx supabase migration list`. Verify that the project ID is `voxflow-ai` before running database maintenance commands.

Run `curl --fail http://127.0.0.1:8000/health/db` to check PostgreSQL from FastAPI. A successful query returns `{"status":"healthy","database":"connected"}`. An unavailable database returns HTTP 503.

Run `uv run --locked pytest` for the backend suite. For the live cross-tenant test, put `VOXFLOW_TEST_ADMIN_DATABASE_URL` in a separate ignored `.env.test` and run `uv run --locked --env-file .env.test pytest`. This local-only fixture setup inserts and cleans up its own synthetic tenant, user and membership records. Start FastAPI without that test environment.

Use `uv add` and `uv remove` for dependency changes, `uv add --dev` for development-only tools, and `uv run` for Python and development commands. Keep `pyproject.toml`, `uv.lock` and `.python-version` under version control. Keep `.venv/` and secrets local. Future backend Docker and GitHub Actions jobs will use `uv sync --locked`. Do not use Poetry, Pipenv or Conda, or maintain a separate `requirements.txt` unless an external integration explicitly requires it.

Backend commits and CI/CD belong to this repository. The pipeline is planned.

## Reading the backend code

1. Start with [app/main.py](app/main.py). It wires the routers and keeps one Clerk verifier and database pool alive across requests. The health routes show how the application uses the pool.
2. Read [app/api/auth.py](app/api/auth.py) alongside [app/core/clerk.py](app/core/clerk.py). Follow a bearer token from FastAPI's dependency through signature verification to the verified Clerk user ID.
3. Follow `POST /auth/sync` into [app/core/clerk_profile.py](app/core/clerk_profile.py) and [app/db/users.py](app/db/users.py). The API uses Clerk's verified primary email and gives PostgreSQL the verified profile through its restricted provisioning function.
4. Read [app/api/tenants.py](app/api/tenants.py), then [app/api/authorization.py](app/api/authorization.py) and [app/db/tenant_authorization.py](app/db/tenant_authorization.py). The detail route checks the active account and stored membership within one read-only transaction. Once the role is allowed, it sets the tenant scope and reads through row-level security.
5. Read [app/db/connection.py](app/db/connection.py) for the restricted connection pool and transaction-local settings. The [tenant authorization](tests/integration/test_tenant_authorization.py) and [pool isolation](tests/security/test_tenant_isolation.py) tests show how the role and IDs clear on commit and rollback.
