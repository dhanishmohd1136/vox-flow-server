# Backend readability refactor

The starting point was branch `feature/tenet-management` with existing uncommitted backend work. This report compares the refactor with that working tree. Production directories and entry points retain their existing layout.

```text
app/
  main.py                       FastAPI lifecycle and health
  api/                          Auth and tenant routes, request authorization
  core/                         Clerk verification, profile checks and settings
  db/                           Restricted pool, tenant lookups and provisioning
  schemas/                      Tenant response models
tests/
  conftest.py                   Shared API test client
  integration/                  API, database, provisioning and tenant checks
  security/                     JWT and PostgreSQL isolation checks
  unit/                         Mocked Clerk profile checks
supabase/migrations/            Versioned SQL
```

## Files changed

- API and authorization: `app/api/auth.py`, `app/api/authorization.py`, `app/api/tenants.py`.
- Clerk and settings: `app/core/clerk.py`, `app/core/clerk_profile.py`, `app/core/config.py`.
- Database: `app/db/connection.py`, `app/db/tenant_authorization.py`, `app/db/users.py`.
- Tests: `tests/conftest.py`, four modules under `tests/integration/`, both modules under `tests/security/` and `tests/unit/test_clerk_profile.py`. The individual paths are listed in the test function inventory.
- Documentation: `AGENTS.md`, `README.md` and this report.

## Initial findings and decisions

- Tenant detail built an async dependency at import time and passed a context object between authorization and the only production consumer. The route now calls a named helper and states its permitted roles beside the check. FastAPI still manages verified identity and the shared transaction.
- Clerk profile validation kept a sentinel email and deferred validation until after the loop. The matching-address branch now verifies and returns that email directly. The fetch function handles the HTTP request, profile checks and name cleanup.
- Database pool creation mixed connection-string parsing with pool lifecycle. A short validator now returns a valid runtime connection string or `None` before the pool opens. SQL aliases distinguish the login role from the staff role.
- Some test queries nested two awaited operations. Explicit cursors and named results show where PostgreSQL executes a statement and where its response is read. The concurrency test still schedules five sync calls together.
- The application entry point, route wiring and tenant schema models already had direct implementations and function or class documentation. The review found no reason to redesign them or change dependencies.

## Function inventory

Signatures show parameter names, input types and return types. All application changes preserve the HTTP contract and existing security checks. Removed entries describe the previous internal behavior. File names are relative to this repository.

| File | Function and signature | Purpose, change and caller |
| --- | --- | --- |
| `app/api/auth.py` | `auth_error_response(_request: Request, error: AuthError) -> JSONResponse` | Converts the error to the existing redacted envelope. Names the response body before returning it. FastAPI invokes the registered handler. |
| `app/api/auth.py` | `require_clerk_identity(request: Request, credentials: Annotated[HTTPAuthorizationCredentials \| None, Depends(bearer)]) -> ClerkIdentity` | Verifies parsed credentials and returns the verified Clerk identity. Names the verifier and token and explains why FastAPI runs this synchronous dependency outside the event loop. Used by auth and tenant routes and authorization dependencies. |
| `app/api/auth.py` | `auth_sync(request: Request, response: Response, identity: Annotated[ClerkIdentity, Depends(require_clerk_identity)]) -> SyncedUser` | Uses the verified identity to fetch and store the profile, then returns both IDs. Names the Clerk ID and backend key and makes the persistence call easier to read. FastAPI handles `POST /auth/sync` through this function. |
| `app/api/authorization.py` | Added `authorize_tenant(connection: AsyncConnection, clerk_user_id: str, user_id: UUID, tenant_id: UUID, allowed_roles: tuple[MemberRole, ...]) -> MemberRole` | Checks the active membership and allowed role, applies scoped RLS context and returns the stored role. Called by `tenant_detail` and two test handlers. |
| `app/api/authorization.py` | Removed `require_tenant_roles(*allowed_roles: MemberRole) -> Callable[..., Awaitable[TenantContext]]` | Previously built a dependency used by tenant detail and test handlers. Those callers now invoke the named helper directly. |
| `app/api/authorization.py` | Removed nested `authorize_tenant(tenant_id: UUID, identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection) -> TenantContext` | FastAPI previously invoked the generated dependency to check the role and return a context bundle. The new helper returns the role and the route already has access to the connection and IDs. |
| `app/api/tenants.py` | `tenant_detail(tenant_id: UUID, response: Response, identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection) -> TenantMembership` | Checks membership using the explicit owner, admin and staff allowlist before reading the scoped row. FastAPI still supplies the verified identity, active user and shared connection. |
| `app/core/clerk.py` | `ClerkVerifier.__init__(self, settings: Settings) -> None` | Builds the verifier and key cache for trusted Clerk settings. Uses an early exit for incomplete configuration. The application lifespan and verification fixtures construct the class. |
| `app/core/clerk_profile.py` | `fetch_clerk_profile(clerk_user_id: str, secret_key: SecretStr \| None) -> ClerkProfile` | Fetches the verified subject's profile and returns the primary email and cleaned display name. Reads the secret once, delegates primary email validation and flattens name cleanup. Called by `auth_sync` and profile tests. |
| `app/core/clerk_profile.py` | Added `_verified_primary_email(user: dict[str, object]) -> str` | Walks the provider's email list, validates the entry referenced as primary and returns its address immediately. Called by `fetch_clerk_profile`. |
| `app/core/config.py` | `Settings.validate_clerk_url(cls, value: str \| None) -> str \| None` | Validates the issuer and signing-key URL. Names the credential check so the condition is easier to scan. Pydantic calls it during settings creation. |
| `app/core/config.py` | `Settings.validate_clerk_origins(cls, values: tuple[str, ...]) -> tuple[str, ...]` | Validates and returns exact authorized origins. Names the credential check and explains exact-match validation. Pydantic calls it during settings creation. |
| `app/db/connection.py` | Added `_runtime_conninfo() -> str \| None` | Reads configuration, sets the connect timeout and accepts only the restricted login. Early exits handle missing, malformed and wrong-role input. Called by `database_pool`. |
| `app/db/connection.py` | `_check_runtime_login(connection: _PoolConnection) -> None` | Checks the runtime and staff role permissions before the pool accepts a connection. SQL aliases and a named result clarify the two roles. Invoked by psycopg's pool setup. |
| `app/db/connection.py` | `database_pool() -> AsyncIterator[AsyncConnectionPool[_PoolConnection] \| None]` | Yields the shared pool or `None`. Delegates DSN validation so the lifecycle reads straight through. Used by the FastAPI lifespan and pool tests. |
| `app/db/connection.py` | `staff_transaction(pool: AsyncConnectionPool[_PoolConnection], *, user_id: UUID, tenant_id: UUID) -> AsyncIterator[_PoolConnection]` | Yields a connection with transaction-scoped staff access. Documents the transaction error path. Called by isolation tests. |
| `app/db/connection.py` | `apply_staff_context(connection: AsyncConnection, *, user_id: UUID, tenant_id: UUID) -> None` | Sets the role and internal UUIDs for an active transaction. Comments explain how PostgreSQL clears them on commit or rollback. Called by `authorize_tenant` and `staff_transaction`. |
| `app/db/connection.py` | `database_is_ready(pool: AsyncConnectionPool[_PoolConnection] \| None) -> bool` | Runs a bounded readiness query and reports success. Gives the fetched result a name. Called by the database health route. |
| `app/db/tenant_authorization.py` | `resolve_internal_user(connection: AsyncConnection, clerk_user_id: str) -> UUID \| None` | Resolves the active internal ID through the restricted lookup. Names the returned ID. Called by `require_internal_user`. |
| `app/db/tenant_authorization.py` | `resolve_membership_role(connection: AsyncConnection, clerk_user_id: str, tenant_id: UUID) -> MemberRole \| None` | Resolves the stored membership role with one guard for an empty or SQL NULL result. Called by `authorize_tenant`. |
| `app/db/tenant_authorization.py` | `list_active_memberships(connection: AsyncConnection, clerk_user_id: str) -> list[TenantMembership]` | Returns active memberships in slug and tenant ID order. Documents ordering and database errors. Called by `my_tenants`. |
| `app/db/tenant_authorization.py` | `read_tenant(connection: AsyncConnection, tenant_id: UUID) -> TenantSummary \| None` | Returns a visible tenant summary. Differentiates the requested ID from the stored ID and explains the RLS check. Called by `tenant_detail`. |
| `app/db/users.py` | `sync_clerk_user(pool: AsyncConnectionPool \| None, clerk_user_id: str, email: str, full_name: str \| None) -> UUID \| None` | Synchronizes a verified account through the restricted SQL function. Names the returned UUID and explains that leaving the connection block commits before a success is returned. Called by `auth_sync`. |

`TenantContext` was removed along with the dependency factory. `AuthError`, `ClerkVerifier`, `Settings` and the synthetic `TenantScenario` received clearer class documentation. The Pydantic response classes, settings validators and psycopg connection subclass retain their framework roles.

### Tenant detail before and after

Previously the route accepted a dependency object built elsewhere.

```python
context: Annotated[TenantContext, Depends(require_tenant_context)]
tenant = await read_tenant(context.connection, context.tenant_id)
```

The same check is now visible in the route. The database connection still comes from the request's read-only authorization transaction.

```python
allowed_roles = (MemberRole.OWNER, MemberRole.ADMIN, MemberRole.STAFF)
role = await authorize_tenant(
    connection, identity.clerk_user_id, user_id, tenant_id, allowed_roles,
)
tenant = await read_tenant(connection, tenant_id)
```

### PostgreSQL readiness and isolation

The isolation test helper previously used `return await (await connection.execute(sql)).fetchall()`. It now assigns the cursor before fetching, making the two async operations clear.

```python
cursor = await connection.execute("SELECT id FROM public.tenants ORDER BY id")
return await cursor.fetchall()
```

## Advanced implementation retained

- PyJWT verifies signatures and required claims and manages cached keys and key rotation. The verifier distinguishes an invalid token from an unavailable key service before handlers redact errors.
- The function-scoped FastAPI dependency gives the account check, membership lookup and tenant read one PostgreSQL snapshot. `SET LOCAL ROLE` and transaction-local UUIDs expire when the snapshot's transaction ends. The RLS policies remain active for the scoped tenant query.
- The psycopg connection subclass redacts connect errors before a background retry can log them. The pool recovery callback handles repeated connection growth failures. Catalog checks keep privileged connections out of the runtime pool.
- Narrow SQL functions retain the existing lookup and provisioning permissions. The parameterized calls use values derived from server-verified identity and Clerk profile data.

## Verification

| Check | Baseline | Final |
| --- | --- | --- |
| `uv run --locked --offline --env-file .env.test pytest -q` | 56 passed | 57 passed |
| `ruff check app tests` | Passed | Passed |
| Generated OpenAPI ignoring description text | Reference captured | Equal |
| Migration file hashes | Reference captured | Equal |
| Configured static type checks | No command configured | No command configured |

The full suite exercised database readiness through FastAPI, JWT checks with synthetic sessions, provisioning with a mocked Clerk profile, active membership, tenant isolation, restricted DB privileges, and role and UUID cleanup after commit and rollback. The new regression checks that a malformed tenant UUID returns HTTP 422. Existing Starlette TestClient and pytest-asyncio deprecation notices appeared in both runs. Clerk's hosted service and a fresh database bootstrap were outside this local refactor verification.

The independent security reviewer found no regression in the reviewed controls. The existing local JWT verifier checks token validity without a live revocation lookup. A tenant read that has already acquired its snapshot can finish after a concurrent membership change. The next request rechecks the committed state.

The backend specialist refactored Clerk and authentication. The database specialist refactored the Python repositories and pool setup. The security specialist reviewed the diff independently. The coordinator simplified tenant routing, updated tests and backend documentation, and ran complete verification. Project skills used were `api-development`, `code-verification`, `docs-sync` and `security-review`. See [Reading the backend code](README.md#reading-the-backend-code) for the source walkthrough order.

## Test function inventory

Pytest calls top-level tests and injects fixtures by parameter name. Test functions return `None` unless a return or yield is stated. Existing assertions and expected behavior were preserved. The test descriptions state what each function verifies or provides.

### [tests/conftest.py](tests/conftest.py)

- `client()`. Start the real FastAPI lifespan for a synchronous test client. Documented the test or helper purpose. Yields a TestClient. Caller is pytest fixture injection.

### [tests/integration/test_database.py](tests/integration/test_database.py)

- `test_database_connection(client)`. Verify that the health endpoint can query PostgreSQL as the runtime login. Documented the test or helper purpose. Caller is pytest.

### [tests/integration/test_health.py](tests/integration/test_health.py)

- `test_health_endpoint(client)`. Verify that the API process reports a healthy status. Documented the test or helper purpose. Caller is pytest.
- `test_invalid_endpoint(client)`. Verify that an unknown route returns HTTP 404. Documented the test or helper purpose. Caller is pytest.

### [tests/integration/test_tenant_authorization.py](tests/integration/test_tenant_authorization.py)

- `scenario(monkeypatch) -> AsyncIterator[TenantScenario]`. Create and clean up synthetic accounts, tenants and memberships on local PostgreSQL. Use a named fixture identity callback. Yields TenantScenario. Caller is pytest fixture injection.
- `scenario.verified_identity() -> ClerkIdentity`. Return the synthetic Clerk identity used by this test scenario. New named callback replaces the inline lambda. Returns ClerkIdentity. Caller is FastAPI identity override.
- `test_tenant_endpoints_require_valid_jwt(client, headers)`. Require a bearer challenge for unauthenticated tenant reads. Documented the test or helper purpose. Caller is pytest.
- `test_internal_user_must_be_active(scenario, disabled)`. Reject signed-in callers whose internal account is disabled or missing. Documented the test or helper purpose. Caller is pytest.
- `test_tenant_detail_rejects_invalid_uuid(scenario)`. Reject a malformed tenant ID for a caller with an active internal account. New HTTP 422 regression test. Caller is pytest.
- `test_discovers_multiple_active_memberships(scenario)`. Return only the caller's active memberships in stable order. Documented the test or helper purpose. Caller is pytest.
- `test_denied_tenants_are_indistinguishable(scenario)`. Use the same public error for missing, inactive and unauthorized tenants. Documented the test or helper purpose. Caller is pytest.
- `test_empty_memberships_and_revocation_between_requests(scenario)`. Reflect a committed membership change on the next request. Documented the test or helper purpose. Caller is pytest.
- `test_authorization_connection_context_isolation(scenario)`. Check that a returned connection has neither staff role nor tenant IDs. Documented the test or helper purpose. Caller is pytest.
- `test_database_authorization_privileges(scenario)`. Verify the restricted login and function owner grants for tenant lookup. Documented the test or helper purpose. Caller is pytest.
- `test_role_allowlist_rechecks_demotions(scenario)`. Apply the stored role before access and recheck it after a demotion. Wire the test handler through the explicit authorization helper. Caller is pytest.
- `test_role_allowlist_rechecks_demotions.owner_only(tenant_id: UUID, identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection)`. Return the stored role only when the caller owns this tenant. Use named inputs and the explicit owner allowlist. Returns a dictionary containing the role. Caller is FastAPI synthetic route.
- `test_scoped_handler_failure_rolls_back_context(scenario)`. Verify that a failing route rolls back its transaction-scoped role and IDs. Wire the failing handler through the new helper. Caller is pytest.
- `test_scoped_handler_failure_rolls_back_context.fail_after_scope(tenant_id: UUID, identity: VerifiedClerkIdentity, user_id: InternalUserId, connection: AuthorizationConnection)`. Verify the transaction scope before forcing a rollback. Apply owner scope explicitly before asserting and triggering rollback. Caller is FastAPI synthetic route.
- `test_missing_database_returns_redacted_503(client, monkeypatch)`. Return a cache-safe service error without exposing the Clerk subject. Documented the test or helper purpose. Caller is pytest.

### [tests/integration/test_user_provisioning.py](tests/integration/test_user_provisioning.py)

- `test_missing_and_invalid_tokens_do_not_reach_clerk(client, monkeypatch)`. Reject invalid credentials before requesting a Clerk profile. Documented the test or helper purpose. Caller is pytest.
- `test_missing_and_invalid_tokens_do_not_reach_clerk.unexpected(*args)`. Fail the test if execution reaches this mocked operation. Documented the test or helper purpose. Caller is Clerk mock via test_missing_and_invalid_tokens_do_not_reach_clerk.
- `authorized_client(monkeypatch)`. Start an API client with a fresh synthetic Clerk identity. Documented the test or helper purpose. Yields the API client and subject string. Caller is pytest fixture injection.
- `authorized_client.verified_identity()`. Return the fixture's verified Clerk identity. Documented the test or helper purpose. Returns ClerkIdentity. Caller is FastAPI identity override.
- `audit_user(authorized_client)`. Open a local fixture connection and remove the synthetic account on exit. Documented the test or helper purpose. Yields a local psycopg connection. Caller is pytest fixture injection.
- `test_clerk_failure_is_redacted(authorized_client, monkeypatch, failure, status)`. Map Clerk errors to safe HTTP responses before provisioning. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_failure_is_redacted.fetch_profile(*args)`. Stand in for the external Clerk profile lookup in this test. Documented the test or helper purpose. Caller is Clerk mock via test_clerk_failure_is_redacted.
- `test_clerk_failure_is_redacted.unexpected(*args)`. Fail the test if execution reaches this mocked operation. Documented the test or helper purpose. Caller is Clerk mock via test_clerk_failure_is_redacted.
- `test_concurrent_sync_preserves_identity_and_never_grants_membership(authorized_client, audit_user, monkeypatch)`. Keep one internal account across concurrent syncs and reject disabled accounts. Name the untrusted payload, build the concurrent calls in a loop and check responses explicitly. Caller is pytest.
- `test_concurrent_sync_preserves_identity_and_never_grants_membership.fetch_profile(clerk_user_id, secret)`. Stand in for the external Clerk profile lookup in this test. Documented the test or helper purpose. Returns the mocked ClerkProfile. Caller is Clerk mock via test_concurrent_sync_preserves_identity_and_never_grants_membership.
- `test_concurrent_sync_preserves_identity_and_never_grants_membership.rows()`. Read the synthetic user's stored profile and status for assertions. Documented the test or helper purpose. Returns matching account rows. Caller is test_concurrent_sync_preserves_identity_and_never_grants_membership.
- `test_function_permissions_and_no_direct_writes(authorized_client)`. Verify the provisioning function grants and deny direct runtime writes. Documented the test or helper purpose. Caller is pytest.

### [tests/security/test_clerk_auth.py](tests/security/test_clerk_auth.py)

- `clerk(monkeypatch, client)`. Install synthetic signing keys and configure the API to verify them. Documented the test or helper purpose. Returns the API client, verifier, signing key, key set and request log. Caller is pytest fixture injection.
- `clerk.open_jwks(self, request, **kwargs)`. Return the fixture key set and record requests to its trusted endpoint. Documented the test or helper purpose. Returns the mock key set as a byte stream. Caller is JWT key fetch mock.
- `token(key, kid='first', **overrides)`. Sign a fixture session token with optional claim overrides. Documented the test or helper purpose. Returns a signed token string. Caller is tests in this module.
- `auth_me(client, bearer_token)`. Call the identity route with the supplied bearer token. Documented the test or helper purpose. Returns the HTTP response. Caller is tests in this module.
- `test_identity_and_signing_key_cache(clerk)`. Verify a valid session and confirm a repeated request reuses the key set. Documented the test or helper purpose. Caller is pytest.
- `test_invalid_claims(clerk, overrides)`. Reject tokens with invalid required claims. Documented the test or helper purpose. Caller is pytest.
- `test_configured_audience(clerk)`. Require the expected audience when the API configures one. Documented the test or helper purpose. Caller is pytest.
- `test_missing_malformed_and_expired_tokens(clerk)`. Return a bearer challenge for missing, malformed or expired tokens. Documented the test or helper purpose. Caller is pytest.
- `test_rejects_invalid_signature_and_algorithm(clerk)`. Reject tokens signed with an untrusted key or algorithm. Documented the test or helper purpose. Caller is pytest.
- `test_unknown_key_refresh_and_cooldown(clerk, monkeypatch)`. Verify key rotation and the refresh cooldown for unknown key IDs. Documented the test or helper purpose. Caller is pytest.
- `test_jwks_outage_is_redacted(clerk, monkeypatch)`. Map a key provider outage to a redacted HTTP 503. Documented the test or helper purpose. Caller is pytest.
- `test_jwks_outage_is_redacted.unreachable(*args, **kwargs)`. Raise a synthetic network failure containing details to redact. Documented the test or helper purpose. Caller is JWT key fetch mock.
- `test_signed_session_reaches_internal_user_gate(clerk)`. Send a signed token through the real verifier to the internal user check. Documented the test or helper purpose. Caller is pytest.

### [tests/security/test_tenant_isolation.py](tests/security/test_tenant_isolation.py)

- `pool()`. Open the same restricted pool used by the API for isolation tests. Documented the test or helper purpose. Yields the restricted pool. Caller is pytest fixture injection.
- `tenant_fixtures()`. Insert and clean up two synthetic users in separate local tenants. Name the four generated fixture IDs separately. Yields four UUIDs. Caller is pytest fixture injection.
- `visible_tenants(connection)`. Return the tenant IDs visible to the connection's current role and scope. Name the query cursor before reading rows. Returns tenant ID rows. Caller is tests in this module.
- `current_context(connection)`. Read the physical connection ID, active role and transaction settings. Name the query cursor before reading settings. Returns one connection context row. Caller is tests in this module.
- `test_pool_refuses_admin_dsn(monkeypatch)`. Reject an administrator DSN before starting the runtime pool. Documented the test or helper purpose. Caller is pytest.
- `test_runtime_login_is_restricted(pool)`. Verify the runtime role attributes, membership and table permissions. Documented the test or helper purpose. Caller is pytest.
- `test_rls_denies_reads_without_context(pool)`. Return no visible tenants when the staff role has no verified IDs. Documented the test or helper purpose. Caller is pytest.
- `test_rls_isolates_tenants_and_denies_writes(pool, tenant_fixtures)`. Allow only same-tenant reads and reject direct writes. Documented the test or helper purpose. Caller is pytest.
- `test_context_is_transaction_local_after_commit(pool)`. Verify role and IDs clear after commit and never reach a concurrent checkout. Read each checkout's context before building the lookup by connection ID. Caller is pytest.
- `test_context_is_transaction_local_after_rollback(pool)`. Verify role and IDs clear on rollback and the connection remains usable. Documented the test or helper purpose. Caller is pytest.
- `test_staff_context_rejects_external_identity(pool)`. Reject a Clerk string where database scope requires an internal UUID. Documented the test or helper purpose. Caller is pytest.

### [tests/unit/test_clerk_profile.py](tests/unit/test_clerk_profile.py)

- `clerk_response(monkeypatch)`. Provide a mocked Clerk transport and record its HTTP requests. Documented the test or helper purpose. Returns the transport setup callback. Caller is pytest fixture injection.
- `clerk_response.patch_transport(handler)`. Install the supplied Clerk response handler and return the request log. Documented the test or helper purpose. Returns a list of observed HTTP requests. Caller is Profile tests through fixture.
- `clerk_response.patch_transport.handle(request)`. Record the outgoing request before calling the test handler. Documented the test or helper purpose. Returns the mocked HTTP response. Caller is HTTPX MockTransport.
- `clerk_response.patch_transport.mock_client(**kwargs)`. Build an HTTP client that uses the mock transport. Documented the test or helper purpose. Returns an HTTPX AsyncClient. Caller is Profile fetch through patched HTTPX.
- `profile()`. Provide a Clerk profile with verified primary and secondary email addresses. Documented the test or helper purpose. Returns a synthetic profile dictionary. Caller is pytest fixture injection.
- `test_clerk_profile_uses_trusted_endpoint_and_verified_primary_email(clerk_response, profile)`. Use Clerk's trusted endpoint and select the verified primary email. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_hides_failed_upstream_response(clerk_response, status)`. Redact upstream failures and avoid following redirects. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_timeout_does_not_disclose_details(clerk_response)`. Hide private provider details when a profile request times out. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_timeout_does_not_disclose_details.timeout(request)`. Simulate a Clerk read timeout with a sensitive error message. Documented the test or helper purpose. Caller is HTTPX mock transport.
- `test_clerk_profile_rejects_unverified_primary_even_with_verified_secondary(clerk_response, profile, verification)`. Reject an unverified primary email even when a secondary email is verified. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_rejects_missing_primary(clerk_response, profile, primary)`. Reject profiles with a missing primary email reference. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_rejects_mismatched_identity(clerk_response, profile)`. Reject a profile whose Clerk ID differs from the signed session subject. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_shortens_names_to_fit_user_schema(clerk_response, profile)`. Limit the display name to the database column's length. Documented the test or helper purpose. Caller is pytest.
- `test_clerk_profile_does_not_contact_provider_without_valid_configuration(clerk_response)`. Reject unusable IDs and missing credentials before making an HTTP request. Documented the test or helper purpose. Caller is pytest.
