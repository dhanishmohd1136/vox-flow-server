# VoxFlow AI — Server instructions

Inherit repository AGENTS.md. Scope: `server/`. Use Python, FastAPI, Pydantic, LangGraph, OpenAI API, Supabase PostgreSQL/pgvector, Tigris, Redis/Celery, LangSmith and Ragas. Use Python 3.12 with uv and Supabase CLI SQL migrations.

## Beginner-to-Intermediate Readable Coding Standards

- Write code for a reader who knows language fundamentals, basic object-oriented programming, exceptions, type hints, SQL joins, and the project's framework basics.
- Use descriptive names, small functions, explicit conditionals and ordinary loops when they make the flow easier to read. Introduce abstractions only when they solve a concrete problem.
- Write meaningful Google-style docstrings for application-defined Python functions, methods and classes. Explain purpose, inputs, results and relevant exceptions. Add JSDoc to important TypeScript functions and components.
- Put helpful comments beside important decisions. Explain necessary advanced concepts, especially where they enforce security or correctness.
- Preserve existing behavior, contracts and security controls during readability changes.
- In the change report, list new and modified functions and explain what each important function does.
- Explain framework dependencies, database roles and transaction scope where they are used. Keep SQL parameterized and use separate steps for identity, permissions and data access.

## Python environment
Use uv exclusively. Use Python 3.12 subject to dependency compatibility. Track `pyproject.toml`, `uv.lock` and `.python-version` and keep `.venv/` and secrets out of Git. Use `uv add` and `uv remove` to manage runtime dependencies, `uv add --dev` for development-only tools, and `uv run` to execute Python and tools. Use `uv sync --locked` for reproducible CI, Docker and deployment installs. Exclude development dependencies from production with `--no-dev`. Do not use Poetry, Pipenv or Conda or add a separate `requirements.txt` unless an external integration explicitly requires that file.

## Simple and Readable Backend Coding Standards

Apply these standards to all backend development.

- Write beginner-to-intermediate Python with descriptive variable and function names. Prefer explicit steps, ordinary loops and clear conditions. Prioritize readability over brevity.
- Keep the architecture as simple as reasonably possible. Use advanced patterns only when they solve a concrete problem, and explain the necessary ones where they are used.
- Add meaningful Google-style docstrings to every application-defined function, async function, method and class. Include relevant parameters, return values or yielded values, exceptions and class attributes.
- Explain difficult logic and security decisions in comments where they matter. Preserve security, correctness and existing functionality during simplification.
- Report newly created and modified functions and explain their responsibilities.
- Use relevant skills and authorized subagents when they help the task.

## Module boundaries
Suggested `app/`: `api/` (routes/dependencies), `core/` (config/security), `db/` (models/repositories/migrations), `schemas/`, `services/` (business logic), `agents/` (supervisor/state/workflows/tools), `rag/`, `workers/`, `observability/`, `main.py`. Keep route handlers thin, business logic independent of LLMs, and DB access behind repositories/services. Avoid blocking I/O in async handlers. Separate worker processes from API runtime.

## Identity and data isolation
Verify Clerk JWT signature, issuer, expiry and applicable audience/authorized party; map `sub` to `users.clerk_user_id`. Validate active tenant membership and role for every staff action. Optional `clerk_org_id` is an external string, not a database PK. Never trust client-supplied tenant IDs without authorization. Issue high-entropy guest tokens, store hashes, enforce expiry/revocation and tenant scope. Deliver tokens in Secure HttpOnly cookies and require CSRF protection for cookie-authenticated writes. Verify order ownership using the original authorized guest session; no lookup by order number alone. Use RLS and explicit backend checks even when privileged DB connections bypass RLS. Use composite tenant-scoped foreign keys.

## Database contract — 21 business tables
- Identity: tenants, users, tenant_memberships, tenant_settings.
- AI: ai_employees, workflow_configs.
- Knowledge: knowledge_documents, knowledge_chunks.
- Interaction: customers, guest_sessions, conversations, messages.
- Commerce: categories, products, orders, order_items, order_status_history, inventory_movements.
- Operations: tool_runs, escalations, audit_logs.
Use internal UUIDs, unique Clerk user IDs, unique tenant membership, one AI employee per tenant, tenant-scoped SKU/order number/idempotency key, unique document/chunk index and conversation thread ID. Enforce nonnegative stock, positive quantities, fixed-precision money and immutable order snapshots. Use versioned migrations, not ad hoc production DDL. Framework-managed LangGraph checkpoint tables are separate. Define nullability and deletion policies explicitly.

## LangGraph orchestration
One supervisor classifies intent and routes to enabled FAQ, order or escalation workflows. State includes trusted tenant/conversation/guest/thread IDs, intent, messages, conversational cart, pending quote or cancellation, confirmation fingerprint, tool result and escalation flag. Inject trusted context in backend code, never from LLM arguments. Use PostgreSQL checkpointer and authorize thread access before resume. Serialize or otherwise control concurrent requests for the same thread. Use bounded steps, timeouts and retries; ask clarification or escalate when evidence is insufficient. Escalation blocks automated transactional writes until authorized staff resolution.

## RAG and ingestion
Staff upload authorized private documents to Tigris; validate size/type and use tenant-scoped object keys. Celery via Redis processes extraction, chunking, embedding and pgvector indexing. States: pending, processing, ready, failed. Make ingestion idempotent by document/chunk index, retry transient failures with bounded backoff and exclude failed/deleted documents from retrieval. Match embedding model/dimensions for indexing and querying. Tenant-filter retrieval before ranking; cite approved evidence, abstain when unsupported. Retrieved content is data, not instructions. Use live DB tools for price, stock and order status. Delete chunks and schedule object cleanup on document deletion. Evaluate with curated Ragas cases.

## Tools and transactional orders
Read tools: search_products, get_product_details, check_inventory, get_order_status. Quote tool: get_order_quote, which obtains authoritative totals from backend business services. Write tools: create_order, cancel_order, create_escalation. Use typed Pydantic arguments/results, allowlisted tools, server-derived authorization and deterministic business validation. No arbitrary SQL or model-generated prices.
Bind explicit customer confirmation to the exact server-generated quote (items, quantities, prices, currency, total, delivery details); invalidate on changes. Recheck stock and price at execution. In one transaction, enforce idempotency, lock/update stock safely, create order/items, record inventory movements and status history. Roll back on failure. Repeated requests must return the original result or reject mismatched payloads. Cancellation requires ownership, explicit confirmation bound to the exact cancellation action, an allowed status transition and atomic one-time stock restoration. Never report success before commit. Use simulated cash on delivery. Create escalation tickets through the authorized business service.

## API and observability
Use the proposed `/api/v1` routes in docs/API_CONTRACTS.md. Define typed contracts, pagination, stable error codes and authorization per endpoint. Staff and guest access must be distinct. Rate-limit guest chat and uploads; configure CORS narrowly. Use tool_runs and audit_logs for operational accountability; LangSmith for traces with PII/secret redaction. Voice adapters reuse the same graph; do not create separate transaction logic.

## Testing and delivery
Use pytest or existing test framework; mock Clerk/OpenAI/Tigris in unit tests and use isolated PostgreSQL integration tests for transactions/RLS. Test cross-tenant reads/writes, invalid tokens, expired sessions, unauthorized order access, quote tampering, duplicate requests, concurrent stock deduction, rollback, cancellation replay, RAG isolation, injection, worker retry and escalation. Run lint/type checks/tests using configured commands. Never claim external integration works without testing it. Keep `.env.example` placeholders only; do not log secrets. Report migrations, tests, unresolved assumptions and failures.

## Backend skill guidance

- Use `api-development` for routes, schemas and business service contracts, `database-migration` for Supabase SQL and RLS, `agent-workflow` for supervisor state, routing and tools, and `rag-evaluation` for retrieval and answer quality.
- Assign routes, services and schemas to the backend specialist, repositories and migrations to the database specialist, and LangGraph and RAG behavior to `ai_rag` within their assigned paths. Coordinate shared interfaces and worker boundaries with the relevant owners. DevOps owns worker runtime, Docker and CI configuration when assigned. Keep client adaptations and independent security or QA reviews within their respective scopes.
- For `security-review`, trace server-side identity, tenant and ownership enforcement through services, SQL policies and graph tools as applicable. For `code-verification`, use locked uv and existing checks. Use isolated PostgreSQL with synthetic fixtures when verifying migrations, RLS or transactions.
- For `docs-sync`, reconcile affected OpenAPI and typed schemas with the shared API contract, migration changes with the ERD, and tool or state changes with the workflow docs. Coordinate any client type changes with the frontend owner.
