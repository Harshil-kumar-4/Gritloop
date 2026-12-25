# Org Architecture Rules

> Copy to `org-rules/architecture-rules.md` and replace `[REPLACE]` placeholders. Loaded by Architect, Builder, and Release Steward.

## 1. Approved Infrastructure & Data Stores

- **Cloud / Runtime:** `[REPLACE: e.g., AWS ECS / Cloud Run / Kubernetes — IaC via Terraform only]`
- **Primary Database:** `[REPLACE: e.g., PostgreSQL 16; no unapproved NoSQL/cache stores]`
- **Async / Queues:** `[REPLACE: e.g., SQS / Kafka / BullMQ with idempotent consumers and DLQ]`

## 2. API & Contract Standards

- **Versioning:** `[REPLACE: e.g., /api/v1/...; breaking changes require a new version and deprecation window]`
- **Error Envelope:** `[REPLACE: e.g., RFC 7807 Problem Details JSON with correlation_id]`
- **Idempotency & Timeouts:** All outbound network calls must set explicit timeouts, bounded retries, and idempotency keys for state-changing operations.

## 3. Database & Migration Rules (`GL-07`)

- Follow **expand-and-contract** for all schema changes (additive first; drop deprecated columns in a later release).
- Every migration must include a dry-run test against realistic schema/data and a documented rollback procedure.
- No long-running table locks on high-traffic tables without explicit human sign-off.

## 4. Observability & Operations

- **Structured Logging:** `[REPLACE: e.g., JSON logs with request_id, service, level, latency_ms — zero PII]`
- **Metrics & Health:** Expose `[REPLACE: e.g., /healthz, /readyz]` and instrument error rate, p95 latency, and saturation for every new critical path.

## 5. Structural Enforcement Hooks

- **Contract / Schema Check:** `[REPLACE: e.g., OpenAPI diff / Prisma or Alembic dry-run migration check in CI]`
- **IaC Check:** `[REPLACE: e.g., terraform plan + checkov/tfsec in CI]`
