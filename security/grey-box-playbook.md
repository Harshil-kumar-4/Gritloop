# Security Playbook: Authorized Grey-Box Self-Hacking

> Run in [Phase 06](../lifecycle/06-security.md) (Pass 2) by **[Red Teamer](../personas/red-teamer.md)** against an **isolated local or approved staging target**, armed with `DESIGN.md`, route tables, schemas, and `org-rules/security-policy.md`.

## Objective

Use architectural knowledge to strike directly at high-impact vulnerabilities that black-box fuzzing often misses: authorization gaps, cross-tenant leaks, injection paths, and business-logic flaws.

## Pre-Flight Setup

- Two isolated low-privilege accounts in different tenants/owners (`User A` in `Tenant 1`, `User B` in `Tenant 2`) plus one `Admin` account.
- List of all routes, background jobs, file/URL handlers, and state transitions from `DESIGN.md`.

## Targeted Attack Checklist

### 1. IDOR & Cross-Tenant Isolation (BOLA / BFLA)

- **Horizontal (IDOR):** Authenticate as `User A` and request/update/delete `User B`'s resource IDs across every single `GET`/`PUT`/`PATCH`/`DELETE` endpoint, bulk endpoint, export job, and nested child ID.
- **Vertical (Privilege Escalation):** Authenticate as `User A` and invoke every admin/internal/staff route, GraphQL mutation, or RPC method directly.
- **Mass Assignment / Hidden Fields:** Submit internal fields (`tenant_id`, `owner_id`, `role`, `status`, `price`, `verified`) in create/update payloads and verify server ignores or rejects them.

### 2. Injection & Trust-Boundary Escapes

- **SQL / NoSQL Injection:** Target dynamic filters, `ORDER BY` / sort columns, search terms, and JSONB operators with quote/operator payloads; inspect query construction for parameterization.
- **Command / Path Traversal:** Target any file upload, download, export, PDF/image processor, or subprocess call with `../../etc/passwd`, absolute paths, shell metacharacters (`; | $()`), and polyglot filenames.
- **SSRF:** Target any URL fetcher, webhook register, avatar/import URL, or callback with `http://127.0.0.1`, `http://169.254.169.254/latest/meta-data/`, IPv6 loopback `[::1]`, and HTTP redirects to internal IPs.
- **XSS / Template Injection:** Submit HTML/JS/template payloads into every stored or reflected field rendered in UI, emails, or reports.

### 3. Business Logic, State Machine & Concurrency Abuse

- **State Skipping:** Jump directly from initial state to final state (e.g., `draft -> completed` without payment/approval step).
- **Replay & Double-Spend (Race Condition):** Fire concurrent parallel requests (e.g., 10 simultaneous calls) against coupon redemption, balance withdrawal, quota limits, or one-time tokens to verify atomic locking / idempotency.
- **Numeric / Boundary Abuse:** Negative quantities, zero-price overrides, rounding edge cases, expired/reused invite or reset tokens.

### 4. Secrets, Crypto & Logging Review

- Inspect isolated test logs generated during probes to confirm zero PII, passwords, session tokens, or API keys were printed (`org-rules/security-policy.md`).

## Evidence Format (Log in `EVIDENCE.md`)

Record every reproducible vulnerability with: `ID`, `Severity`, `Endpoint/Path`, `Exact Repro Command`, `Observed Impact`, and `Recommended Control + Locked Negative Test`.
