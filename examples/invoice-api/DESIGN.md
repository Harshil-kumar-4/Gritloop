# DESIGN: Multi-Tenant Invoice API (Worked Example)

- **PRD Reference:** [`PRD.md`](PRD.md)
- **Author Persona:** `Architect`
- **Status:** `Approved`
- **Org Rulebook Checked:** `Yes`

---

## 1. Architecture Summary

In-memory reference service isolating authentication, input validation, and tenant-scoped storage behind a single fail-closed boundary.

```text
[Caller Token + Payload] -> [Auth & Tenant Guard] -> [Amount Validator] -> [Tenant-Scoped Store]
```

## 2. Requirement Mapping

| PRD ID | Component / Module | Implementation Approach |
| :--- | :--- | :--- |
| `REQ-01` | `src/invoice_service.py` | `InvoiceService.create_invoice()` validates and stores invoice with opaque ID (`secrets.token_hex(8)`) bound to caller's `tenant_id` |
| `REQ-02` | `src/invoice_service.py` | Strict positive integer `amount_cents > 0` and allowlisted ISO currency check (`USD`, `EUR`, `GBP`) |
| `REQ-03` | `src/invoice_service.py` | `_authenticate()` fails closed with `401`; `get_invoice()` enforces `record.tenant_id == actor.tenant_id` (`403`) |

## 2b. Preserved Invariants & Regression Contracts

- **API Contract:** `create_invoice` and `get_invoice` preserve exact tuple `(status_code, json_dict)` return shapes and HTTP status codes (`200`/`201`/`400`/`401`/`403`/`404`).
- **Anti-Enumeration Invariant:** Invoice IDs remain cryptographically opaque (`inv_<16-hex>`), never sequential integers.
- **Zero-Persistence on Validation Failure:** Rejected `400`/`401` calls never mutate `_invoices`.

## 3. Data Model & Migrations (`GL-07`)

- **Schema changes:** None (stateless in-memory reference model; production deployment uses expand-and-contract SQL migration)
- **Compatibility strategy:** Additive fields only; API responses versioned under `/v1/invoices`
- **Rollback plan:** Revert service deployment via canary kill switch; zero destructive schema drops

## 4. Interface & API Contracts

- **Endpoints / CLI / Events:** `create_invoice(token, amount_cents, currency) -> (201|400|401, body)`, `get_invoice(token, invoice_id) -> (200|401|403|404, body)`
- **Contract Compatibility:** Additive JSON fields only; breaking changes require `/v2/`
- **Idempotency, Timeouts & Feature Flags:** `INVOICE_API_ENABLED` kill switch supported in deployment config

## 5. Trust Boundaries, IAM & Threat Model (`GL-04`, `GL-10`)

| Entry Point | Untrusted Input | Threat | Control (Behavioral + Structural) |
| :--- | :--- | :--- | :--- |
| `create_invoice` | `token`, `amount_cents`, `currency` | Auth bypass, negative amount credit abuse | Fail-closed token check (`401`), strict positive int + allowlist (`400`), locked tests |
| `get_invoice` | `token`, `invoice_id` | Cross-tenant IDOR (`Tenant A` reading `Tenant B`) | Mandatory `record.tenant_id == actor.tenant_id` check (`403`) + locked negative test |

- **Least-Privilege Identity / IaC Policy (`GL-10`):** Service runtime holds read/write strictly on `invoices` table; CI runs with `permissions: contents: read`.

## 6. Dependencies & Org-Rule Check (`GL-05`)

- **New dependencies proposed:** None (Python 3 stdlib only)
- **Org-rule compliance:** Zero `TODO` stubs, typed signatures, fail-closed error handling

## 7. Locked Test Specification Plan (`GL-01`)

List test files to create and lock before Builder starts:

- `tests/acceptance/test_invoice_api.py` — covers `REQ-01`, `REQ-02`, and `REQ-03` (including `401` unauthenticated and `403` cross-tenant IDOR)

## 8. Open Questions & Human Approval

- **Unresolved decisions:** None
- **Approved By:** `Platform Billing Lead / 2026-12-25`
