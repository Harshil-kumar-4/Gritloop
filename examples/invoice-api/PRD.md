# PRD: Multi-Tenant Invoice API (Worked Example)

- **Owner:** `Platform Billing Lead`
- **Status:** `Locked`
- **Overall Risk Tier:** `Red Zone`
- **Target Release:** `v1.0.0`

---

## 1. Problem Statement

Tenants need a deterministic API to create and retrieve billing invoices while strictly isolating financial records between tenants. Every write must validate positive currency amounts and every read/write must fail closed on missing authentication or cross-tenant access.

## 2. Non-Goals (Explicitly Out of Scope)

List what this change will NOT do to prevent scope drift (`GL-06`):

- [x] Not doing: Payment gateway charging or PDF rendering
- [x] Not doing: Bulk CSV import or multi-currency FX conversion

## 3. Actors & Trust Levels

| Actor | Authentication / Role | Allowed Actions | Explicitly Denied |
| :--- | :--- | :--- | :--- |
| `Tenant Member` | Authenticated (`tenant_id` bound token) | Create and read own tenant's invoices | Read or create invoices for any other tenant |
| `Unauthenticated` | None | None | All invoice operations (`401`) |

## 4. Requirements & Acceptance Criteria

Every requirement gets a stable `REQ-XX` ID traced through `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md`.

| ID | Requirement | Risk Zone | Verifiable Acceptance Criterion (Observable Proof) |
| :--- | :--- | :--- | :--- |
| `REQ-01` | Create invoice for authenticated tenant | `Green` | Valid positive `amount_cents` + `currency` returns `201` with created invoice record |
| `REQ-02` | Reject malformed or non-positive amounts | `Green` | `amount_cents <= 0` or unsupported currency returns `400` and persists zero records |
| `REQ-03` | Fail-closed auth & cross-tenant isolation (IDOR) | `Red` | Missing/invalid token returns `401`; Tenant A requesting Tenant B's invoice returns `403` |

## 5. Edge Cases, Reliability & Constraints

- **SLOs & Error Budget:** `99.95% availability, p95 latency < 100ms`
- **RPO / RTO Targets (if stateful):** `RPO <= 5 min, RTO <= 15 min`
- **Failure behavior:** Fail closed on missing auth/tenant claim; reject negative or zero totals.
- **Compliance / PII constraints:** Never log full bearer tokens or customer payment identifiers.

## 6. Human Sign-Off (Required Before Architect -> Builder)

- **PRD Approved By:** `Platform Billing Lead / 2026-12-25`
- **Red-Zone Items Approved:** `REQ-03 (Auth & Cross-Tenant Isolation)`
