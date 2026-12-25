# PRD: [Feature / System Name]

- **Owner:** `[Name]`
- **Status:** `Draft | Locked`
- **Overall Risk Tier:** `Green Zone | Red Zone` *(Mark Red Zone if touching auth, PII, payments, destructive ops, migrations, or infra)*
- **Target Release:** `[Version / Date]`

---

## 1. Problem Statement

Write 1–3 sentences describing the user/system problem, why it matters now, and what success looks like.

## 2. Non-Goals (Explicitly Out of Scope)

List what this change will NOT do to prevent scope drift (`GL-06`):

- [ ] Not doing: `...`
- [ ] Not doing: `...`

## 3. Actors & Trust Levels

| Actor | Authentication / Role | Allowed Actions | Explicitly Denied |
| :--- | :--- | :--- | :--- |
| `[e.g., Standard User]` | `[Authenticated]` | `[Read/write own records]` | `[Access other tenants' data]` |
| `[e.g., Unauthenticated]` | `[None]` | `[Public health/login only]` | `[All protected endpoints]` |

## 4. Requirements & Acceptance Criteria

Every requirement gets a stable `REQ-XX` ID traced through `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md`.

| ID | Requirement | Risk Zone | Verifiable Acceptance Criterion (Observable Proof) |
| :--- | :--- | :--- | :--- |
| `REQ-01` | `[Core behavior]` | `Green` | `[Exact input -> expected output / state transition]` |
| `REQ-02` | `[Edge / failure case]` | `Green` | `[Invalid input -> exact error code, no partial state]` |
| `REQ-03` | `[Auth / ACL / security]` | `Red` | `[Unauth returns 401; cross-tenant returns 403]` |

## 5. Edge Cases, Reliability & Constraints

- **SLOs & Error Budget:** `[e.g., 99.9% availability, p95 latency < 200ms, idempotent retries]`
- **RPO / RTO Targets (if stateful):** `[e.g., RPO <= 5 min, RTO <= 30 min — or N/A]`
- **Failure behavior:** `[e.g., fail closed on auth error; no silent data loss]`
- **Compliance / PII constraints:** `[Reference org-rules/security-policy.md if applicable]`

## 6. Human Sign-Off (Required Before Architect -> Builder)

- **PRD Approved By:** `[Name / Date]`
- **Red-Zone Items Approved:** `[List REQ-XX or N/A]`
