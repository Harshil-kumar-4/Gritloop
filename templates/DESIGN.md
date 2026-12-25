# DESIGN: [Feature / System Name]

- **PRD Reference:** `[Link to PRD.md]`
- **Author Persona:** `Architect`
- **Status:** `Draft | Approved`
- **Org Rulebook Checked:** `[Yes (org-rules/) | N/A]`

---

## 1. Architecture Summary

Brief description (or small ASCII/Mermaid diagram) of components, data flow, and boundaries.

```text
[Client] -> [API / Validator] -> [Domain Service] -> [DB / External Dep]
```

## 2. Requirement Mapping

| PRD ID | Component / Module | Implementation Approach |
| :--- | :--- | :--- |
| `REQ-01` | `[path/to/module]` | `[Concise technical mechanism]` |
| `REQ-02` | `[path/to/module]` | `[Validation & error path]` |
| `REQ-03` | `[path/to/auth]` | `[Policy check + negative tests]` |

## 2b. Preserved Invariants & Regression Contracts (Must Not Break)

Explicitly name existing behaviors, callers, and architectural boundaries that must remain stable:

- **Existing Callers / Contracts:** `[e.g., OpenAPI/GraphQL/CLI schema stays additive; existing endpoints keep exact status/error shapes]`
- **Performance / Resource Budgets:** `[e.g., no new N+1 queries; p95 latency and connection-pool ceilings unchanged]`
- **Module Boundaries:** `[e.g., domain services do not import HTTP controllers or bypass central auth middleware]`
- **Characterization / Regression Tests:** `[Exact existing suites that prove zero cross-component regressions]`

## 3. Data Model & Migrations (`GL-07`)

- **Schema changes:** `[Tables/columns/indexes added or modified; or "None"]`
- **Compatibility strategy:** `[Expand-and-contract steps; backward compatibility with running version]`
- **Rollback plan:** `[Exact reversible steps + data safety note]`

## 4. Interface & API Contracts

- **Endpoints / CLI / Events:** `[Method, path/command, request schema, response schema, status/exit codes]`
- **Contract Compatibility:** `[OpenAPI / GraphQL / Protobuf diff or consumer-driven contract check; zero unversioned breaking changes]`
- **Idempotency, Timeouts & Feature Flags:** `[Timeout budgets, retry rules, idempotency keys, kill-switch flag for high-risk rollout]`

## 5. Trust Boundaries, IAM & Threat Model (`GL-04`, `GL-10`)

| Entry Point | Untrusted Input | Threat | Control (Behavioral + Structural) |
| :--- | :--- | :--- | :--- |
| `[e.g., POST /items]` | `[JSON body, ID param]` | `[IDOR, injection, oversized payload]` | `[Schema validation, owner check, size limit, negative test]` |

- **Least-Privilege Identity / IaC Policy (`GL-10`):** `[Exact IAM/DB role permissions required; zero wildcard '*' grants]`

## 6. Dependencies & Org-Rule Check (`GL-05`)

- **New dependencies proposed:** `[None | package@version — registry verified, license, why stdlib/existing insufficient]`
- **Org-rule compliance:** `[Confirm alignment with coding-standards, security-policy, architecture-rules, forbidden-actions]`

## 7. Locked Test Specification Plan (`GL-01`)

List test files to create and lock before Builder starts:

- `[tests/acceptance/feature.spec.*]` — covers `REQ-01`, `REQ-02`, `REQ-03` (including negative auth/validation cases)

## 8. Open Questions & Human Approval

- **Unresolved decisions:** `[None | List questions blocking build]`
- **Approved By:** `[Name / Date]`
