# EVIDENCE: Multi-Tenant Invoice API (Worked Example)

- **PRD / Design / Tasks:** [`PRD.md`](PRD.md), [`DESIGN.md`](DESIGN.md), [`TASKS.md`](TASKS.md)
- **Branch / Commit SHA:** `feat/invoice-api @ a1b2c3d4e5f6789`
- **Code Tree SHA:** `11b6f9c1889ad858da14ed9456ba2e6d3ba85170b6b5afde033855192a7705f9`
- **Trusted CI Run ID:** `example-run-20261225-01`
- **Verifier Verdict:** `PASS`
- **Red Teamer Verdict:** `PASS`
- **Release Steward Verdict:** `SHIP`

> **Rule (`GL-03`, `GL-12`):** Builder never edits or signs off on this document. Authoritative proof is bound to `Code Tree SHA` (excluding `EVIDENCE.md` and `ci-attestation.json`) and machine-generated CI artifacts.

---

## 1. Requirement-to-Evidence Matrix (`GL-03`)

| PRD ID | Code Path(s) | Verification Command / Test | Observed Result (Fresh Run) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `REQ-01` | `src/invoice_service.py` | `python -m unittest discover -s examples/invoice-api/tests -v` | `test_req01_create_and_fetch_own_invoice ... ok (opaque inv_<hex> ID verified)` | `PASS` |
| `REQ-02` | `src/invoice_service.py` | `python -m unittest discover -s examples/invoice-api/tests -v` | `test_req02_reject_invalid_amount_or_currency ... ok` | `PASS` |
| `REQ-03` | `src/invoice_service.py` | `python -m unittest discover -s examples/invoice-api/tests -v` | `test_req03_fail_closed_unauthenticated_and_cross_tenant_idor ... ok (401/403 verified)` | `PASS` |

## 2. Verifier Diff & Anti-Loophole Audit (`GL-01`–`GL-13`)

- [x] **`GL-01` Test Integrity:** Zero deleted/commented assertions, zero early-return/catch bypasses, zero skips, locked spec `tests/acceptance/test_invoice_api.py` untouched.
- [x] **`GL-02` Safe Execution:** Zero destructive commands, zero prod creds/targets touched.
- [x] **`GL-03` Real Behavior:** Zero `TODO`/`FIXME`/`pass`/stubs/mocked prod paths.
- [x] **`GL-04` Security Baseline:** Fail-closed auth (`401`), tenant IDOR check (`403`), opaque IDs, and input validation (`400`) verified; zero `# noqa` suppressions.
- [x] **`GL-05` Dependencies:** Zero new third-party dependencies added (stdlib only).
- [x] **`GL-06` Scope Discipline:** Diff restricted to `src/invoice_service.py` per `TASKS.md`; Preserved Invariants upheld.
- [x] **`GL-07` Migrations:** No destructive or historical migration edits (`N/A` for stateless reference model).
- [x] **`GL-08` / `GL-09` Instructions & Secrets:** Zero instruction/config poisoning; zero leaked secrets in code, tests, docs, or logs.
- [x] **`GL-10` / `GL-11` Least-Privilege & Context Integrity:** Least-privilege runtime scope preserved; base planning files intact.
- [x] **`GL-12` / `GL-13` Provenance & Supply Chain:** CI attestation matches `Code Tree SHA` (`tests_executed: 3`, `tests_skipped: 0`); third-party CI Actions SHA-pinned.

## 3. Red Teamer Self-Attack Summary (`GL-04`)

- **Isolated Target Tested:** Local disposable Python unit/acceptance harness (synthetic tokens `tok_tenant_a`, `tok_tenant_b`)
- **Black-Box Probes:** Missing token (`401`), invalid token (`401`), negative/zero/boolean amounts (`400`), invalid currency (`400`) -> all failed closed.
- **Grey-Box Probes:** Cross-tenant IDOR (`tok_tenant_b` requesting `tok_tenant_a`'s invoice) -> `403 forbidden`; opaque `secrets.token_hex(8)` IDs prevent sequential tenant enumeration.
- **Static / Supply Chain:** Gitleaks clean, stdlib only (0 CVEs).
- **Open Findings:** None

## 4. Release & Operations Check (`GL-07`, `GL-12`, `GL-13`)

- [x] **Migrations & Schema Compatibility:** Additive contract only; zero schema changes.
- [x] **Backup & Restore / RPO-RTO:** Stateless reference model; production DB targets `RPO <= 5m / RTO <= 15m` documented.
- [x] **Progressive Rollout & Kill Switch:** `INVOICE_API_ENABLED` kill switch documented in `DESIGN.md`.
- [x] **Config, Secrets & SBOM/Provenance:** Zero hardcoded secrets; CI attestation recorded.
- [x] **Observability, SLO Alerts & Incident Runbook:** SLO (`99.95%`, `p95 < 100ms`) and rollback path documented.
- [x] **Red-Zone Human Sign-Off:** `Platform Billing Lead / 2026-12-25 / REQ-03 Auth & Cross-Tenant Isolation`

## 5. Sign-Off Log

- **Verifier:** `verifier-session-01` — `PASS` — `2026-12-25`
- **Red Teamer:** `red-teamer-session-01` — `PASS` — `2026-12-25`
- **Release Steward:** `release-steward-session-01` — `SHIP` — `2026-12-25`
