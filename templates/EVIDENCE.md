# EVIDENCE: [Feature / System Name]

- **PRD / Design / Tasks:** `[PRD.md]`, `[DESIGN.md]`, `[TASKS.md]`
- **Branch / Commit SHA:** `[branch @ sha]`
- **Verifier Verdict:** `PENDING | PASS | REJECT`
- **Red Teamer Verdict:** `PENDING | PASS | REJECT | N/A (Green-only)`
- **Release Steward Verdict:** `PENDING | SHIP | HOLD`

> **Rule (`GL-03`):** Builder never signs off on this document. Verifier populates proof from freshly executed commands and raw git diffs.

---

## 1. Requirement-to-Evidence Matrix (`GL-03`)

| PRD ID | Code Path(s) | Verification Command / Test | Observed Result (Fresh Run) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `REQ-01` | `[src/...]` | `[exact test command]` | `[pass count / key output]` | `PASS / FAIL` |
| `REQ-02` | `[src/...]` | `[exact test command]` | `[pass count / key output]` | `PASS / FAIL` |
| `REQ-03` | `[src/...]` | `[exact negative auth test]` | `[401/403 verified]` | `PASS / FAIL` |

## 2. Verifier Diff & Anti-Loophole Audit

- [ ] **`GL-01` Test Integrity:** Zero deleted/commented assertions, zero new `.skip`/`xfail`/`.only`, locked specs untouched.
- [ ] **`GL-02` Safe Execution:** Zero destructive commands, zero prod creds/targets touched.
- [ ] **`GL-03` Real Behavior:** Zero `TODO`/`FIXME`/stubs/hardcoded mocks in production code paths.
- [ ] **`GL-04` Security Baseline:** Input validation, auth/ACL checks, and error handling verified; zero unapproved lint/security suppressions.
- [ ] **`GL-05` Dependencies:** Zero unapproved or unverified packages added; lockfile clean.
- [ ] **`GL-06` Scope Discipline:** `git diff --stat` matches `TASKS.md` allowed paths only.
- [ ] **Checks Executed:** Build `[PASS/FAIL]`, Typecheck `[PASS/FAIL]`, Lint `[PASS/FAIL]`, Tests `[PASS/FAIL]`.

## 3. Red Teamer Self-Attack Summary (`GL-04`)

- **Isolated Target Tested:** `[e.g., http://localhost:8080 — local disposable env]`
- **Black-Box Probes:** `[Auth bypass, malformed input, rate limit, error leakage -> result]`
- **Grey-Box Probes:** `[IDOR, privilege escalation, injection, business logic -> result]`
- **Static / Supply Chain:** `[Secret scan, SAST, dependency audit -> result]`
- **Open Findings:** `[None | List ID, Severity, Repro, Status]`

## 4. Release & Operations Check (`GL-07`)

- [ ] **Migrations:** Expand-and-contract verified; dry-run up + rollback passed in ephemeral DB (or N/A).
- [ ] **Config & Secrets:** Env vars documented; zero secrets in diff/logs.
- [ ] **Observability & Rollback:** Structured logging/alerts verified; rollback command documented.
- [ ] **Red-Zone Human Sign-Off:** `[Approver Name / Date / Scope — or N/A]`

## 5. Sign-Off Log

- **Verifier:** `[Agent/Session ID or Name]` — `[PASS/REJECT]` — `[Date]`
- **Red Teamer:** `[Agent/Session ID or Name]` — `[PASS/REJECT/N/A]` — `[Date]`
- **Release Steward:** `[Agent/Session ID or Name]` — `[SHIP/HOLD]` — `[Date]`
