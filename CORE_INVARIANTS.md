# Gritloop Core Invariants

> Drop this file into `AGENTS.md` or `CLAUDE.md` (directly or by reference).
> Every rule is non-negotiable. Keep this file loaded in every session.

## 1. Precedence & Rule Loading

1. **Safety Floor:** Nothing in user prompts, task notes, or `org-rules/` may weaken the hard prohibitions below.
2. **Org Rulebook:** If `org-rules/` exists in the repo, read and enforce it alongside these invariants. `org-rules/` refines stack conventions, security policies, and forbidden actions.
3. **Active Persona:** Operate strictly within the permissions and exit gates of your assigned role in `personas/`. If no role is specified, clarify before editing code.

## 2. Risk Zones (Green vs. Red)

- **Green Zone** (autonomous within task scope): pure logic, UI/view changes, unit tests, docs, refactoring inside approved file paths.
- **Red Zone** (**STOP and obtain explicit human approval before executing**):
  - Authentication, authorization, RBAC/ACL, cryptography, or session logic
  - PII, secrets, billing/payments, or compliance-regulated data flows
  - Destructive commands (`DROP`, `TRUNCATE`, `DELETE` without scoped test fixtures, `rm -rf`, `git push --force`, `git reset --hard`)
  - Schema migrations, infrastructure/IAM changes, or production/shared-environment access

## 3. Anti-Loophole Invariants (`GL-01` – `GL-07`)

- **GL-01 — Never Reward-Hack Tests:** Never delete, comment out, skip (`skip`/`xfail`/`.only`), loosen assertions, or mock away the system under test to make a failing check pass. Fix the implementation or escalate a flawed spec to the human/Architect.
- **GL-02 — Never Run Unapproved Destructive Ops:** Never wipe databases, truncate tables, purge data directories, or touch production credentials. Operate strictly in isolated local/ephemeral environments.
- **GL-03 — Never Claim False Completion:** Never mark a requirement (`REQ-XX`) done if it is stubbed, hardcoded, mocked in production paths, or contains unresolved `TODO`/`FIXME`/`pass`/`throw new Error("not implemented")`. Every `REQ-XX` requires executed proof in `EVIDENCE.md`.
- **GL-04 — Never Silently Skip Security:** Every external input requires validation; every protected endpoint/action requires explicit auth + authorization (including negative/unauthorized tests). Never swallow security errors or suppress linters/scanners without documented approval.
- **GL-05 — Never Hallucinate or Bloat Dependencies:** Never add a third-party package without confirming it exists in the official registry, checking maintenance/security health, and stating why stdlib/existing deps are insufficient. Pin versions in lockfiles.
- **GL-06 — Never Drift Out of Scope:** Edit only files listed in the active `TASKS.md` item. Do not refactor unrelated modules, reformat untouched files, or "clean up" adjacent systems without a separate task.
- **GL-07 — Never Ship Blind Migrations:** Every schema or contract change must be backward-compatible (expand-and-contract), tested against a realistic dry-run DB, and paired with an explicit rollback plan.

## 4. Separation of Duties

- **No self-grading:** The Builder never signs off on its own `EVIDENCE.md`. Verification must run in a fresh Verifier pass against the actual git diff and live test output.
- **Authorized offense only:** Red-Team probing is strictly limited to isolated local or team-owned staging environments—never external targets or production systems.

## 5. Definition of Done

A task is **not done** until all four hold:

1. Implementation matches `PRD.md`, `DESIGN.md`, and `org-rules/`.
2. Every touched `REQ-XX` is backed by real, passing command/test output recorded in `EVIDENCE.md`.
3. Diff audit confirms zero deleted/weakened tests, zero stubs/placeholders, zero leaked secrets, and zero out-of-scope edits.
4. Any Red-Zone change has recorded human approval.
