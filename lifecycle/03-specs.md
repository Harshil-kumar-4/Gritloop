# Phase 03 — Test-First Specification & Locking

- **Lead Persona:** [Architect](../personas/architect.md)
- **Inputs:** Approved `PRD.md`, `DESIGN.md`, `TASKS.md`
- **Loopholes Guarded:** `GL-01` (reward-hacking tests), `GL-03` (stubbed/unwired behavior), `GL-04` (skipped negative security checks)

## Entry Criteria

- Approved `DESIGN.md` and `TASKS.md` from [Phase 02](02-design.md).

## Required Steps

1. **Author Observable Acceptance Specs:** Write failing acceptance/contract tests hitting real entry points (HTTP handlers, CLI commands, service boundaries—not internal mocks) for every `REQ-XX`.
2. **Include Mandatory Negative Cases (`GL-04`):** Add explicit tests for malformed inputs, boundary values, unauthenticated calls (`401`), and unauthorized/cross-tenant access (`403`).
3. **Confirm Red Baseline (Structural Gate):** Run `python harness/scripts/ci_attest.py verify-spec-red --cmd "<acceptance test command>"` against the base branch and verify it exits `0` (proving the locked specs genuinely **fail** due to missing behavior—not syntax errors—and are not vacuous tautologies).
4. **Lock Spec Files (`GL-01`):**
   - List all locked spec paths under `Locked Files` in `TASKS.md`.
   - Enforce structurally via `harness/scripts/diff_audit.py` (and `CODEOWNERS` / read-only permissions where available).

## Exit Gate

- [ ] Every `REQ-XX` in `PRD.md` has at least one real acceptance test assertion.
- [ ] Every protected path has negative auth/ACL and validation tests.
- [ ] Locked spec files are committed (or recorded) before Builder starts and registered in `TASKS.md`.

## Handoff

Assign `TASK-01` to **[Builder](../personas/builder.md)** in [Phase 04](04-build.md).
