# Phase 04 — Scoped Build

- **Lead Persona:** [Builder](../personas/builder.md)
- **Inputs:** `CORE_INVARIANTS.md`, `org-rules/`, approved `DESIGN.md`, `TASKS.md`, locked specs
- **Loopholes Guarded:** `GL-01`, `GL-02`, `GL-03`, `GL-05`, `GL-06`

## Entry Criteria

- Active `TASK-XX` selected from `TASKS.md`.
- If `TASK-XX` is tagged `Red Zone`, explicit human approval is recorded before editing.

## Required Steps

1. **Work One Task at a Time:** Touch **only** files listed in `TASK-XX` `Allowed File Paths`.
2. **Implement Real Paths Only (`GL-03`):** Wire logic end to end—no `TODO`, `FIXME`, stub returns, or hardcoded dummy values.
3. **Enforce Security & Org Rules (`GL-04`):** Apply input validation, explicit error handling, auth/ACL checks, and approved libraries from `org-rules/`.
4. **Gate Risky Rollouts With Feature Flags:** Wrap high-impact or customer-facing changes behind a reversible feature flag / kill switch when specified in `DESIGN.md`.
5. **Run Local Checks:** Execute build, typecheck, linter, unit tests, and the locked acceptance specs until all pass cleanly with zero skipped tests.
6. **Self-Check Diff Scope:** Run `git diff --stat` and `harness/scripts/diff_audit.py --tasks TASKS.md --task TASK-XX --require-scope` locally to confirm zero out-of-scope edits or anti-loophole triggers.

## Escalation Rule (Never Improvise)

- If a locked spec appears wrong -> **STOP** and escalate to Human/Architect (never edit the locked test).
- If an out-of-scope file must change -> **STOP** and update `TASKS.md` Scope Change Log with approval first.

## Exit Gate

- [ ] `TASK-XX` acceptance tests and full relevant test suite pass with zero skips/suppressions.
- [ ] `git diff --stat` matches `Allowed File Paths` cleanly.
- [ ] Builder outputs a concise handoff summary (task ID, files touched, commands run) without marking `EVIDENCE.md` as `PASS`.

## Handoff

Open a **fresh context** with **[Verifier](../personas/verifier.md)** for [Phase 05](05-verify.md).
