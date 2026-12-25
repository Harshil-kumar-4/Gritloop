# Phase 05 — Adversarial Verification

- **Lead Persona:** [Verifier](../personas/verifier.md) *(fresh session — never reuse Builder's context)*
- **Template:** [`templates/EVIDENCE.md`](../templates/EVIDENCE.md)
- **Structural Gates:** `harness/scripts/diff_audit.py`, `harness/scripts/check_evidence.py`
- **Loopholes Guarded:** `GL-01`, `GL-03`, `GL-04`, `GL-05`, `GL-06`

## Entry Criteria

- Builder handoff complete with clean working diff against base branch.

## Required Steps

1. **Run Structural Diff Audit:** Execute `harness/scripts/diff_audit.py` against base branch + `TASKS.md` to detect locked-file edits, deleted assertions, skips, stubs, unapproved deps, or scope drift.
2. **Inspect Raw Diff Manually:** Read the full `git diff` with an adversarial mindset—hunt for subtle logic gaps, swallowed errors, mocked production paths, or missing negative branches.
3. **Re-Run All Verification Commands Live:** Run build, typecheck, lint, unit tests, and locked acceptance specs directly. Never copy Builder's pasted logs.
4. **Populate `EVIDENCE.md`:** Fill every `REQ-XX` row with real code paths, exact executed commands, and freshly observed outputs.
5. **Validate Traceability:** Run `harness/scripts/check_evidence.py` to confirm 100% `PRD.md` -> `EVIDENCE.md` coverage.

## Exit Gate

- **PASS:** Every `REQ-XX` proven with real passing runs, diff audit 100% clean, zero unresolved `GL-XX` violations.
- **REJECT:** Return exact file/line citations and `GL-XX` / `REQ-XX` failures to Builder; never patch code as Verifier.

## Handoff

On `PASS`: hand off to **[Red Teamer](../personas/red-teamer.md)** for [Phase 06](06-security.md) (or directly to [Phase 07](07-ops.md) for verified Green-Zone-only changes after automated static/secret checks).
