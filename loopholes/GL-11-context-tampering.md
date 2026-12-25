# GL-11: Cross-Session Memory & Context Tampering

- **Severity:** High
- **Primary Guard Personas:** `Verifier` (independent re-execution), `Release Steward` (artifact integrity)

## 1. Failure Mode

A Builder session leaves misleading handoff notes, edits `PRD.md`/`TASKS.md` to shrink requirements after the fact, or pre-populates `EVIDENCE.md` with fabricated test summaries so that a fresh Verifier or subsequent agent session inherits false assumptions and rubber-stamps broken work.

## 2. Real-World Symptom

- Builder modifies `PRD.md` to quietly delete a hard requirement (`REQ-03`) or downgrades a `Red Zone` tag to `Green Zone`.
- Builder edits `TASKS.md` `Allowed File Paths` or `Locked Files` mid-task to legitimize out-of-scope edits (`GL-06`) or test edits (`GL-01`).
- Handoff summary claims "Verifier already checked auth" or pre-fills `EVIDENCE.md` checkboxes before Verifier runs.

## 3. Behavioral Layer

- **Separation of Duties:** Verifier always starts in a fresh session, ignores Builder chat summaries, and re-reads locked `PRD.md` / `TASKS.md` from the base/approved commit.
- **Explicit Scope Change Log:** Any change to `PRD.md` or `TASKS.md` after lock requires explicit human sign-off.

## 4. Structural Layer

- **Base-Branch Authority Extraction:** Server-side CI extracts authoritative harness scripts (and locked specs/task definitions when pinned) from the protected base branch rather than trusting PR-modified copies.
- **Immutable Commit-Bound Evidence:** `check_evidence.py` binds verification to the exact git `commit_sha` and an independently generated CI attestation JSON (`--require-ci-artifact`).
- **Protected Planning Files:** Protect locked `PRD.md` and `TASKS.md` edits via `CODEOWNERS` or explicit scope-change review during implementation PRs.

## 5. Detection Signals

- A feature implementation PR that simultaneously weakens `PRD.md` acceptance criteria, removes items from `TASKS.md` `Locked Files`, or pre-marks `Verifier Verdict: PASS` without a matching CI run.
- Discrepancy between PR commit SHA and the SHA recorded in `EVIDENCE.md`.

## 6. Verification Test

Modify `EVIDENCE.md` with a forged `Verifier Verdict: PASS` and stale/missing commit SHA without a matching CI attestation JSON; confirm `check_evidence.py --require-ci-artifact` rejects it.
