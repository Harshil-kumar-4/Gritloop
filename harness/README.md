# Gritloop Harness — The Structural Layer

Prose rules alone are easy for an agent to rationalize around. The files in `harness/` enforce Gritloop invariants **mechanically**—locally and in CI—with zero external runtime dependencies (Python 3.10+ stdlib only).

## Components

| Path | Purpose | Loopholes Enforced |
| :--- | :--- | :--- |
| [`scripts/diff_audit.py`](scripts/diff_audit.py) | Audits git diffs for locked-file edits, deleted/skipped tests, stubs, unsafe patterns, unapproved deps, scope drift, and destructive migrations | `GL-01`, `GL-02`, `GL-03`, `GL-04`, `GL-05`, `GL-06`, `GL-07` |
| [`scripts/check_evidence.py`](scripts/check_evidence.py) | Verifies every `REQ-XX` in `PRD.md` has real `PASS` proof and checked audit gates in `EVIDENCE.md` | `GL-03` |
| [`ci/gritloop-gate.yml`](ci/gritloop-gate.yml) | Drop-in GitHub Actions workflow running `diff_audit.py`, `check_evidence.py`, and secret scanning on every PR | `GL-01`–`GL-07` |
| [`agent-configs/AGENTS.md.template`](agent-configs/AGENTS.md.template) | Ready-to-copy `AGENTS.md` / `CLAUDE.md` bootstrap file | Behavioral + Structural wiring |
| [`tests/test_harness.py`](tests/test_harness.py) | Self-test suite verifying that the harness catches simulated `GL-01`–`GL-07` cheats and passes clean diffs | Harness verification |

## Quick Usage

### 1. Run Diff Audit Locally (Against `main`)
```bash
python harness/scripts/diff_audit.py --base main --tasks TASKS.md
```
Optional flags:
- `--task TASK-01` — Restrict allowed file paths strictly to `TASK-01` in `TASKS.md`.
- `--locked-path "tests/acceptance/*"` — Add extra read-only glob locks (repeatable).
- `--allowed-path "src/feature/*"` — Add explicit allowed file globs (repeatable).
- `--allow-deps` — Permit dependency manifest changes when pre-approved in `DESIGN.md`.
- `--json` — Emit machine-readable JSON findings for CI annotations.

### 2. Verify PRD -> Evidence Traceability
```bash
python harness/scripts/check_evidence.py --prd PRD.md --evidence EVIDENCE.md
```

### 3. Run Harness Self-Tests
```bash
python -m unittest discover -s harness/tests -v
```

## Exit Codes
- `0` — Clean pass (zero blocking findings).
- `1` — One or more Gritloop loophole violations detected (blocks merge/CI).
- `2` — Usage or input error (missing file, invalid git ref).
