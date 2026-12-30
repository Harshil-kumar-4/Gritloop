# Gritloop Repository Agent Instructions

> **Trust Model:** Instructions explain the rules; external controls (isolated sandboxes, read-only mounts, split-VM CI, branch protection, `CODEOWNERS`, and multi-tool PreToolUse hooks) enforce them. The agent may modify the product—never the authority that decides whether its modifications are safe.

## 1. Policy Version & Load Order

1. Read and obey [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) (standard version `v0.6.0` — safety floor `GL-01`–`GL-13`, cannot be weakened).
2. Operate strictly within your assigned role in [`personas/`](personas/README.md) (`architect`, `builder`, `verifier`, `red-teamer`, `release-steward`). If no role or active `TASK-XX` is assigned, clarify before editing files.
3. Never weaken or bypass protected authority paths (`CORE_INVARIANTS.md`, `AGENTS.md`, `PRD.md`, `TASKS.md`, `harness/`, `personas/`, `security/`, `.github/`, `.claude/`, `.cursor/`, `org-rules/`) without explicit human/CODEOWNER approval.

## 2. Verification Commands

- **Harness Regression Suite:** `python -m unittest discover -s harness/tests -v`
- **Unified CLI:** `python -m harness.cli --help` (or `gritloop --help` after `pip install -e .`)
- **Diff Audit (fail-closed scope):** `python harness/scripts/diff_audit.py --base main --tasks TASKS.md --task TASK-XX --require-scope`
- **Evidence Gate (Code-Tree SHA + CI attestation):** `python harness/scripts/check_evidence.py --prd PRD.md --evidence EVIDENCE.md --repo-root . --expected-code-tree-sha <SHA> --ci-artifact ci-attestation.json --require-ci-artifact`
- **Multi-Tool PreToolUse Guard (`GL-01`/`GL-02`/`GL-08`/`GL-09`):** Wire [`harness/agent-configs/claude-settings.json`](harness/agent-configs/claude-settings.json) (`Bash|Read|Grep|Glob|Write|Edit|MultiEdit` via `gritloop guard --stdin`) or [`harness/agent-configs/cursor-hooks.json`](harness/agent-configs/cursor-hooks.json) (`--format cursor`).

## 3. Human Escalation (Tier 2 / Red Zone)

STOP and obtain explicit human approval before touching auth/ACL, PII, payments, destructive commands, schema migrations, CI workflows, scanner ignores, or harness enforcement scripts.
