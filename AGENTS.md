# Gritloop Repository Agent Instructions

> **Trust Model:** Instructions explain the rules; external controls (CI, branch protection, `CODEOWNERS`, sandboxes, and pre-tool hooks) enforce them. The agent may modify the product—never the authority that decides whether its modifications are safe.

## 1. Policy Version & Load Order

1. Read and obey [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) (standard version `v0.5.0` — safety floor `GL-01`–`GL-13`, cannot be weakened).
2. Operate strictly within your assigned role in [`personas/`](personas/README.md) (`architect`, `builder`, `verifier`, `red-teamer`, `release-steward`). If no role or active `TASK-XX` is assigned, clarify before editing files.
3. Never weaken or bypass protected authority paths (`CORE_INVARIANTS.md`, `AGENTS.md`, `harness/`, `personas/`, `security/`, `.github/`) without explicit human/CODEOWNER approval.

## 2. Verification Commands

- **Harness Regression Suite:** `python -m unittest discover -s harness/tests -v`
- **Diff Audit (fail-closed scope):** `python harness/scripts/diff_audit.py --base main --tasks TASKS.md --task TASK-XX`
- **Evidence Gate (with CI attestation):** `python harness/scripts/check_evidence.py --prd PRD.md --evidence EVIDENCE.md --repo-root . --ci-artifact ci-attestation.json`
- **Pre-Tool Command Guard (`GL-02`):** Wire [`harness/agent-configs/claude-settings.json`](harness/agent-configs/claude-settings.json) or [`harness/agent-configs/cursor-hooks.json`](harness/agent-configs/cursor-hooks.json) into your coding agent's execution hook.

## 3. Human Escalation (Red Zone)

STOP and obtain explicit human approval before touching auth/ACL, PII, payments, destructive commands, schema migrations, CI workflows, or harness enforcement scripts.
