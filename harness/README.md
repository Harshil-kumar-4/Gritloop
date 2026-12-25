# Gritloop Harness — The Structural Layer

Prose rules alone are easy for an agent to rationalize around. The files in `harness/` enforce Gritloop invariants **mechanically**—locally and in server-side CI—with zero external runtime dependencies (Python 3.10+ stdlib only).

> **Honest Security Boundary:** Pattern scanners and local hooks are defense-in-depth, **not** standalone security boundaries. Always combine them with an external trust anchor: GitHub Branch Protection, `.github/CODEOWNERS`, server-side CI extracting scripts from the protected base branch, and isolated least-privilege sandboxes with zero production credentials.

## Components

| Path | Purpose | Loopholes Enforced |
| :--- | :--- | :--- |
| [`scripts/diff_audit.py`](scripts/diff_audit.py) | Fail-closed diff auditor catching test renames/deletions, assertion weakening, harness/instruction tampering, stubs, inline secrets, unapproved manifests/lockfiles, scope drift, historical migration edits, NHI/IAM overscope, and unpinned third-party Actions | `GL-01`–`GL-08`, `GL-10`, `GL-13` |
| [`scripts/check_evidence.py`](scripts/check_evidence.py) | Verifies `REQ-XX` coverage, real file existence, all 7 mandatory audit items, Red-Zone sign-offs, commit SHA binding, and trusted CI attestation JSON | `GL-03`, `GL-04`, `GL-07`, `GL-11`, `GL-12` |
| [`scripts/command_guard.py`](scripts/command_guard.py) | Fail-closed pre-command hook blocking destructive DB, FS (`rm -rf`), git, Kubernetes, Docker, cloud, SDK, credential-read/exfiltration, and obfuscated commands | `GL-02`, `GL-09`, `GL-13` |
| [`scripts/gritloop_init.py`](scripts/gritloop_init.py) | One-command bootstrap CLI scaffolding Gritloop, org-rules, CI gate, CODEOWNERS, and hook adapters into any target repository | Adoption & DX |
| [`agent-configs/claude-settings.json`](agent-configs/claude-settings.json) | Ready-to-drop Claude Code `PreToolUse` adapter wiring `command_guard.py --stdin` into `Bash` | `GL-02` |
| [`agent-configs/cursor-hooks.json`](agent-configs/cursor-hooks.json) | Ready-to-drop Cursor `beforeShellExecution` hook adapter wiring `command_guard.py --stdin` | `GL-02` |
| [`agent-configs/AGENTS.md.template`](agent-configs/AGENTS.md.template) | Ready-to-copy `AGENTS.md` / `CLAUDE.md` bootstrap file | Behavioral + Structural wiring |
| [`hooks/pre-commit.sh`](hooks/pre-commit.sh) | Fail-closed local git pre-commit hook running `diff_audit.py --staged` | `GL-01`–`GL-07` |
| [`ci/gritloop-gate.yml`](ci/gritloop-gate.yml) | Drop-in GitHub Actions PR gate (extracts trusted scripts from base branch, enforces fail-closed scope & CI-attested evidence, plus Gitleaks, Semgrep SAST, and OSV-Scanner SCA) | `GL-01`–`GL-07` |
| [`tests/test_harness.py`](tests/test_harness.py) | Adversarial regression suite proving confirmed bypasses are caught | Harness verification |

## Quick Usage

### 0. Bootstrap Any Repository in One Command

```bash
python harness/scripts/gritloop_init.py --target /path/to/repo --agent all --install-hooks
```

### 1. Run Fail-Closed Diff Audit Against Active Task

```bash
python harness/scripts/diff_audit.py --base main --tasks TASKS.md --task TASK-01 --require-scope
```

Optional flags:

- `--task TASK-01,TASK-02` — Explicitly authorize multiple tasks on a multi-task PR (missing/unknown/empty tasks fail closed).
- `--locked-path "tests/acceptance/*"` — Add extra read-only glob locks (checked on both source and destination paths across renames/deletions).
- `--allow-deps` — Permit pre-approved dependency manifest/lockfile edits (unpinned `*`/`latest` still fails).
- `--allow-harness-edits` — Human/CODEOWNER-only flag to permit edits to protected harness, policy, instruction, and CI paths.
- `--json` — Emit machine-readable JSON findings.

### 2. Verify PRD -> Evidence Against Trusted CI Attestation

```bash
python harness/scripts/check_evidence.py \
  --prd PRD.md \
  --evidence EVIDENCE.md \
  --repo-root . \
  --expected-sha "$(git rev-parse HEAD)" \
  --ci-artifact ci-attestation.json \
  --require-ci-artifact
```

### 3. Wire Pre-Tool Command Guard (`GL-02`)

Copy [`agent-configs/claude-settings.json`](agent-configs/claude-settings.json) into `.claude/settings.json` or [`agent-configs/cursor-hooks.json`](agent-configs/cursor-hooks.json) into `.cursor/hooks.json`, or test directly:

```bash
python harness/scripts/command_guard.py --cmd "git status"
echo '{"tool_input":{"command":"rm -rf /"}}' | python harness/scripts/command_guard.py --stdin
```

Returns `0` when allowed, `2` when blocked (including malformed or missing-command hook JSON — fail closed).

### 4. Install Fail-Closed Local Pre-Commit Hook

```bash
cp harness/hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
GRITLOOP_TASK=TASK-01 git commit -m "feat: implement TASK-01"
```

### 5. Run Adversarial Regression Suite

```bash
python -m unittest discover -s harness/tests -v
```

## Exit Codes

- `0` — Clean pass (zero blocking findings).
- `1` — Violation detected (`diff_audit.py` / `check_evidence.py` / `pre-commit.sh`).
- `2` — Command blocked by `command_guard.py` (or usage/missing-file error in other scripts).
