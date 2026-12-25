# Gritloop Harness — The Structural Layer (`v0.6.0`)

Prose rules alone are easy for an agent to rationalize around. The files in `harness/` enforce Gritloop invariants **mechanically**—locally, inside an isolated container sandbox, and across split-VM server-side CI jobs—with zero external runtime dependencies (Python 3.10+ stdlib only).

> **Honest Security Boundary:** Pattern scanners and local hooks are defense-in-depth, **not** standalone security boundaries. Always combine them with an external trust anchor: GitHub Branch Protection, `.github/CODEOWNERS`, split-VM server-side CI extracting scripts and planning authority from the protected base branch, and the isolated sandbox in [`sandbox/`](sandbox/README.md).

## Components

| Path | Purpose | Loopholes Enforced |
| :--- | :--- | :--- |
| [`cli.py`](cli.py) / [`pyproject.toml`](../pyproject.toml) | Unified installable `gritloop` CLI (`init`, `upgrade`, `audit`, `guard`, `cmd-guard`, `evidence`, `attest`) | Packaging & fleet upgrades |
| [`../action.yml`](../action.yml) | SHA-pinnable composite GitHub Action running immutable audit + Code-Tree SHA directly from action checkout | `GL-01`–`GL-13` |
| [`scripts/diff_audit.py`](scripts/diff_audit.py) | Fail-closed diff auditor enforcing canonical git prefixes, comment-stripped assertion counts, early-return/catch-swallow/test-rename detection, Java/Ruby/Python/JS test patterns, multi-line SQL + ORM migrations, doc/test secret & injection scanning, HCL/YAML/K8s IAM wildcards, quoted CI Action pinning, planning locks, and Tier 0 fast-path | `GL-01`–`GL-13` |
| [`scripts/ci_attest.py`](scripts/ci_attest.py) | Cross-platform `Code Tree SHA` (excluding `EVIDENCE.md`), JUnit XML parser, base-vs-head test-inventory disappearance gate, HMAC-SHA256 attestation signing, GitHub PR Reviews API approver lookup, and Phase 03 Red-to-Green spec verification | `GL-01`, `GL-03`, `GL-04`, `GL-12` |
| [`scripts/check_evidence.py`](scripts/check_evidence.py) | Verifies `REQ-XX` coverage, real repo-contained code files, no-op command rejection, distinct `GL-01`–`GL-13` audit lines, Code-Tree SHA binding, HMAC signatures, `tests_executed > 0`, missing-test failure, and Red-Zone GitHub PR approvals (supports `--ci-only` machine mode) | `GL-01`, `GL-03`, `GL-04`, `GL-07`, `GL-11`, `GL-12` |
| [`scripts/command_guard.py`](scripts/command_guard.py) | Shell-normalized (`shlex` + path/quote/escape stripping) fail-closed (`BaseException -> exit 2`) pre-command guard with Claude + Cursor JSON protocol support | `GL-02`, `GL-09`, `GL-13` |
| [`scripts/tool_guard.py`](scripts/tool_guard.py) | Multi-tool PreToolUse guard hooking `Bash`, `Read` (blocks `.env`, SSH/AWS/Kube/proc secrets), and `Write`/`Edit` (authority locks + persona write scopes) | `GL-01`, `GL-02`, `GL-06`, `GL-08`, `GL-09`, `GL-11` |
| [`scripts/gritloop_init.py`](scripts/gritloop_init.py) | One-command bootstrap & `--upgrade` CLI with `.gritloop/manifest.json`, `--layout changes\|root`, and `--with-sandbox` | Multi-dev DX & upgrades |
| [`sandbox/`](sandbox/README.md) | Hardened non-root Dockerfile, `egress_proxy.py` allowlist proxy, read-only authority `docker-compose.yml` + ephemeral DB, and `devcontainer.json` | `GL-02`, `GL-08`, `GL-09`, `GL-10` |
| [`agent-configs/claude-settings.json`](agent-configs/claude-settings.json) | Claude Code `PreToolUse` adapter hooking `Bash\|Read\|Write\|Edit\|MultiEdit` via `tool_guard.py` | `GL-01`, `GL-02`, `GL-08`, `GL-09` |
| [`agent-configs/cursor-hooks.json`](agent-configs/cursor-hooks.json) | Cursor `beforeShellExecution` & `beforeReadFile` adapter emitting Cursor JSON deny decisions (`--format cursor`) | `GL-02`, `GL-09` |
| [`hooks/pre-commit.sh`](hooks/pre-commit.sh) | Tamper-resistant local hook executing `HEAD:harness/scripts/diff_audit.py` with branch-name `TASK-XX` auto-detection & Tier 0 support | `GL-01`–`GL-13` |
| [`ci/gritloop-gate.yml`](ci/gritloop-gate.yml) | Split-VM 3-job PR gate (zero PR exec in audit/verify jobs, base-branch `TASKS.md`/`PRD.md`, Code-Tree SHA, PR Reviews API, SHA-pinned Gitleaks/Semgrep/OSV-Scanner) | `GL-01`–`GL-13` |
| [`tests/test_harness.py`](tests/test_harness.py) | Adversarial + real-git integration regression suite proving bypasses, fail-closed parsers, templates, and CLI work end-to-end | Harness verification |

## Quick Usage

```bash
# Install unified CLI directly from GitHub (stdlib-only, zero dependencies)
pip install git+https://github.com/Harshil-kumar-4/Gritloop.git

# Or from a local clone:
# git clone https://github.com/Harshil-kumar-4/Gritloop.git && pip install -e ./Gritloop

# Bootstrap a multi-dev repository with per-change dirs + isolated sandbox + pre-commit hook
gritloop init --target /path/to/repo --layout changes --with-sandbox --install-hooks

# Upgrade managed harness scripts later without touching org-rules or specs
gritloop upgrade --target /path/to/repo

# Run fail-closed diff audit against active task (or Tier 0 trivial Green fast-path)
gritloop audit --base main --tasks TASKS.md --task TASK-01 --require-scope
gritloop audit --base main --tier 0

# Compute Code-Tree SHA (excluding EVIDENCE.md) & verify Phase 03 Red-to-Green specs
gritloop attest code-tree-sha --repo-root .
gritloop attest verify-spec-red --cmd "pytest tests/acceptance"

# Run full adversarial & real-git regression suite
python -m unittest discover -s harness/tests -v
```

## Exit Codes

- `0` — Clean pass (zero blocking findings).
- `1` — Violation detected (`diff_audit.py` / `check_evidence.py` / `pre-commit.sh` / `verify-spec-red`).
- `2` — Command/tool blocked by `command_guard.py` / `tool_guard.py` (including malformed payloads or unexpected exceptions — fail closed).
