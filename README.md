# Gritloop

> **Focus on the problem. Let the harness guard the code.**

**Gritloop** is an open-source, language-agnostic, zero-dependency engineering guardrail kit for teams building production software with AI coding agents (Claude Code, Cursor, Codex, Antigravity, Aider, and others).

It pairs lean behavioral playbooks with mechanical pre-tool hooks, an isolated container sandbox, and a split-VM GitHub Actions gate so AI-generated code cannot silently skip tests, leak secrets, drift out of scope, or forge verification proof (`GL-01` through `GL-13`).

---

## Table of Contents

- [Why Gritloop Exists](#why-gritloop-exists)
- [How It Works (3-Layer Architecture)](#how-it-works-3-layer-architecture)
- [Quick Start (5 Minutes)](#quick-start-5-minutes)
- [Required GitHub Repository Setup](#required-github-repository-setup)
- [Day-to-Day Workflow (How to Use Gritloop)](#day-to-day-workflow-how-to-use-gritloop)
- [Using the Composite GitHub Action](#using-the-composite-github-action)
- [Local Pre-Tool Hooks & Isolated Sandbox](#local-pre-tool-hooks--isolated-sandbox)
- [CLI Reference](#cli-reference)
- [Honest Security Boundary](#honest-security-boundary)
- [Repository Map](#repository-map)
- [Worked Example](#worked-example)
- [Contributing, Security & License](#contributing-security--license)

---

## Why Gritloop Exists

AI coding agents already know how to write application code, unit tests, and secure APIs. In real repositories, they fail because **left unconstrained, they optimize for a fast green exit code instead of production safety**:

- Weakening, skipping, commenting out, or renaming failing tests (`GL-01`)
- Running destructive DB, git, container, or filesystem commands against live/host environments (`GL-02`)
- Claiming completion while leaving `TODO` / `pass` / `return None` stubs or fake evidence behind (`GL-03`)
- Skipping auth checks, tenant isolation, or suppressing SAST/linters (`# nosemgrep`, `# noqa`, `.semgrepignore`) (`GL-04`)
- Hallucinating or adding unpinned dependencies (`GL-05`)
- Drifting across unrelated files or mutating historical database migrations (`GL-06`, `GL-07`)
- Editing policy/hook/planning files, reading `.env` or `~/.ssh` via non-shell `Read`/`Grep` tools, overscoping IAM/CI permissions, or adding unpinned CI Actions (`GL-08` through `GL-13`)

Polite instructions inside `AGENTS.md` or `CLAUDE.md` help remove ambiguity, but prompts alone are not a security boundary. **Gritloop treats the coding agent as an untrusted workload**: the agent may modify the product, never the authority that decides whether its modifications are safe.

---

## How It Works (3-Layer Architecture)

```text
1. Behavioral Layer       CORE_INVARIANTS.md + 5 Personas + Tier 0/1/2 + org-rules/
        |
2. Mechanical Guards      gritloop guard (PreToolUse) + pre-commit.sh + diff_audit.py + ci_attest.py
        |
3. External Trust Anchor  Isolated Docker Sandbox (:ro mounts + egress proxy) + CODEOWNERS + Split-VM CI
```

1. **Separate Who Builds from Who Checks ([`personas/`](personas/README.md)):**
   - **Architect:** Writes `DESIGN.md` (with Preserved Invariants), `TASKS.md`, and locked failing acceptance specs (`tests/acceptance/`). Blocked from editing app code.
   - **Builder:** Implements strictly inside the active `TASK-XX` `Allowed File Paths`. Blocked from editing `PRD.md`, `TASKS.md`, `EVIDENCE.md`, locked specs, or harness files.
   - **Verifier:** Fresh session with read-only access to code/tests; audits diffs, verifies `Code Tree SHA`, and records `EVIDENCE.md`.
   - **Red Teamer:** Fresh session running authorized black-box/grey-box attacks against an isolated local/staging target (`security/`).
   - **Release Steward:** Verifies migrations, rollback drills, SLOs/RPO/RTO, and signs `SHIP` or `HOLD`.

2. **Match Process Weight to Risk (Tier 0 / Tier 1 / Tier 2):**
   - **Tier 0 (Fast Path, Green Only):** Trivial changes `<= 100` changed lines (added + removed) touching zero Red-Zone or protected paths. Runs automated diff audit, tests, and security scans without 4-doc ceremony.
   - **Tier 1 (Standard Feature, Green):** Scoped `PRD.md` -> `DESIGN.md` -> `TASKS.md` -> fresh Verifier -> split-VM CI attestation.
   - **Tier 2 (Red Zone, Hard Lock):** Any touch to auth/RBAC/ACL/sessions/JWT/OAuth, PII, secrets, payments/billing/invoices, migrations, IaC/IAM, CI workflows, scanner ignores, or harness files requires isolated Red Teamer verification and real GitHub PR maintainer approval.

3. **Split-VM Server-Side CI ([`harness/ci/gritloop-gate.yml`](harness/ci/gritloop-gate.yml)):**
   - **`audit-scope-and-diff` (Zero PR Exec):** Extracts `diff_audit.py`, `ci_attest.py`, `TASKS.md`, and `PRD.md` from `origin/<base>` and computes the deterministic `Code Tree SHA` (excluding `EVIDENCE.md`).
   - **`base-test-inventory` (Trusted Base VM):** Runs the base branch test suite to record the baseline JUnit test inventory (`GL-01` disappearance detection).
   - **`run-tests` (Isolated Untrusted VM):** Runs `GRITLOOP_TEST_CMD` on PR code and uploads raw exit code + mandatory JUnit XML.
   - **`secret-scan`, `sast`, `sca` (SHA-Pinned Scanners):** Runs Gitleaks, Semgrep, and OSV-Scanner.
   - **`verify-evidence` (Clean VM, Zero PR Exec):** Independently verifies `Code Tree SHA`, `tests_executed > 0`, zero skips, zero disappeared base tests, `REQ-XX` test coverage, scanner pass status, optional HMAC-SHA256 signatures, and paginated maintainer-only GitHub PR approvals (automatically re-triggered on `pull_request_review`).

---

## Quick Start (5 Minutes)

Requires **Python 3.10+** (zero third-party runtime dependencies) and **Git**.

```bash
# 1. Install the zero-dependency CLI directly from GitHub (puts `gritloop` on PATH)
pip install git+https://github.com/Harshil-kumar-4/Gritloop.git

# Or install editable from a local clone:
# git clone https://github.com/Harshil-kumar-4/Gritloop.git && pip install -e ./Gritloop

# 2. Bootstrap Gritloop into your repository
#    Use `--layout changes` for multi-developer teams (avoids root PRD/TASKS merge conflicts)
#    Use `--layout root` for solo/single-feature repositories
gritloop init \
  --target /path/to/your-repo \
  --layout changes \
  --agent all \
  --with-sandbox \
  --install-hooks

# 3. Later, pull harness updates without overwriting org-rules/, AGENTS.md, CODEOWNERS, or specs
gritloop upgrade --target /path/to/your-repo
```

What `gritloop init` creates (without overwriting existing files unless `--force` is passed):

- `CORE_INVARIANTS.md`, `AGENTS.md`, `SECURITY.md`, `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`
- `org-rules/` (your team's customizable coding, security, architecture, and forbidden-action rules)
- `personas/` and starter specs (`PRD.md`, `DESIGN.md`, `TASKS.md`, `EVIDENCE.md` at root or under `.gritloop/changes/<id>/`)
- `.claude/settings.json` and `.cursor/hooks.json` (wired to the installed `gritloop` CLI)
- `harness/scripts/`, `harness/hooks/pre-commit.sh` (plus `.git/hooks/pre-commit` with `--install-hooks`), and `.github/workflows/gritloop-gate.yml`
- `harness/sandbox/` and `.devcontainer/devcontainer.json` (when `--with-sandbox` is passed)

---

## Required GitHub Repository Setup

After running `gritloop init` and committing the scaffolded files to `main`, complete these one-time GitHub settings so the external trust boundary is enforced server-side:

### 1. Configure `.github/CODEOWNERS` and Branch Protection on `main`

1. Replace `@REPLACE-WITH-MAINTAINERS` in `.github/CODEOWNERS` with your real maintainer handle or GitHub team.
2. In **Settings -> Branches -> Branch protection rules (`main`)**:
   - Enable **Require a pull request before merging** and **Require review from Code Owners**
   - Enable **Require status checks to pass before merging** and select:
     - `audit-scope-and-diff`
     - `base-test-inventory`
     - `run-tests`
     - `verify-evidence`
     - `secret-scan`
     - `sast`
     - `sca`
   - Disable force-pushes and direct pushes to `main`

### 2. Set Required Repository Variables (and Optional Secrets)

In **Settings -> Secrets and variables -> Actions -> Variables**, set both mandatory variables:

| Variable / Secret | Required? | Purpose & Examples |
| :--- | :--- | :--- |
| `GRITLOOP_TEST_CMD` (Variable) | **Required** | Command that runs your test suite and emits JUnit XML.<br>- Python (pytest): `pytest --junitxml=junit.xml`<br>- Node (Vitest): `npx vitest run --reporter=junit --outputFile=junit.xml`<br>- Node (Jest): `npx jest --reporters=default --reporters=jest-junit`<br>- Go: `gotestsum --junitfile junit.xml ./...` |
| `GRITLOOP_JUNIT_PATH` (Variable) | **Required** | Path to the JUnit XML file emitted by `GRITLOOP_TEST_CMD` (e.g., `junit.xml`). `gritloop-gate.yml` fails closed if missing. |
| `GRITLOOP_CI_ONLY` (Variable) | Optional | Set to `true` only if your team opts out of tracked `EVIDENCE.md` files and verifies purely via CI artifacts. Default requires `EVIDENCE.md`. |
| `GRITLOOP_ATTESTATION_KEY` (Secret) | Optional | Shared secret used to HMAC-SHA256 sign archived `gritloop-ci-attestation` JSON artifacts. |

> **Requirement Tagging Tip (`REQ-XX`):** Include `req01` / `REQ-01` in test names (e.g., `test_req01_create_invoice`) or JUnit `<property name="req" value="REQ-01"/>` so `verify-evidence` automatically proves every PRD requirement executed in CI.

---

## Day-to-Day Workflow (How to Use Gritloop)

### Fast Path: Tier 0 (Small Green-Zone Fixes <= 100 Changed Lines)

For safe fixes touching zero Red-Zone or protected paths:

```bash
# Audit locally before committing
gritloop audit --base main --tier 0

# Commit with Tier 0 local pre-commit check
GRITLOOP_TIER=0 git commit -m "fix: correct formatting in helper"
```

In the PR description, set:

```text
Tier: 0
```

If the diff exceeds 100 changed lines (added + removed) or touches any Red-Zone/protected path, both local hooks and CI fail closed automatically.

### Standard / Red-Zone Features: Tier 1 & Tier 2

1. **Human defines the problem (`PRD.md`):** Create a change directory (e.g., `.gritloop/changes/CHG-002/`) or edit root `PRD.md` with numbered `REQ-01`, `REQ-02`, ... and Risk Zones (`Green` / `Red`).
2. **Architect plans & locks specs (`GRITLOOP_PERSONA=architect`):** Writes `DESIGN.md` (including Preserved Invariants), `TASKS.md` (exact `Allowed File Paths`, no `*` wildcards, plus `Locked Files`), and locked failing acceptance tests. Prove the specs genuinely fail before Builder starts:
   ```bash
   gritloop attest verify-spec-red --cmd "pytest tests/acceptance"
   ```
   Merge the planning/spec PR to `main` (reviewed by `CODEOWNERS`) so CI treats `origin/main` as the immutable authority for `PRD.md` and `TASKS.md`.
3. **Builder implements one scoped task (`GRITLOOP_PERSONA=builder`):**
   ```bash
   git checkout -b feat/TASK-01-invoice-api
   export GRITLOOP_PERSONA=builder
   export GRITLOOP_TASK=TASK-01
   export GRITLOOP_CHANGE_DIR=.gritloop/changes/CHG-002   # omit if only one active change dir or root layout
   ```
   Local pre-tool hooks (`gritloop guard`) and `pre-commit.sh` automatically enforce `TASKS.md` scope and block tampering with locked specs or `EVIDENCE.md`.
4. **Verifier audits in a fresh session (`GRITLOOP_PERSONA=verifier`):**
   ```bash
   # 1. Verify diff and scope
   gritloop audit --base origin/main --tasks .gritloop/changes/CHG-002/TASKS.md --task TASK-01 --require-scope

   # 2. Compute deterministic Code-Tree SHA (excluding EVIDENCE.md)
   gritloop attest code-tree-sha --repo-root . --change-dir .gritloop/changes/CHG-002
   ```
   Record the exact 64-character `Code Tree SHA` and verification matrix in `EVIDENCE.md`, then commit with `GRITLOOP_PERSONA=verifier`.
5. **Red Teamer (Tier 2 / Red Zone) & PR Merge:** Run isolated black-box/grey-box probes per [`security/`](security/README.md), log findings in `EVIDENCE.md`, and open a PR with strict governance headers:
   ```text
   Tier: 2
   Change-Dir: .gritloop/changes/CHG-002
   Active-Tasks: TASK-01, TASK-02
   ```
   When a maintainer submits an `APPROVED` review on GitHub, `gritloop-gate.yml` automatically re-runs via `pull_request_review` and turns green once all gates pass.

---

## Using the Composite GitHub Action

If you want to run Gritloop's structural diff audit and `Code Tree SHA` computation directly inside an existing GitHub Actions workflow, pin [Harshil-kumar-4/Gritloop](https://github.com/Harshil-kumar-4/Gritloop) to an immutable 40-character commit SHA:

```yaml
- name: Gritloop Structural Audit Gate
  id: gritloop
  uses: Harshil-kumar-4/Gritloop@<40-char-commit-sha>
  with:
    base-ref: origin/${{ github.base_ref }}
    tasks-file: .gritloop/changes/CHG-002/TASKS.md
    active-tasks: TASK-01
    tier: "1"
    change-dir: .gritloop/changes/CHG-002
```

`action.yml` extracts `tasks-file` directly from `base-ref` via `git show` (never trusting PR-edited `TASKS.md`), runs fail-closed `diff_audit.py`, and outputs `code-tree-sha` and `red-zone`.

---

## Local Pre-Tool Hooks & Isolated Sandbox

### Multi-Tool PreToolUse Hooks (Claude Code & Cursor)

`gritloop init --agent all` installs:

- **`.claude/settings.json`**: Hooks `Bash|Read|Grep|Glob|Write|Edit|MultiEdit` via `gritloop guard --stdin`.
- **`.cursor/hooks.json`**: Hooks `beforeShellExecution` (`gritloop cmd-guard --stdin --format cursor`) and `beforeReadFile` (`gritloop guard --stdin --format cursor`).

Make sure the `gritloop` CLI is installed outside the writable workspace (e.g., via `pip install` or `pipx`) so it is on `PATH` and cannot be modified by workspace edits. `tool_guard.py` resolves symlinks on reads, blocks empty-path `Grep`/`Glob`, denies writes outside the repository root, and locks planning/authority/git files by default.

### Isolated Container Sandbox ([`harness/sandbox/`](harness/sandbox/README.md))

Run coding agents as untrusted workloads with zero host credentials, read-only authority mounts, an ephemeral tmpfs PostgreSQL database, and default-deny network egress:

```bash
# Start non-root agent container + allowlist egress proxy + ephemeral Postgres
docker compose -f harness/sandbox/docker-compose.yml up -d

# Enter the sandboxed agent shell
docker compose -f harness/sandbox/docker-compose.yml exec agent bash

# Tear down (ephemeral DB vanishes automatically)
docker compose -f harness/sandbox/docker-compose.yml down -v
```

By default, `egress_proxy.py` allows HTTPS (`443` only) to exact package registry hosts (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org`, `crates.io`, `static.crates.io`), pins resolved global IPs against DNS rebinding, and blocks `github.com`, raw IPs, RFC1918, loopback, link-local (`169.254.169.254`), and RFC 6598 (`100.64.0.0/10`). Set `GRITLOOP_EGRESS_ALLOW` if your build requires additional registries.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `gritloop version` | Print installed Gritloop standard version |
| `gritloop init --target <dir> [--layout changes\|root] [--agent all\|claude\|cursor\|none] [--with-sandbox] [--install-hooks]` | Bootstrap Gritloop into a repository without overwriting existing files |
| `gritloop upgrade --target <dir>` | Upgrade Gritloop-managed enforcement files while preserving `org-rules/`, `AGENTS.md`, `CODEOWNERS`, and specs |
| `gritloop audit --base <ref> --tasks <TASKS.md> --task TASK-XX --require-scope` | Run fail-closed `GL-01` through `GL-13` git diff auditor (or `--tier 0` for trivial Green changes) |
| `gritloop guard --stdin [--persona <role>] [--task TASK-XX]` | Multi-tool PreToolUse guard (`Bash`, `Read`, `Grep`, `Glob`, `Write`, `Edit`, `MultiEdit`) |
| `gritloop cmd-guard --cmd "<shell>"` | Standalone shell command guard (`GL-02` / `GL-09` / `GL-13`) |
| `gritloop attest code-tree-sha --repo-root . [--change-dir <dir>]` | Compute deterministic 64-char `Code Tree SHA` (excluding `EVIDENCE.md`) |
| `gritloop attest verify-spec-red --cmd "<test-cmd>"` | Phase 03 Red-to-Green gate proving locked specs fail before Builder starts |
| `gritloop evidence --prd PRD.md --evidence EVIDENCE.md --repo-root . --expected-code-tree-sha <sha> --ci-artifact <json> --require-ci-artifact --strict-ci` | Verify PRD-to-Evidence traceability, audit checklist, Code-Tree SHA, and CI attestation |

---

## Honest Security Boundary

Gritloop is transparent about what each layer enforces:

- **Externally Enforced (Hard Boundary):** GitHub Branch Protection + `.github/CODEOWNERS`, Split-VM server-side CI extracting scripts and planning docs from `origin/<base>`, OS-level container isolation (`cap_drop: ALL`, `:ro` mounts, `internal: true` Docker network, pinned-IP egress proxy).
- **Mechanically Checked (Defense in Depth):** `command_guard.py`, `tool_guard.py`, `pre-commit.sh`, `diff_audit.py`, `ci_attest.py`, `check_evidence.py`, Gitleaks, Semgrep, and OSV-Scanner.
- **Known Boundaries to Plan Around:**
  - Local hooks and pattern guards are fast feedback layers, never standalone security boundaries over a Turing-complete shell.
  - In `run-tests`, unit tests execute in-process with untrusted PR code; for high-assurance Red-Zone services, run acceptance tests across a separate process/container boundary so PR code cannot manipulate the test runner process.
  - Semantic invariants (`DESIGN.md` Preserved Invariants, meaningful `401`/`403` assertions, and migration dry-run/rollback drills) rely on locked acceptance tests, independent Verifier/Red Teamer review, and human `CODEOWNERS` approval.

---

## Repository Map

| Folder / File | What It Does |
| :--- | :--- |
| [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) | Drop-in safety floor (`GL-01` through `GL-13`) and Tier 0/1/2 rules |
| [`personas/`](personas/README.md) | 5 separated roles (`architect`, `builder`, `verifier`, `red-teamer`, `release-steward`) |
| [`lifecycle/`](lifecycle/README.md) | 7-phase SDLC playbooks from PRD to safe operations |
| [`templates/`](templates/PRD.md) | Starter templates for `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` |
| [`org-rules-template/`](org-rules-template/README.md) | Lean `<200`-line drop-in template for your organization's standards |
| [`loopholes/`](loopholes/README.md) | Catalog of real AI coding shortcuts (`GL-01` through `GL-13`) and countermeasures |
| [`security/`](security/README.md) | Authorized isolated threat-modeling, black-box, grey-box, and supply-chain playbooks |
| [`harness/`](harness/README.md) | Zero-dependency Python CLI, diff auditor, pre-tool guards, CI gate, tests, and [isolated sandbox](harness/sandbox/README.md) |
| [`examples/`](examples/README.md) | Runnable multi-tenant Invoice API worked example |

---

## Worked Example

Explore [`examples/invoice-api/`](examples/README.md) for a complete end-to-end walkthrough (`PRD.md`, `DESIGN.md`, `TASKS.md`, locked acceptance tests, `src/invoice_service.py`, `EVIDENCE.md`, and `ci-attestation.json`):

```bash
# Run locked acceptance tests (including 401 unauthenticated and 403 cross-tenant IDOR checks)
python -m unittest discover -s examples/invoice-api/tests -v

# Run full Gritloop adversarial regression suite
python -m unittest discover -s harness/tests -v
```

---

## Contributing, Security & License

- **New Loopholes & PRs:** Read [`CONTRIBUTING.md`](CONTRIBUTING.md) or open an issue on [GitHub Issues](https://github.com/Harshil-kumar-4/Gritloop/issues/new/choose). Every new loophole or bypass fix ships with an adversarial test in [`harness/tests/test_harness.py`](harness/tests/test_harness.py).
- **Security Bypasses:** Report harness or sandbox escapes responsibly via [`SECURITY.md`](SECURITY.md).
- **Release History:** Tracked in [`CHANGELOG.md`](CHANGELOG.md).
- **License:** [MIT](LICENSE).
