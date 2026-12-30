# Changelog

All notable changes to the **Gritloop** standard are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/) adapted for a living engineering standard:

- **MAJOR**: Breaking changes to core invariants, persona contracts, or template schemas.
- **MINOR**: New loopholes (`GL-XX`), personas, lifecycle gates, security playbooks, or harness scripts.
- **PATCH**: Clarifications, tightened checklists, and non-breaking improvements.

---

## [Unreleased] — Security Audit Hardening, Fail-Closed CI & Wheel Packaging

### Security & Bypass Fixes

- **`command_guard.py`:** Fixed `shlex.split` comment/quote parser differential (`r"m" -rf / # '`) by normalizing with `comments=True` and failing closed (`ParseError` / exit `2`) on unclosed quotes; generalized git global-flag matching; blocked `git commit -n`, SQL `<` stdin redirects, `bash <(curl ...)`, `xargs rm`, `subprocess.*` inline wipes, standalone `env`/`printenv`, `.en?` globs, and `*.pem`/`*.key`/`.git-credentials`/`gh auth token`; fixed Cursor JSON deny emission on parse errors under `--format auto`.
- **`tool_guard.py` & Agent Hook Configs:** Resolved symlinks in `check_read_path()`, failed closed on missing `Read`/`Grep`/`Glob` paths, blocked out-of-repo writes and default-persona edits to planning/`EVIDENCE.md`/`.git/*`/`action.yml`/`pyproject.toml`, replaced ambient `GRITLOOP_ALLOW_HARNESS_EDITS` env override with explicit CLI `--allow-harness-edits`, added `Grep|Glob` to `claude-settings.json`, and pointed Claude/Cursor hooks to the installed `gritloop` CLI.
- **`egress_proxy.py` & Sandbox Compose:** Eliminated DNS rebinding TOCTOU by connecting directly to validated resolved IPs, blocked all non-global IPs (including RFC 6598 `100.64.0.0/10` and IPv4-mapped IPv6), enforced HTTPS port `443` only, removed `github.com` from `DEFAULT_ALLOWLIST` and disabled implicit subdomain wildcards, dropped root/capabilities on `egress-proxy`, and added `:ro` mounts for `.github/`, `security/`, and `.git/hooks/`.
- **`diff_audit.py`:** Blocked `# nosemgrep`, `# ruff: noqa`, `@pytest.mark.skipif`, `@unittest.skipIf`, `skipTest(`, `#[ignore]`, tuple `except (...)`, `CREATE UNIQUE INDEX`, `/* */`-commented SQL drops, `copied` migrations, multi-line YAML/HCL `GL-10` wildcards, `curl | sh` (`GL-13`), all unpinned GitHub Actions (including first-party and composite actions), arbitrary wildcards in `TASKS.md`, Tier 0 deletions (`added + removed > 100`), and `EVIDENCE.md` deletions; made `--detect-red-zone` fail closed on unparseable diffs; fixed `_is_class_or_protocol_context()` hunk leak, segment-based Red-Zone path matching (eliminating `oracle.py`/`author.py` false positives), and function-body-scoped `return None` detection (eliminating false positive on `examples/invoice-api/src/invoice_service.py`).
- **`check_evidence.py` & `ci_attest.py`:** Made `req_coverage` mandatory under `--strict-ci`, required exact 64-char `Code Tree SHA` binding and mandatory `Code Tree SHA` in `EVIDENCE.md`, hashed untracked non-ignored git files (`--others --exclude-standard`), added `--change-dir` support, and added `Link`-header pagination plus `OWNER`/`MEMBER`/`COLLABORATOR` filtering in `fetch_github_pr_approvers()`.
- **CI Workflows & Composite Action (`gritloop-gate.yml`, `ci.yml`, `action.yml`):** Wired parallel `base-test-inventory` job for real `GL-01` base-test disappearance checks, made `GRITLOOP_JUNIT_PATH` mandatory, added `pull_request_review` re-triggering for Red-Zone approvals, gated `verify-evidence` on `secret-scan`/`sast`/`sca` and tracked `EVIDENCE.md` (unless `GRITLOOP_CI_ONLY=true`), split `ci.yml`'s dogfood audit into a zero-PR-exec job with Semgrep and OSV-Scanner, and extracted `tasks-file` from `base-ref` via `git show` in `action.yml`.
- **Wheel Packaging & `pre-commit.sh`:** Added `package-data` and `data-files` to `pyproject.toml` with `sys.prefix/share/gritloop` fallback in `gritloop_init.py` (fixing non-editable `pip install git+https://...`), and implemented `.gritloop/changes/*/TASKS.md` auto-discovery and `HEAD:TASKS.md` extraction in `pre-commit.sh`.

### Refactoring & Docs

- Decomposed `diff_audit.audit_diff()` into 5 focused helpers while preserving single-file base-branch extractability, unified `GRITLOOP_VERSION` in `harness/__init__.py`, and deduplicated redundant path patterns.
- Updated `README.md`, `harness/README.md`, `harness/sandbox/README.md`, `AGENTS.md`, `AGENTS.md.template`, and the companion `blogs/` series to reflect the hardened `v0.6.0` setup and workflows.

---

## [0.6.0] — Split-VM CI Isolation, Code-Tree SHA Binding, Multi-Tool Guards, Reference Sandbox & Packaging

### Security & Bypass Fixes (Red-Team Audit Remediation)

- **Split-VM Server-Side CI Trust Boundary (`harness/ci/gritloop-gate.yml`):**
  - Separated untrusted PR test execution (`run-tests`) into its own isolated VM from `audit-scope-and-diff` and `verify-evidence` so PR code can no longer overwrite `/tmp/gritloop-trusted/` verification scripts or mutate `EVIDENCE.md` using `$HEAD_SHA`.
  - Extracted authoritative `TASKS.md` and `PRD.md` from `origin/${BASE_REF}` (closing PR self-editing of `Locked Files`, `Allowed File Paths`, and `Red Zone` tiers).
  - Replaced the impossible commit-SHA fixed-point check with cross-platform **`Code Tree SHA`** binding (`harness/scripts/ci_attest.py`, excluding `EVIDENCE.md`/`ci-attestation.json`).
  - Replaced loose PR-body `TASK-XX` regex scanning with strict `Active-Tasks:` / `Tier:` / `Change-Dir:` header parsing and `pull_request: types: [edited]` re-triggering.
  - Pinned **all** GitHub Actions in `gritloop-gate.yml` and `.github/workflows/ci.yml` to verified 40-char commit SHAs (fixing the `GL-13` self-violation), wired `vars.GRITLOOP_TEST_CMD`, and verified Red-Zone approvals via the GitHub PR Reviews API.
- **`diff_audit.py` Hardening & False-Positive Elimination:**
  - Forced canonical git prefixes (`-c diff.noprefix=false -c diff.mnemonicPrefix=false --src-prefix=a/ --dst-prefix=b/`) and failed closed on unparseable diff headers (closing the 100% fail-open `diff.mnemonicPrefix` / `diff.noprefix` bug).
  - Stripped comments before `GL-01` assertion counting (blocking `# assert ...` / `// expect(...)`), added early-`return` / `if False:` / `except AssertionError:` / empty-`catch` / test-declaration-removal detectors, expanded tautology regexes (`assert 2 == 2`), removed bare `status_code` from `STRONG_ASSERT_PATTERN`, added case-insensitive + Java/Ruby/singular-`test/` patterns, and protected `conftest.py`, `Makefile`, `PRD.md`, `TASKS.md`, `DESIGN.md`, `.claude/*`, `.cursor/*`, `.semgrepignore`, `.gitleaksignore`, `.gitleaks.toml`, `.eslintignore`, and `.pre-commit-config.yaml`.
  - Enabled `GL-04`/`GL-09` secret scanning and `GL-08` instruction-poisoning checks across **all** files (including `.md` docs and tests); added multi-line SQL + ORM migration (`op.drop_column`, `RemoveField`, `remove_column`) scanning; added Terraform HCL / YAML / K8s RBAC wildcard IAM checks (`GL-10`); caught quoted third-party and unpinned Docker GitHub Actions (`GL-13`); rejected wildcard `*` in `TASKS.md` scope.
  - Eliminated major DX false positives: removed bare `*.sql` from migration immutability (scoped to migration directories), prevented JS `regex.exec()` / SQLAlchemy `session.exec()` from triggering Python `exec()`, and allowed `pass`/`...` in exception/Protocol/ABC class bodies.
- **Multi-Tool PreToolUse Guards (`tool_guard.py` + `command_guard.py`):**
  - Added shell normalization (`shlex`, `/bin/` prefix stripping, `\rm` escape stripping, `r''m` empty-quote stripping), closed 24+ bypasses (`rm -r`, `find -delete`, `git push +main`, `git -c core.hooksPath=...`, `eval`, `$CMD`, `WHERE 1=1`, `psql -f`, `fs.promises.rm`, `cat .env`, `/proc/self/environ`, `AWS_PROFILE=prod`, etc.), added Cursor JSON stdout decision protocol (`--format cursor`), and trapped `BaseException -> exit 2` so hooks never fail open in Claude Code.
  - Created `harness/scripts/tool_guard.py` hooking `Bash`, `Read` (blocks `.env`/SSH/AWS/Kube/proc secrets), and `Write`/`Edit` (blocks authority paths + enforces persona write scopes), wired into `.claude/settings.json` and `.cursor/hooks.json`.
- **Evidence, Attestation & Spec Integrity (`ci_attest.py` + `check_evidence.py`):**
  - Added JUnit XML parsing, base-vs-head test-inventory disappearance detection, `tests_executed > 0` enforcement, HMAC-SHA256 attestation signing, GitHub PR Reviews API verification, and Phase 03 Red-to-Green spec verification (`verify-spec-red`).
  - Hardened `check_evidence.py` against path traversal (`../../`), directory/doc `Code Path` forgery, trivial `echo ok` commands, stuffed one-line `GL-01..GL-07` checkboxes, empty Section 4 release checklists, flexible `Red — ...` wording, and branch-name hex SHA collisions; fixed missing `GL-07` in `templates/EVIDENCE.md`.
- **Tamper-Resistant `pre-commit.sh` & Complete `.github/CODEOWNERS`:**
  - `pre-commit.sh` now extracts `HEAD:harness/scripts/diff_audit.py` into a cleaned temp file (blocking unstaged working-tree hijacks), auto-detects `TASK-XX` from branch names for IDE Git UIs, and supports Tier 0 fast-path.
  - `.github/CODEOWNERS` now protects `/org-rules/`, `/.claude/`, `/.cursor/`, `/.mcp.json`, `/PRD.md`, `/TASKS.md`, `/.gritloop/`, `/tests/acceptance/`, and scanner ignores.

### Added

- **Reference Isolated Sandbox (`harness/sandbox/`):** Non-root `Dockerfile`, stdlib `egress_proxy.py` allowlist proxy (blocks direct IPs, RFC1918, loopback, and `169.254.169.254`), `docker-compose.yml` with `internal: true` networking + `:ro` authority mounts + ephemeral tmpfs Postgres, and `devcontainer.json`.
- **Installable CLI, Reusable Action & Multi-Dev Layout:** Added `pyproject.toml`, `harness/cli.py` (`gritloop init|upgrade|audit|guard|cmd-guard|evidence|attest`), composite `action.yml`, `.gritloop/manifest.json` version tracking, and `--layout changes` (`.gritloop/changes/<id>/`) eliminating multi-developer root-file merge conflicts.
- **Tiered Pacing & Preserved Invariants:** Added **Tier 0 / 1 / 2** pacing across `CORE_INVARIANTS.md`, `lifecycle/README.md`, and `.github/PULL_REQUEST_TEMPLATE.md`, plus **Section 2b: Preserved Invariants & Regression Contracts** in `templates/DESIGN.md`.
- **Worked Example Fixes (`examples/invoice-api/`):** Replaced sequential invoice IDs with opaque `secrets.token_hex(8)` (closing tenant ID enumeration), removed `# noqa: E402` self-violation from `test_invoice_api.py`, and bound `EVIDENCE.md` + `ci-attestation.json` to live `Code Tree SHA`.

---

## [0.5.0] — Complete Standard (`GL-08`–`GL-13`), Resilience Gates, Bootstrap CLI & Worked Example

### Added

- **Expanded Loophole Taxonomy (`GL-08`–`GL-13`)**: Added `GL-08` (Instruction & Configuration Poisoning), `GL-09` (Credential Leakage & Exfiltration), `GL-10` (Non-Human Identity Overscope), `GL-11` (Cross-Session Memory & Context Tampering), `GL-12` (Audit & Evidence Provenance Manipulation — *"Transcripts are not audit logs"*), and `GL-13` (CI & Tool Supply-Chain Poisoning).
- **Mechanical Detectors for `GL-08`–`GL-13`**:
  - `diff_audit.py` now protects `.mcp.json`/`mcp.json`, catches prompt-injection override directives (`GL-08`), catches `permissions: write-all` / `AdministratorAccess` / wildcard IAM policies (`GL-10`), and flags unpinned third-party GitHub Actions (`GL-13`).
  - `command_guard.py` now blocks host/cloud credential reads (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `/etc/shadow`) and network exfiltration (`env | curl`, `curl -d @.env`) (`GL-09`).
- **One-Command Bootstrap CLI** (`harness/scripts/gritloop_init.py`): Scaffolds Gritloop invariants, `AGENTS.md`, `SECURITY.md`, `.github/CODEOWNERS`, `org-rules/`, `personas/`, SDLC templates, CI gate, PR template, and Claude/Cursor hook adapters into any target repository without overwriting existing files.
- **Runnable End-to-End Worked Example** (`examples/invoice-api/`): Complete multi-tenant Invoice API demonstrating `PRD.md` -> `DESIGN.md` -> `TASKS.md` -> locked acceptance tests (`401`/`403` IDOR proofs) -> `src/invoice_service.py` -> `ci-attestation.json` -> `EVIDENCE.md`, verified live on every CI run.
- **Operational & Resilience SDLC Depth**: Added SLOs/error budgets, RPO/RTO targets, API contract compatibility, accessibility/load/schema verification, backup & restore drills, canary/blue-green + kill switches, SBOM/provenance, and append-only audit trail gates across `templates/`, `lifecycle/`, `security/`, and `personas/`.
- **GitHub Community & Repo Hygiene**: Added `.github/PULL_REQUEST_TEMPLATE.md` (wired to fail-closed `TASK-XX` CI parsing), `.github/ISSUE_TEMPLATE/` (`new-loophole.md`, `bug-report.md`), and `.github/dependabot.yml`.

---

## [0.4.0] — Harness Hardening Release (P0 & P1 Audit Fixes)

### Security & Hardening

- **External Trust Boundary & Tamper Protection**: Added `.github/CODEOWNERS`, root `AGENTS.md`, and `SECURITY.md`. Protected `CORE_INVARIANTS.md`, `AGENTS.md`, `CLAUDE.md`, `org-rules/*`, `harness/*`, `personas/*`, `security/*`, and CI workflows by default in `diff_audit.py`, and updated `harness/ci/gritloop-gate.yml` to extract authoritative harness scripts from the protected base branch rather than trusting PR-modified copies.
- **`diff_audit.py` Bypass Fixes (`GL-01`, `GL-03`, `GL-04`, `GL-05`, `GL-06`, `GL-07`)**:
  - Tracked both source (`old_path`) and destination (`new_path`) across `git diff -M -C` renames, copies, and deletions so renaming/deleting a test or locked spec is immediately blocked.
  - Added semantic assertion-weakening detection (tautologies like `assert True`, truthiness replacements like `toBeDefined()` / `assertIsNotNone`) and test-runner/linter config protection.
  - Made `TASKS.md` scope enforcement strictly fail-closed: missing `--task`, unknown task IDs, and empty `Allowed File Paths` now reject the diff.
  - Expanded `GL-03` stub detection (`pass`, `...`, `return {}`, `mock_response`), `GL-04` inline secret detection, `GL-05` lockfiles (`uv.lock`, `poetry.lock`, `Pipfile*`, unpinned `*`/`latest`), and `GL-07` historical migration immutability.
- **`command_guard.py` & Real Agent Hook Adapters (`GL-02`)**:
  - Closed all audited regex bypasses (`rm -rf /`, `rm -rf ./db`, `kubectl delete`, unscoped `DELETE FROM`, `git -C ... push --force`, Docker prune/volume rm, AWS/GCP/Azure deletes, inline SDK wipes, and pipe-to-shell execution) and made malformed/empty hook JSON fail closed (`exit 2`).
  - Added ready-to-drop pre-tool hook adapters (`harness/agent-configs/claude-settings.json` and `cursor-hooks.json`).
- **Trusted CI-Bound Evidence Gate (`GL-03`)**:
  - Hardened `check_evidence.py` to verify real code-path existence (`--repo-root`), require all 7 `GL-01`–`GL-07` audit checkboxes (rejecting empty audit sections), enforce Red Teamer `PASS` + human sign-off on Red-Zone PRDs, and bind verification to a commit SHA and CI-generated attestation JSON (`--require-ci-artifact`).
- **Fail-Closed Hooks & CI Dogfooding**:
  - Fixed `harness/hooks/pre-commit.sh` to fail closed (`exit 1`) when `diff_audit.py` or `GRITLOOP_TASK` is missing.
  - Updated `harness/ci/gritloop-gate.yml` to fail closed on missing `TASKS.md`/`PRD.md`/`EVIDENCE.md`, emit a CI attestation artifact, and run Semgrep SAST + OSV-Scanner SCA + Gitleaks.
  - Updated `.github/workflows/ci.yml` to dogfood `diff_audit.py`, `command_guard.py`, Gitleaks, and the expanded adversarial regression suite (`harness/tests/test_harness.py`).
- **Honest Enforcement Guarantees**: Clarified in `README.md` and `harness/README.md` what is externally enforced vs. mechanically checked vs. behavioral/advisory.

---

## [0.3.0] — Phase 3 Pre-Command Guard, Hooks & Open-Source Polish

### Added

- **`GL-02` Pre-Command Guard** (`harness/scripts/command_guard.py`): Zero-dependency pre-tool/shell guard blocking destructive DB, filesystem, git force-push, hook-bypass, infra-destroy, and production-targeting commands (supports `--cmd` and agent hook JSON on `--stdin`).
- **Pre-Commit Hook** (`harness/hooks/pre-commit.sh`): Local staged-diff gate running `diff_audit.py --staged` before commits land.
- **Expanded Harness Self-Tests** (`harness/tests/test_harness.py`): Added `GL-02` command guard unit tests covering safe commands, destructive blocks, and hook JSON parsing.
- **Open-Source Foundation**: Added MIT `LICENSE`, `CONTRIBUTING.md`, and `.github/workflows/ci.yml` running harness self-tests, CLI checks, and internal markdown link verification on push/PR.

---

## [0.2.0] — Phase 2 Lifecycle, Security & Executable Harness

### Added

- **SDLC Lifecycle Playbooks** (`lifecycle/`): End-to-end Phase 01–07 gate playbooks (`01-prd` through `07-ops`) with Green/Red Zone pacing and persona handoffs.
- **Offensive Self-Testing Playbooks** (`security/`): Authorized isolated-environment playbooks for lightweight threat modeling, black-box probing, grey-box exploitation checks, and static/supply-chain auditing.
- **Executable Structural Harness** (`harness/`):
  - `harness/scripts/diff_audit.py`: Zero-dependency Python 3 anti-loophole git-diff auditor enforcing `GL-01` through `GL-07`.
  - `harness/scripts/check_evidence.py`: `PRD.md` -> `EVIDENCE.md` requirement traceability and audit gate (`GL-03`).
  - `harness/ci/gritloop-gate.yml`: Drop-in GitHub Actions PR gate workflow.
  - `harness/agent-configs/AGENTS.md.template`: Ready-to-copy universal `AGENTS.md` / `CLAUDE.md` bootstrap template.
  - `harness/tests/test_harness.py`: 12 unit tests verifying detection of simulated `GL-01`–`GL-07` violations and clean-diff passes.

---

## [0.1.0] — Phase 1 Foundation

### Added

- **Manifesto & Quickstart** (`README.md`): Dual-layer (Behavioral + Structural) philosophy, 5-persona separation of duties, and 5-minute adoption guide.
- **Core Invariants** (`CORE_INVARIANTS.md`): Compact, high-signal rule floor designed for direct loading in `AGENTS.md` / `CLAUDE.md`.
- **Personas** (`personas/`): Role matrix plus individual character definitions for `architect`, `builder`, `verifier`, `red-teamer`, and `release-steward`.
- **Org Rulebook Templates** (`org-rules-template/`): Drop-in enterprise rulebook files (`coding-standards`, `security-policy`, `architecture-rules`, `forbidden-actions`).
- **SDLC Artifact Templates** (`templates/`): Traceable `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` templates (`REQ-XX` -> `TASK-XX` -> proof).
- **Living Loophole Catalog** (`loopholes/`): Index and individual R&D countermeasure cards for `GL-01` through `GL-07`.
