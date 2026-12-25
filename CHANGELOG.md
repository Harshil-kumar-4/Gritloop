# Changelog

All notable changes to the **Gritloop** standard are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/) adapted for a living engineering standard:

- **MAJOR**: Breaking changes to core invariants, persona contracts, or template schemas.
- **MINOR**: New loopholes (`GL-XX`), personas, lifecycle gates, security playbooks, or harness scripts.
- **PATCH**: Clarifications, tightened checklists, and non-breaking improvements.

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
