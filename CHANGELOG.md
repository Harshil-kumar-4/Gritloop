# Changelog

All notable changes to the **Gritloop** standard are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/) adapted for a living engineering standard:

- **MAJOR**: Breaking changes to core invariants, persona contracts, or template schemas.
- **MINOR**: New loopholes (`GL-XX`), personas, lifecycle gates, security playbooks, or harness scripts.
- **PATCH**: Clarifications, tightened checklists, and non-breaking improvements.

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
