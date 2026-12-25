# Changelog

All notable changes to the **Gritloop** standard are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/) adapted for a living engineering standard:
- **MAJOR**: Breaking changes to core invariants, persona contracts, or template schemas.
- **MINOR**: New loopholes (`GL-XX`), personas, lifecycle gates, security playbooks, or harness scripts.
- **PATCH**: Clarifications, tightened checklists, and non-breaking improvements.

---

## [0.1.0] — Phase 1 Foundation

### Added
- **Manifesto & Quickstart** (`README.md`): Dual-layer (Behavioral + Structural) philosophy, 5-persona separation of duties, and 5-minute adoption guide.
- **Core Invariants** (`CORE_INVARIANTS.md`): Compact, high-signal rule floor designed for direct loading in `AGENTS.md` / `CLAUDE.md`.
- **Personas** (`personas/`): Role matrix plus individual character definitions for `architect`, `builder`, `verifier`, `red-teamer`, and `release-steward`.
- **Org Rulebook Templates** (`org-rules-template/`): Drop-in enterprise rulebook files (`coding-standards`, `security-policy`, `architecture-rules`, `forbidden-actions`).
- **SDLC Artifact Templates** (`templates/`): Traceable `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` templates (`REQ-XX` -> `TASK-XX` -> proof).
- **Living Loophole Catalog** (`loopholes/`): Index and individual R&D countermeasure cards for `GL-01` through `GL-07`.
