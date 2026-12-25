# Gritloop Lifecycle — Hardened End-to-End SDLC (Phases 01–07)

Every feature, service, or fix moves through explicit, gated phases sized to its risk tier so Green-Zone speed stays high while Red-Zone risk stays locked down.

## Phase Map

| Phase | Playbook | Lead Persona | Required Artifact | Key Loopholes Blocked |
| :--- | :--- | :--- | :--- | :--- |
| **01** | [Problem & PRD Lock](01-prd.md) | Human (+ Architect review) | Locked `PRD.md` | `GL-03`, `GL-06` |
| **02** | [Architecture & Threat Modeling](02-design.md) | [Architect](../personas/architect.md) | Approved `DESIGN.md` (+ Preserved Invariants), `TASKS.md` | `GL-04`, `GL-05`, `GL-06`, `GL-07`, `GL-10` |
| **03** | [Test-First Specification](03-specs.md) | [Architect](../personas/architect.md) | Locked acceptance specs (verified Red on base!) | `GL-01`, `GL-03`, `GL-04` |
| **04** | [Scoped Build](04-build.md) | [Builder](../personas/builder.md) | Scoped code per `TASK-XX` | `GL-01`, `GL-02`, `GL-05`, `GL-06`, `GL-09` |
| **05** | [Adversarial Verification](05-verify.md) | [Verifier](../personas/verifier.md) | Code-Tree SHA + CI attestation (`EVIDENCE.md` or CI summary) | `GL-01`, `GL-03`, `GL-11`, `GL-12` |
| **06** | [Self-Hacking & Security Audit](06-security.md) | [Red Teamer](../personas/red-teamer.md) | Black/grey-box & SCA report | `GL-02`, `GL-04`, `GL-05`, `GL-09`, `GL-13` |
| **07** | [Deploy, Observe & Maintain](07-ops.md) | [Release Steward](../personas/release-steward.md) | `SHIP` verdict + rollback check | `GL-02`, `GL-07`, `GL-10`, `GL-12` |

## Tiered Pacing (Zero Unnecessary Ceremony)

| Tier | Scope | Required Phases & Structural Gates |
| :--- | :--- | :--- |
| **Tier 0 (Fast Path)** | Trivial Green-Zone fixes/docs (`<= 100` added lines, **zero** auth/PII/migrations/infra/harness paths) | Automated `diff_audit.py --tier 0` (fails closed on any Red-Zone path) + isolated test run + Gitleaks/Semgrep/OSV. No 4-file ceremony required. |
| **Tier 1 (Standard Feature)** | Non-Red-Zone features or multi-file refactors | Phases `01 -> 02 -> 03 -> 04 -> 05 -> 07` in `.gritloop/changes/<id>/` (multi-dev safe) or root files; automated Phase 06 static/SCA scans. |
| **Tier 2 (Red Zone)** | Auth/RBAC, PII, payments, destructive ops, schema migrations, public APIs, IAM/IaC, CI workflows, harness files | **All 7 phases mandatory:** live isolated black/grey-box Red Teamer pass + GitHub PR human `CODEOWNERS` approval verified automatically by CI. |
