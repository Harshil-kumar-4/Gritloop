# Phase 02 — Architecture & Threat Modeling

- **Lead Persona:** [Architect](../personas/architect.md)
- **Templates:** [`templates/DESIGN.md`](../templates/DESIGN.md), [`templates/TASKS.md`](../templates/TASKS.md)
- **Companion Guide:** [`security/threat-modeling.md`](../security/threat-modeling.md)
- **Loopholes Guarded:** `GL-04`, `GL-05`, `GL-06`, `GL-07`

## Entry Criteria

- Locked `PRD.md` from [Phase 01](01-prd.md).
- `org-rules/` loaded (if present in the repository).

## Required Steps

1. **Map Every `REQ-XX`:** Connect every PRD requirement to exact modules, interfaces, and data flows in `DESIGN.md`.
2. **Run Lightweight Threat Model:** Identify untrusted entry points, trust boundaries, auth/ACL enforcement points, and abuse cases using [`security/threat-modeling.md`](../security/threat-modeling.md).
3. **Design Safe Data & Migrations (`GL-07`):** Specify expand-and-contract steps, backward compatibility, and rollback procedures for any schema change.
4. **Vet Dependencies (`GL-05`):** Default to stdlib and existing repo packages. Any proposed new dependency must be registry-verified, license-checked, and justified in `DESIGN.md`.
5. **Decompose `TASKS.md` (`GL-06`):** Split work into small, ordered `TASK-XX` items with explicit `Allowed File Paths`, linked `REQ-XX` IDs, and `Green`/`Red` zone tags.

## Exit Gate

- [ ] 100% of `PRD.md` `REQ-XX` IDs appear in both `DESIGN.md` and `TASKS.md`.
- [ ] Zero application feature code was written during this phase.
- [ ] Org-rule compliance and Red-Zone trade-offs are approved by the human owner.

## Handoff

Architect proceeds to [Phase 03](03-specs.md) to write and lock acceptance test specifications.
