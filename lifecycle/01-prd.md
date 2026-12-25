# Phase 01 — Problem & PRD Lock

- **Lead:** Human Owner (Architect may assist with clarifying questions only)
- **Template:** [`templates/PRD.md`](../templates/PRD.md)
- **Loopholes Guarded:** `GL-03` (vague requirements allow fake completion), `GL-06` (missing non-goals invite scope drift)

## Entry Criteria

- A clear user or system problem exists; no feature code has been written yet.

## Required Steps

1. **Define the Problem:** State the real user/system pain and measurable success criteria in 1–3 sentences.
2. **Fence Non-Goals:** Explicitly list what will *not* be built in this iteration.
3. **Assign Stable `REQ-XX` IDs:** Break behavior into atomic, observable requirements (`REQ-01`, `REQ-02`, …) with concrete input -> output acceptance criteria.
4. **Tag Risk Zones:** Mark every requirement `Green` or `Red`. Any requirement touching auth/ACL, PII, payments, destructive commands, migrations, or infra is **Red Zone**.
5. **Define Actors & Trust Boundaries:** Specify who is allowed to do what—and who must be denied (`401`/`403`).

## Exit Gate (Lock)

- [ ] Every `REQ-XX` has an objective, testable acceptance criterion (no "works well" or "is fast" without numbers).
- [ ] `Non-Goals` section is populated.
- [ ] Human owner marks `PRD.md` as `Locked` and signs off on any `Red Zone` requirements.

## Handoff

Pass locked `PRD.md` + `org-rules/` (if present) to **[Architect](../personas/architect.md)** for [Phase 02](02-design.md).
