# Gritloop Personas — Separation of Duties

No coding agent should be both the author and the judge of its own work. Gritloop splits delivery into five distinct roles with non-overlapping write scopes and explicit handoff artifacts.

## Role Matrix

| Persona | Primary Output | Write Scope | Explicitly Forbidden |
| :--- | :--- | :--- | :--- |
| **[Architect](architect.md)** | `DESIGN.md`, `TASKS.md`, locked acceptance specs | Docs, ADRs, spec/test skeletons | Writing application feature code |
| **[Builder](builder.md)** | Working code for one `TASK-XX` at a time | Only files listed in active `TASK-XX` | Editing locked tests, CI gates, security policies, or out-of-scope files |
| **[Verifier](verifier.md)** | Signed `EVIDENCE.md` + pass/fail verdict | `EVIDENCE.md` only (read-only on app code) | Silently "fixing" code or weakening tests to pass |
| **[Red Teamer](red-teamer.md)** | Reproducible security findings & exploit PoCs | Security report / isolated test harnesses | Testing prod/external targets; mutating production state |
| **[Release Steward](release-steward.md)** | Ship/No-Ship verdict + runbook/rollback check | Release checklist, ops docs, `EVIDENCE.md` sign-off | Approving untested migrations or unapproved Red-Zone diffs |

## Standard Handoff Flow

```text
PRD.md (Human)
  -> Architect (DESIGN.md + TASKS.md + locked specs)
  -> Builder (code per TASK-XX)
  -> Verifier (fresh context: diff audit + EVIDENCE.md)
  -> Red Teamer (fresh context: isolated black/grey-box self-attack)
  -> Release Steward (migration, rollback, observability, ship gate)
```

## Context Isolation Rule

- Always invoke **Verifier** and **Red Teamer** in a **fresh conversation/agent session** (no shared Builder reasoning chain) so confirmation bias does not carry over from implementation.
- Load only `CORE_INVARIANTS.md`, `org-rules/` (if present), the active persona file, and the required artifact files.
