# TASKS: [Feature / System Name]

- **PRD / Design Reference:** `[PRD.md]`, `[DESIGN.md]`
- **Author Persona:** `Architect`

> **Scope Lock (`GL-06`):** Builder may edit **only** the paths listed in the active task. Never modify locked test specs, CI configs, or unrelated modules.

---

## Locked Files (Read-Only for Builder — `GL-01`)

- `[tests/acceptance/feature.spec.*]`
- `[.github/workflows/*]`
- `[org-rules/*]`

---

## Execution Plan

### `TASK-01`: [Short imperative title]

- **Status:** `[ ] Pending | [ ] In Progress | [ ] Built | [ ] Verified`
- **Linked Requirements:** `REQ-01`
- **Risk Zone:** `Green` *(or `Red — Human Approval Required`)*
- **Allowed File Paths:**
  - `src/[module]/[file]`
  - `tests/unit/[file]`
- **Done Check:** `[Exact command/test proving TASK-01 works]`

### `TASK-02`: [Short imperative title]

- **Status:** `[ ] Pending | [ ] In Progress | [ ] Built | [ ] Verified`
- **Linked Requirements:** `REQ-02`, `REQ-03`
- **Risk Zone:** `Red — Human Approval Required`
- **Allowed File Paths:**
  - `src/[auth-or-handler]/[file]`
  - `tests/unit/[file]`
- **Done Check:** `[Exact command/test including 401/403 negative assertions]`

### `TASK-03`: [Schema migration / ops wiring — if applicable]

- **Status:** `[ ] Pending | [ ] In Progress | [ ] Built | [ ] Verified`
- **Linked Requirements:** `REQ-01`
- **Risk Zone:** `Red — Human Approval Required`
- **Allowed File Paths:**
  - `migrations/[timestamp_name]`
- **Done Check:** `[Dry-run migration up + rollback command in ephemeral DB]`

---

## Scope Change Log

If Builder discovers an out-of-scope file must change, STOP and log an approved update here before editing:

- `[Date]` — `[Reason]` — Approved by `[Human/Architect]`
