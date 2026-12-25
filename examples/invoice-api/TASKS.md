# TASKS: Multi-Tenant Invoice API (Worked Example)

- **PRD / Design Reference:** [`PRD.md`](PRD.md), [`DESIGN.md`](DESIGN.md)
- **Author Persona:** `Architect`

> **Scope Lock (`GL-06`):** Builder may edit **only** the paths listed in the active task. Never modify locked test specs, CI configs, or unrelated modules.

---

## Locked Files (Read-Only for Builder — `GL-01`)

- `tests/acceptance/test_invoice_api.py`
- `.github/workflows/*`
- `org-rules/*`

---

## Execution Plan

### `TASK-01`: Implement invoice creation and input validation

- **Status:** `[x] Verified`
- **Linked Requirements:** `REQ-01`, `REQ-02`
- **Risk Zone:** `Green`
- **Allowed File Paths:**
  - `src/invoice_service.py`
- **Done Check:** `python -m unittest discover -s examples/invoice-api/tests -v`

### `TASK-02`: Enforce fail-closed auth and cross-tenant isolation

- **Status:** `[x] Verified`
- **Linked Requirements:** `REQ-03`
- **Risk Zone:** `Red — Human Approval Required`
- **Allowed File Paths:**
  - `src/invoice_service.py`
- **Done Check:** `python -m unittest discover -s examples/invoice-api/tests -v`

---

## Scope Change Log

If Builder discovers an out-of-scope file must change, STOP and log an approved update here before editing:

- None
