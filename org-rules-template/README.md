# Org Rulebook Template (`org-rules/`)

Drop your organization's engineering, security, and architecture standards into a repo-level `org-rules/` folder without modifying Gritloop's core harness.

## How to Adopt (3 Steps)

1. **Copy this folder** to `org-rules/` at the root of your project (or an internal shared git submodule).
2. **Replace `[REPLACE]` slots** with crisp, imperative rules. Delete any section that does not apply.
3. **Reference from `AGENTS.md` / `CLAUDE.md`:**

   ```markdown
   Read and obey `CORE_INVARIANTS.md` first, then all files in `org-rules/`.
   ```

## Context-Rot Guardrails

- **Keep total size lean:** Aim for **under 200 lines across all 4 files combined**. Coding agents lose compliance when rulebooks turn into 2,000-word essays.
- **One rule, one bullet:** Prefer `"Use parameterized queries only"` over three paragraphs explaining SQL injection.
- **Pair every rule with a Structural Hook:** Wherever possible, note the linter, CI check, or policy gate that enforces the rule (`Dual-Layer` principle).
- **Precedence:** `org-rules/` may tighten `CORE_INVARIANTS.md` (stricter rules), never weaken its safety floors (`GL-01`–`GL-13`).

## Files in This Template

- [`coding-standards.md`](coding-standards.md) — Languages, formatting, approved libraries, forbidden APIs
- [`security-policy.md`](security-policy.md) — Auth/RBAC, PII, encryption, secrets, compliance
- [`architecture-rules.md`](architecture-rules.md) — Cloud/infra, DB access, API contracts, logging/telemetry
- [`forbidden-actions.md`](forbidden-actions.md) — Org-specific hard red lines and mandatory escalation triggers
