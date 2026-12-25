# Pull Request

## Gritloop Governance Metadata (Parsed Strictly by CI — `GL-06`)

Tier: `1`
Change-Dir: `.`
Active-Tasks: `TASK-01`

> - **Tier `0`** — Trivial Green-Zone change (<= 100 LOC, zero auth/PII/migrations/infra/harness paths). Leave `Active-Tasks` blank.
> - **Tier `1`** — Standard Green-Zone feature/fix scoped to `Active-Tasks` in `TASKS.md`.
> - **Tier `2`** — Red-Zone change (auth, ACL, PII, payments, migrations, infra, workflows, harness). Requires `CODEOWNERS` / human PR approval + isolated Red Teamer pass.
> - **Change-Dir** — `.` for root planning files, or `.gritloop/changes/<change-id>` for multi-developer concurrent features.

## Summary

- **PRD / Design / Tasks:** `PRD.md`, `DESIGN.md`, `TASKS.md`
- **Preserved Invariants Checked:** `[Confirm existing API/schema/caller behavior unaffected]`
- **Red-Zone Human Approver (Tier 2):** `@handle` *(verified automatically via GitHub PR Review API)*

## Anti-Loophole Checklist

- [ ] Diff is strictly scoped to `Active-Tasks` `Allowed File Paths` (`GL-06`)
- [ ] Zero locked tests, assertions, test functions, or test configs deleted/weakened (`GL-01`)
- [ ] Zero stubs, placeholders, or unapproved dependencies added (`GL-03`, `GL-05`)
- [ ] Protected authority/harness/planning files untouched (or `CODEOWNERS` review requested) (`GL-08`, `GL-11`)
- [ ] CI-generated attestation & Code-Tree SHA pass cleanly (`GL-12`)
