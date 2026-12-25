# Pull Request

## Active Gritloop Task (Required by CI — `GL-06`)

Task: `TASK-XX`

## Summary

- **PRD / Design / Evidence:** `PRD.md`, `DESIGN.md`, `EVIDENCE.md`
- **Risk Zone:** `Green Zone | Red Zone`
- **Red-Zone Human Approver (if applicable):** `@handle`

## Anti-Loophole Checklist

- [ ] Diff is strictly scoped to the active `TASK-XX` `Allowed File Paths` (`GL-06`)
- [ ] Zero locked tests, assertions, or test configs deleted/weakened (`GL-01`)
- [ ] Zero stubs, placeholders, or unapproved dependencies added (`GL-03`, `GL-05`)
- [ ] Protected authority/harness files untouched (or `CODEOWNERS` review requested) (`GL-08`)
- [ ] `EVIDENCE.md` updated with Verifier `PASS` and matching commit SHA (`GL-12`)
