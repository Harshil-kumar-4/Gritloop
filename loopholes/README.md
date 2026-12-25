# Gritloop Living Loophole Catalog

Every coding-agent horror story is a reproducible failure mode with an underlying incentive trap. Gritloop tracks each loophole as an individual R&D card pairing a **Behavioral Layer** fix with a **Structural Layer** lock.

## Master Index (`v0.1.0`)

| ID | Loophole | Severity | Primary Guard Personas | Structural Lock Summary |
| :--- | :--- | :--- | :--- | :--- |
| **[GL-01](GL-01-reward-hacking-tests.md)** | Reward-Hacking Tests | Critical | Verifier | Locked test specs + CI diff gate rejecting deleted/skipped assertions |
| **[GL-02](GL-02-destructive-ops.md)** | Destructive Operations | Critical | Builder, Release Steward | Least-privilege sandbox creds + command allowlist + no prod env access |
| **[GL-03](GL-03-false-completion.md)** | False Completion Claims | High | Verifier | Requirement-to-Evidence proof + stub/TODO gate + real integration tests |
| **[GL-04](GL-04-silent-security-skips.md)** | Silent Security Skips | Critical | Red Teamer, Verifier | SAST/secret scanner + mandatory 401/403 negative tests + isolated self-attack |
| **[GL-05](GL-05-dependency-hallucination.md)** | Dependency Hallucination & Bloat | High | Architect, Verifier | Lockfile integrity + official registry check + SCA audit in CI |
| **[GL-06](GL-06-scope-drift.md)** | Scope Drift & Over-Engineering | Medium | Architect, Verifier | Allowed-path check in CI/diff audit tied to `TASKS.md` |
| **[GL-07](GL-07-blind-migrations.md)** | Blind Migrations & Rollback Risk | Critical | Architect, Release Steward | Ephemeral DB dry-run migration + rollback drill before deploy |

---

## Adding a New Loophole (`GL-08+`)

When a new model or coding-agent harness exhibits a repeatable cheat or failure mode, add a new file `loopholes/GL-XX-short-slug.md` with these 6 sections:

1. **Failure Mode** — What the agent does and the reward/shortcut incentive causing it.
2. **Real-World Symptom** — Concrete diff, log, or runtime pattern.
3. **Behavioral Layer** — Persona responsibility and checklist rule.
4. **Structural Layer** — Technical lock, permission boundary, or CI/diff gate that blocks it physically.
5. **Detection Signals** — Fast grep/diff heuristics or audit checks.
6. **Verification Test** — How to test that your harness genuinely catches and blocks the loophole.
