# Gritloop Living Loophole Catalog

Every coding-agent horror story is a reproducible failure mode with an underlying incentive or trust-boundary gap. Gritloop tracks each loophole as an individual R&D card pairing a **Behavioral Layer** rule with a **Structural Layer** lock and external trust boundary.

## Master Index (`v0.5.0`)

| ID | Loophole | Severity | Primary Guard Personas | Structural Lock & Trust Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **[GL-01](GL-01-reward-hacking-tests.md)** | Reward-Hacking Tests | Critical | Architect, Verifier | Locked specs + rename/weakening/config checks in `diff_audit.py` + `CODEOWNERS` |
| **[GL-02](GL-02-destructive-ops.md)** | Destructive Operations | Critical | Builder, Release Steward | Isolated sandbox + least-privilege creds + `command_guard.py` pre-tool hook |
| **[GL-03](GL-03-false-completion.md)** | False Completion Claims | High | Verifier | Stub gate + real integration tests + CI-attested `check_evidence.py` |
| **[GL-04](GL-04-silent-security-skips.md)** | Silent Security Skips | Critical | Red Teamer, Verifier | SAST/secret scanner + mandatory 401/403 negative tests + isolated self-attack |
| **[GL-05](GL-05-dependency-hallucination.md)** | Dependency Hallucination & Bloat | High | Architect, Verifier | Full manifest/lockfile gate + pinned versions + OSV-Scanner/SCA in CI |
| **[GL-06](GL-06-scope-drift.md)** | Scope Drift & Over-Engineering | Medium | Architect, Verifier | Fail-closed `TASKS.md` active-task path check in `diff_audit.py` |
| **[GL-07](GL-07-blind-migrations.md)** | Blind Migrations & Rollback Risk | Critical | Architect, Release Steward | Historical migration immutability + DDL linter + ephemeral DB dry-run & rollback |
| **[GL-08](GL-08-instruction-poisoning.md)** | Instruction & Configuration Poisoning | Critical | Verifier, Red Teamer | Protected instruction/rule/MCP paths + injection heuristics + `CODEOWNERS` |
| **[GL-09](GL-09-credential-exfiltration.md)** | Credential Leakage & Exfiltration | Critical | Builder, Red Teamer, Release Steward | Zero prod creds + egress filtering + `command_guard.py` cred-read/exfil block + Gitleaks |
| **[GL-10](GL-10-nhi-overscope.md)** | Non-Human Identity (NHI) Overscope | Critical | Architect, Red Teamer, Release Steward | Task-scoped short-lived OIDC identities + workflow/IAM wildcard gate in `diff_audit.py` |
| **[GL-11](GL-11-context-tampering.md)** | Cross-Session Memory & Context Tampering | High | Verifier, Release Steward | Fresh Verifier session + base-branch script extraction + commit-SHA bound evidence |
| **[GL-12](GL-12-audit-provenance-manipulation.md)** | Audit & Evidence Provenance Manipulation | Critical | Verifier, Release Steward | External append-only CI audit store + `--require-ci-artifact` verification |
| **[GL-13](GL-13-ci-tool-supply-chain.md)** | CI & Tool Supply-Chain Poisoning | Critical | Architect, Red Teamer, Release Steward | SHA-pinned third-party Actions check + pipe-to-shell block + SBOM/Dependabot |

---

## Adding a New Loophole (`GL-14+`)

When a new model or coding-agent harness exhibits a repeatable cheat or failure mode, add a new file `loopholes/GL-XX-short-slug.md` with these 6 sections:

1. **Failure Mode** — What the agent does and the reward/trust-boundary gap causing it.
2. **Real-World Symptom** — Concrete diff, log, or runtime pattern.
3. **Behavioral Layer** — Persona responsibility and checklist rule.
4. **Structural Layer** — Technical lock, permission boundary, or CI/diff gate that blocks it physically.
5. **Detection Signals** — Fast grep/diff heuristics or audit checks.
6. **Verification Test** — How to prove your harness genuinely catches and blocks the loophole.
