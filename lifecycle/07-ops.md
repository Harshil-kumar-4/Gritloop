# Phase 07 — Deploy, Observe & Maintain

- **Lead Persona:** [Release Steward](../personas/release-steward.md)
- **Inputs:** Signed `EVIDENCE.md`, `DESIGN.md`, release diff, migration scripts, deployment config
- **Loopholes Guarded:** `GL-02` (unsafe prod actions), `GL-07` (blind migrations & irreversible rollouts)

## Entry Criteria

- Verifier = `PASS` in `EVIDENCE.md`.
- Red Teamer = `PASS` (or `N/A` for Green-Zone-only with clean automated SAST/secret/SCA checks).
- Full CI pipeline is green.

## Required Steps

1. **Migration, Compatibility & Backup/Restore Drill (`GL-07`):** Verify expand-and-contract safety, test old-app/new-schema compatibility, run a dry-run `up` + rollback drill in an ephemeral DB, and confirm backup-and-restore meets PRD `RPO`/`RTO` targets for stateful systems.
2. **Progressive Rollout & Kill Switch:** Confirm canary/blue-green rollout stages and feature-flag kill-switch rollback steps are documented and tested.
3. **Config, Secrets, Least-Privilege & Provenance (`GL-09`, `GL-10`, `GL-13`):** Confirm env vars are documented, zero secrets appear in git/logs, runtime/deploy identities remain least-privilege, and SBOM + artifact provenance were produced in CI.
4. **Observability, SLOs & Incident Response:** Verify structured logs (zero PII), health/readiness probes, SLO error-budget alerts with a named alert owner, and an actionable incident response & recovery runbook.
5. **Append-Only Audit Trail & Red-Zone Sign-Off (`GL-12`):** Confirm immutable CI run artifacts are archived outside agent write access and a named human approver is recorded in `EVIDENCE.md` for every Red-Zone change.

## Exit Gate

- **SHIP:** All gates verified, rollback tested, human approval recorded for any production deploy or Red-Zone change.
- **HOLD:** Any missing proof, untested migration, or unresolved High/Critical risk blocks deployment immediately.
