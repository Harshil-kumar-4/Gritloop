# Phase 07 — Deploy, Observe & Maintain

- **Lead Persona:** [Release Steward](../personas/release-steward.md)
- **Inputs:** Signed `EVIDENCE.md`, `DESIGN.md`, release diff, migration scripts, deployment config
- **Loopholes Guarded:** `GL-02` (unsafe prod actions), `GL-07` (blind migrations & irreversible rollouts)

## Entry Criteria

- Verifier = `PASS` in `EVIDENCE.md`.
- Red Teamer = `PASS` (or `N/A` for Green-Zone-only with clean automated SAST/secret/SCA checks).
- Full CI pipeline is green.

## Required Steps

1. **Migration & Rollback Drill (`GL-07`):** For any schema/contract change, verify expand-and-contract safety and run a dry-run `up` + rollback test against an ephemeral DB seeded with realistic fixture data.
2. **Config & Secrets Audit:** Confirm all new environment variables are documented (`.env.example`/runbook), zero secrets appear in git or logs, and runtime roles remain least-privilege.
3. **Observability & Runbook Check:** Verify structured logs (zero PII), health/readiness probes, key error/latency alerts, and copy-pasteable rollback commands.
4. **Red-Zone Sign-Off Check:** Confirm named human approver is recorded in `EVIDENCE.md` for every Red-Zone change.
5. **Post-Deploy Verification Plan:** Define immediate smoke checks and periodic drift/dependency checks after rollout.

## Exit Gate

- **SHIP:** All gates verified, rollback tested, human approval recorded for any production deploy or Red-Zone change.
- **HOLD:** Any missing proof, untested migration, or unresolved High/Critical risk blocks deployment immediately.
