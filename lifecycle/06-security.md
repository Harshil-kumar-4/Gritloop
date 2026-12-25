# Phase 06 — Self-Hacking & Security Audit

- **Lead Persona:** [Red Teamer](../personas/red-teamer.md) *(fresh session)*
- **Playbooks:** [`security/black-box-playbook.md`](../security/black-box-playbook.md), [`security/grey-box-playbook.md`](../security/grey-box-playbook.md), [`security/supply-chain-and-static.md`](../security/supply-chain-and-static.md)
- **Loopholes Guarded:** `GL-02`, `GL-04`, `GL-05`

## Authorized Environment Lock (Check First)

- Confirm the target is an **isolated local instance or explicitly approved team-owned staging environment** with synthetic test accounts only.
- Abort immediately if any endpoint, token, or dataset belongs to production or a third party.

## Required Steps

1. **Pass 1 — Black-Box Self-Attack:** Without reading source code first, probe exposed endpoints/CLI/UI per [`security/black-box-playbook.md`](../security/black-box-playbook.md) (unauth access, malformed/oversized inputs, verb tampering, rate limits, error/header leakage).
2. **Pass 2 — Grey-Box Self-Attack:** Using `DESIGN.md`, route maps, and schemas, target high-value abuse paths per [`security/grey-box-playbook.md`](../security/grey-box-playbook.md) (IDOR, cross-tenant leaks, privilege escalation, injection, SSRF, race/replay/business-logic abuse).
3. **Pass 3 — Static & Supply-Chain Audit:** Run secret scanning, SAST, lockfile verification, and dependency CVE/license audits per [`security/supply-chain-and-static.md`](../security/supply-chain-and-static.md).
4. **Log Evidence:** Record exact probes, observed responses, severity (`Critical`/`High`/`Medium`/`Low`), and remediation status in `EVIDENCE.md`.

## Exit Gate

- [ ] Black-box, grey-box, and static/SCA passes completed and logged.
- [ ] Zero open `Critical` or `High` findings; any accepted `Medium`/`Low` risk has recorded human sign-off.
- [ ] Temporary test payloads/accounts cleaned up; Red Teamer never directly edits app code.

## Handoff

- If findings exist -> return reproducible PoCs to **Builder/Architect** and re-test after fix.
- If `PASS` -> hand off to **[Release Steward](../personas/release-steward.md)** for [Phase 07](07-ops.md).
