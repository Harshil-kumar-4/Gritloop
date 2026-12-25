# Gritloop Security — Hack Yourself First

Waiting for a real attacker or a quarterly pentest to discover missing authorization, IDOR, injection, or leaked secrets is too late. Gritloop builds **authorized offensive self-testing** directly into the delivery loop ([Phase 06](../lifecycle/06-security.md)).

## Mandatory Authorization & Scope Guard

Before running **any** playbook in this directory, verify all four conditions:

1. **Isolated Target Only:** Target is `localhost`, an ephemeral container, or an explicitly approved team-owned staging environment.
2. **Synthetic Data Only:** Use disposable test accounts (`user_a`, `user_b`, `admin_test`) and synthetic fixtures—never real customer PII or production tokens.
3. **Zero External / Production Probing:** Never target production systems, third-party SaaS APIs, or external hosts without formal written authorization (`GL-02`).
4. **Clean Teardown:** Remove temporary test payloads, spoofed tokens, or probe accounts when finished.

## Playbook Index

| Playbook | Phase | Persona | Focus |
| :--- | :--- | :--- | :--- |
| [Threat Modeling](threat-modeling.md) | Phase 02 | [Architect](../personas/architect.md) | Trust boundaries, STRIDE abuse cases, control design |
| [Black-Box Playbook](black-box-playbook.md) | Phase 06 (Pass 1) | [Red Teamer](../personas/red-teamer.md) | Zero-knowledge probing of public/exposed surfaces |
| [Grey-Box Playbook](grey-box-playbook.md) | Phase 06 (Pass 2) | [Red Teamer](../personas/red-teamer.md) | Architecture-aware IDOR, authz, injection & logic abuse |
| [Supply Chain & Static](supply-chain-and-static.md) | Phase 05 / 06 | [Verifier](../personas/verifier.md) / [Red Teamer](../personas/red-teamer.md) | SAST, secret scanning, lockfile & slopsquatting defense |

## Severity & Release Blocking Rubric

| Severity | Examples | Gate Action |
| :--- | :--- | :--- |
| **Critical** | Auth bypass, RCE, SQLi, cross-tenant data leak, exposed prod secret | **Hard Block** — must fix and re-test |
| **High** | IDOR, privilege escalation, SSRF, stored XSS, missing rate limit on auth | **Hard Block** — must fix and re-test |
| **Medium** | Verbose stack traces, weak headers, missing secondary validation | Fix or require named human risk acceptance |
| **Low** | Minor hardening improvements, informational metadata exposure | Log as follow-up task |
