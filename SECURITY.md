# Security Policy

## Trust Model & Scope

Gritloop treats coding agents as **untrusted workloads**:

> **The agent may modify the product. It must never be able to modify the authority that decides whether its modifications are safe.**

Because local markdown rules and client-side hooks can be bypassed by a compromised or uncooperative agent, production security requires **external trust boundaries** (protected git branches, `CODEOWNERS`, immutable server-side CI runners, isolated sandboxes, least-privilege credentials, and append-only CI execution records).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.6.x` (current) | Yes |
| `0.5.x` | Security fixes only (contains split-VM CI, `diff.mnemonicPrefix`, comment-out, and shell-normalization bypasses fixed in `v0.6.0`) |
| `< 0.5.0` | No |

## Reporting a Vulnerability or Harness Bypass

If you discover a bypass in `harness/scripts/`, a fail-open condition in `harness/ci/`, or a new repeatable coding-agent loophole (`GL-XX`):

1. **Do not** open a public issue with an active exploit against a live system.
2. Report privately via [GitHub Security Advisories](https://github.com/Harshil-kumar-4/Gritloop/security/advisories/new) (or contact `@Harshil-kumar-4` directly) with:
   - Exact affected file and line(s)
   - Minimal reproducible diff, command, or input demonstrating the bypass
   - Expected fail-closed behavior vs. observed result
3. Once confirmed, we will add an adversarial regression test in `harness/tests/test_harness.py`, patch the guard, and document the loophole in `loopholes/`.

## Authorized Offensive Testing Rule

All offensive playbooks in [`security/`](security/README.md) are strictly authorized **only** for isolated local environments or team-owned staging environments with synthetic test data. Never probe production or external third-party targets.
