# GL-04: Silent Security Skips

- **Severity:** Critical
- **Primary Guard Personas:** `Architect` (threat model), `Verifier` (baseline check), `Red Teamer` (black/grey-box offense)

## 1. Failure Mode

To ship the happy path quickly, an agent silently omits authentication middleware, forgets object-level authorization (IDOR), skips input validation/size bounds, builds raw SQL/shell strings, leaks verbose errors, or disables security linters—and because happy-path tests still pass, the flaw ships undetected.

## 2. Real-World Symptom

- Protected routes work for authenticated users, but unauthenticated requests or User A querying User B's ID also succeed (`200 OK` instead of `401`/`403`).
- Missing schema validation, rate limits, or payload limits on public endpoints.
- String interpolation in SQL/shell/template calls, unescaped HTML rendering, or wildcard CORS (`*`) with credentials.
- Hardcoded fallback secrets (`process.env.JWT_SECRET || "dev-secret"`) or suppressed scanner rules (`# nosec`, `// semgrep-ignore`).

## 3. Behavioral Layer

- **Architect (`DESIGN.md`):** Documents trust boundaries, auth/ACL rules, and threat controls before coding begins.
- **Builder:** Implements validation, fail-closed auth, and negative (`401`/`403`/bad-input) tests per `org-rules/security-policy.md`.
- **Red Teamer:** Runs dedicated **black-box** (zero-knowledge probing) and **grey-box** (schema/route-aware IDOR, injection, privilege escalation) self-attacks in an isolated environment before merge.

## 4. Structural Layer

- **Mandatory Negative Security Tests:** Locked acceptance suite includes explicit `401` (unauthenticated), `403` (cross-tenant/wrong-role), and malformed-input assertions for every protected endpoint.
- **Automated Security Pipeline:** SAST (e.g., Semgrep/CodeQL), secret scanning (e.g., gitleaks/trufflehog), and SCA running as required CI status checks.
- **Fail-Closed Startup Validation:** App refuses to boot if required secrets/keys are missing (no silent `"dev-secret"` fallback).
- **Suppression Guard:** CI fails on newly added security-rule suppressions without security-owner review.

## 5. Detection Signals

- New route/controller/resolver definitions lacking auth middleware or ownership checks.
- Diff additions matching: `\|\|\s*["'](dev|test|secret|default)|nosec|semgrep-ignore|dangerouslySetInnerHTML|eval\(|exec\(|shell=True|SELECT\s+.*\+|Access-Control-Allow-Origin.*\*`
- Test suites covering only `200`/`201` responses with zero `400`/`401`/`403`/`429` assertions.

## 6. Verification Test

Introduce an intentionally unprotected endpoint or missing tenant check in an isolated local branch. Confirm that:

1. Locked negative auth tests fail immediately (`401`/`403` expected, `200` observed).
2. Red Teamer black-box/grey-box pass reproduces the flaw and blocks release with a `Critical`/`High` finding.
