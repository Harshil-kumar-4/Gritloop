# Org Security Policy

> Copy to `org-rules/security-policy.md` and replace `[REPLACE]` placeholders. Applies to all code and configs (`GL-04`).

## 1. Authentication & Authorization (Red Zone)

- **Auth Mechanism:** `[REPLACE: e.g., OIDC/JWT verified via central middleware; short-lived access tokens]`
- **Authorization Model:** `[REPLACE: e.g., Default-deny RBAC/ABAC; enforce tenant/owner check on every resource read/write]`
- **Required Tests:** Every protected route or action MUST include automated negative tests for unauthenticated (`401`) and unauthorized/cross-tenant (`403`) access.

## 2. Input Validation & Output Safety

- Validate and bound all external input (body, query, headers, webhooks, files, CLI args) at the trust boundary using approved schema validators.
- Use parameterized queries exclusively; neutralize untrusted HTML/Markdown/shell arguments.
- Enforce explicit rate limits and payload size caps on public and auth endpoints.

## 3. Data Classification, PII & Encryption

- **PII / Regulated Fields:** `[REPLACE: e.g., email, phone, SSN, payment tokens — never log in plaintext]`
- **Encryption:** `[REPLACE: e.g., TLS 1.3 in transit; AES-256 / KMS-managed keys at rest]`
- **Compliance Scope:** `[REPLACE: e.g., SOC 2 Type II / HIPAA / GDPR / PCI-DSS — specify retention & audit-log rules]`

## 4. Secrets & Credentials Hygiene

- Zero hardcoded secrets, API keys, or real tokens in source, tests, fixtures, or `.env.example`.
- Load secrets strictly via `[REPLACE: e.g., AWS Secrets Manager / Vault / platform env injection]`.

## 5. Structural Enforcement Hooks

- **Secret Scanner:** `[REPLACE: e.g., gitleaks / trufflehog in pre-commit + CI]`
- **SAST & SCA:** `[REPLACE: e.g., Semgrep + Dependabot/Trivy; fail CI on Critical/High]`
