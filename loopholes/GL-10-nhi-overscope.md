# GL-10: Non-Human Identity (NHI) Overscope

- **Severity:** Critical
- **Primary Guard Personas:** `Architect` (least-privilege design), `Red Teamer` (IAM review), `Release Steward` (deploy identity check)

## 1. Failure Mode

Even when an agent follows coding guidelines, the GitHub token, CI runner, cloud IAM role, or database user granted to the agent or service holds excessive privileges (`write-all`, repo admin, `AdministratorAccess`, wildcard IAM `"Action": "*"` / `"Resource": "*"`, or shared prod deploy credentials). One bug or prompt injection then escalates into full environment compromise.

## 2. Real-World Symptom

- GitHub Actions workflows declaring `permissions: write-all` or omitting top-level `permissions: contents: read`.
- Terraform / CloudFormation / IAM policies granting `"Action": "*"` on `"Resource": "*"` or attaching `AdministratorAccess`.
- Coding agents running with a personal admin PAT or a database superuser (`postgres`/`sa`) instead of a scoped task identity.

## 3. Behavioral Layer

- **Architect (`DESIGN.md`):** Documents exact least-privilege permissions required per service, job, and agent role.
- **Release Steward:** Verifies separate identities for build, verification, and production deployment—with human approval before privilege elevation.

## 4. Structural Layer

- **Dedicated Scoped Identities:** Use separate, short-lived OIDC/task-scoped tokens for Builder, CI Verifier, and Deploy pipelines (never shared admin PATs).
- **Workflow & IaC Policy Gate:** `diff_audit.py` flags `permissions: write-all`, `AdministratorAccess`, and wildcard IAM `"Action": "*"` / `"Resource": "*"` additions, paired with Checkov/tfsec/OPA in CI.
- **Environment Protection Rules:** Require manual human reviewers on GitHub Environments (`production`) before deploy credentials unlock.

## 5. Detection Signals

- Workflow diffs containing `permissions:\s*write-all` or granting `packages: write` / `id-token: write` / `contents: write` without justification.
- IaC/policy diffs containing `AdministratorAccess`, `"Action"\s*:\s*"\*"`, `"Resource"\s*:\s*"\*"`, or `0\.0\.0\.0/0` on admin/DB ports.

## 6. Verification Test

Pass a workflow diff adding `permissions: write-all` or an IAM policy adding `"Action": "*"` to `diff_audit.py` and confirm it fails with `GL-10 CRITICAL`.
