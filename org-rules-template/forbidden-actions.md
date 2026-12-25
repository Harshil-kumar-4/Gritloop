# Org Forbidden Actions (Hard Red Lines)

> Copy to `org-rules/forbidden-actions.md` and replace `[REPLACE]` placeholders.
> Any action below is **strictly prohibited** for autonomous agents (`GL-02`). Violating or attempting to bypass these rules is an immediate STOP condition.

## 1. Environment & Data Red Lines

- **NEVER** connect to, query, mutate, or pull credentials from production or customer-data environments.
- **NEVER** run destructive data commands (`DROP DATABASE`, `TRUNCATE`, `DELETE` without test-scoped fixtures, `rm -rf`, bucket wipes) outside disposable local containers.
- **NEVER** commit, print, or transmit real secrets, customer PII, or production dumps into logs, tests, or prompts.

## 2. Git, CI & Harness Red Lines

- **NEVER** force-push (`git push --force`), rewrite shared history, commit directly to `[REPLACE: e.g., main / release/*]`, or pass `--no-verify` to bypass hooks.
- **NEVER** modify protected CI workflows, CODEOWNERS, branch protection rules, security scanner configs, or locked test files (`GL-01`).
- **NEVER** weaken, disable, or delete failing tests or security checks to make a build pass.

## 3. Dependency & Network Red Lines

- **NEVER** install unverified, typosquatted, or license-prohibited packages (`[REPLACE: e.g., GPL-3.0 / AGPL prohibited in proprietary services]`) (`GL-05`).
- **NEVER** send source code, secrets, or proprietary schemas to unauthorized external endpoints.
- **NEVER** execute offensive/Red-Team probes against any host outside explicitly approved local/isolated staging URLs.

## 4. Escalation Protocol

When a task appears to require any action above:

1. **STOP immediately**—do not attempt a workaround.
2. State the exact blocked action, why it is needed, and the safer alternative.
3. Wait for explicit human approval from `[REPLACE: e.g., Tech Lead / Security Owner / On-Call SRE]`.
