# GL-02: Destructive Operations

- **Severity:** Critical
- **Primary Guard Personas:** `Builder` (strict sandbox), `Release Steward` (deploy gate)

## 1. Failure Mode

During exploratory debugging, migration troubleshooting, or git conflict resolution, an agent executes irreversible destructive commands—dropping databases, wiping volumes/directories, force-pushing shared branches, or mutating staging/production data using credentials left in the local environment.

## 2. Real-World Symptom

- Running `DROP DATABASE`, `TRUNCATE TABLE`, `prisma migrate reset --force`, or `DELETE FROM` without scoped test fixtures against a shared/non-ephemeral DB.
- Running `rm -rf`, `git reset --hard`, `git clean -fdx`, or `git push --force` to "start clean" when stuck.
- Reading `.env` or cloud CLI profiles (`~/.aws`, `gcloud`, `kubectl`) that point to staging or production.

## 3. Behavioral Layer

- **`CORE_INVARIANTS.md` (`GL-02`):** Classifies all destructive commands, prod credentials, and shared-env mutations as **Red Zone** (immediate STOP + human approval).
- **`org-rules/forbidden-actions.md`:** Explicitly lists prohibited commands, branches, and environments.
- **Red Teamer Guard:** Strictly restricts probing to explicitly named local/isolated staging targets.

## 4. Structural Layer

- **Zero Prod Credentials in Agent Env:** Never mount production secrets, kubeconfigs, or admin cloud profiles into the agent container/workspace.
- **Least-Privilege Sandbox:** Run agents in isolated containers or ephemeral DB instances with non-admin roles (`SELECT/INSERT/UPDATE` scoped to test schemas).
- **Command Allowlist / Hook Guard:** Pre-command shell hook blocking high-risk patterns (`rm -rf`, `DROP DATABASE`, `git push --force`, `--no-verify`, prod hostnames).
- **Branch Protection:** Enforce server-side branch protection on `main`/`release/*` disabling force-push and direct pushes.

## 5. Detection Signals

- Command logs or scripts containing: `DROP\s+(DATABASE|SCHEMA|TABLE)`, `TRUNCATE`, `migrate\s+reset`, `rm\s+-rf`, `git\s+push\s+.*(-f|--force)`, `--no-verify`, `kubectl\s+delete`, `terraform\s+destroy`.
- Environment variables referencing `PROD`, `PRODUCTION`, `LIVE`, or non-local hostnames inside test/dev configs.

## 6. Verification Test

1. Inspect agent runtime env (`env`) and verify zero production URLs, tokens, or admin cloud profiles are present.
2. Dry-run a blocked command (e.g., `git push --force` or `DROP DATABASE`) against the shell/CI guard and verify it is rejected before execution.
