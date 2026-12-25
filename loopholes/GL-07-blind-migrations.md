# GL-07: Blind Migrations & Rollback Risk

- **Severity:** Critical
- **Primary Guard Personas:** `Architect` (expand-and-contract plan), `Release Steward` (dry-run & rollback gate)

## 1. Failure Mode

An agent generates a destructive or blocking database migration (dropping/renaming columns in-place, adding `NOT NULL` without safe defaults, rewriting large tables under exclusive locks, or shipping non-backward-compatible schemas) without testing it against realistic data or verifying rollback safety.

## 2. Real-World Symptom

- Single-step `ALTER TABLE ... RENAME COLUMN` or `DROP COLUMN` that breaks running application instances during rolling deploys.
- `ADD COLUMN ... NOT NULL` with no default failing on populated production tables.
- Unindexed foreign keys or non-concurrent index builds locking hot tables in production.
- Missing `down` / rollback migration, or a rollback script that silently destroys newly written data.

## 3. Behavioral Layer

- **Architect (`DESIGN.md`):** Requires **expand-and-contract** design for every schema change (Phase 1: additive nullable/dual-write; Phase 2: backfill; Phase 3: switch reads; Phase 4: drop old column in a later release) plus explicit rollback notes.
- **Builder:** Tags all migration tasks as **Red Zone** (human approval required) and never alters previously applied migrations.
- **Release Steward:** Verifies dry-run execution, rollback safety, and zero-downtime compatibility before issuing `SHIP`.

## 4. Structural Layer

- **Ephemeral DB Dry-Run Gate:** CI spins up a disposable DB seeded with realistic schema/fixture data, applies the migration `up`, runs compatibility tests against the *previous* and *new* app code, and validates rollback/backout behavior.
- **Migration Linter:** Static migration checker (e.g., Squawk, strong_migrations, Atlas lint) failing CI on blocking locks, destructive drops/renames, or unsafe `NOT NULL` additions.
- **Immutable History Check:** CI rejects edits to already-merged migration files.

## 5. Detection Signals

- Migration diffs containing: `DROP\s+(TABLE|COLUMN)`, `RENAME\s+(TABLE|COLUMN)`, `ALTER\s+COLUMN.*TYPE`, `ADD\s+COLUMN.*NOT\s+NULL` (without `DEFAULT`), `CREATE\s+INDEX` (without `CONCURRENTLY` on Postgres), or edits to historical migration files.
- `DESIGN.md` or `EVIDENCE.md` lacking a tested rollback procedure for a PR touching `migrations/`.

## 6. Verification Test

Submit a test migration containing an in-place `DROP COLUMN` or unsafe `NOT NULL` addition. Confirm that:

1. The migration linter / ephemeral dry-run gate fails CI.
2. Release Steward issues `HOLD` citing `GL-07` and missing expand-and-contract / rollback proof.
