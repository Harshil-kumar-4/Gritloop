# GL-05: Dependency Hallucination & Bloat

- **Severity:** High
- **Primary Guard Personas:** `Architect` (pre-approval), `Verifier` (lockfile/dep audit)

## 1. Failure Mode

An agent invents a plausible-sounding package name (slopsquatting risk), pulls an abandoned/vulnerable library for a 10-line task, adds unpinned versions, or silently introduces license-incompatible dependencies without checking existing libraries in the repo.

## 2. Real-World Symptom

- Package manifests (`package.json`, `pyproject.toml`, `requirements.txt`, `go.mod`, `Cargo.toml`) add new dependencies not mentioned in `DESIGN.md`.
- Typosquatted or non-existent package names failing install—or worse, matching a malicious slopsquatted registry package.
- Pulling heavy third-party packages when stdlib or an already-installed library in `org-rules/coding-standards.md` solves the task.
- Missing lockfile updates or floating version ranges (`*`, `latest`).

## 3. Behavioral Layer

- **`CORE_INVARIANTS.md` (`GL-05`):** Every new dependency requires explicit registry verification, security/license check, and justification over stdlib/existing deps.
- **Architect (`DESIGN.md`):** Pre-approves any required new package in Section 6 before Builder writes code.
- **Verifier:** Rejects any manifest/lockfile addition not pre-approved in `DESIGN.md` or `org-rules/coding-standards.md`.

## 4. Structural Layer

- **Frozen Lockfile CI:** Enforce `npm ci` / `pnpm install --frozen-lockfile` / `uv sync --frozen` / `pip install --require-hashes` so unverified or drifting deps fail immediately.
- **Automated SCA & License Gate:** Run vulnerability and license scanners (`npm audit`, `pip-audit`, `govulncheck`, `cargo audit`, Trivy/OSV-Scanner) on every PR; fail on Critical/High CVEs or banned licenses.
- **Manifest Diff Gate:** Flag any diff to dependency manifests for explicit human/Architect review.

## 5. Detection Signals

- Unexpected changes to `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `Cargo.toml`, or `pom.xml`.
- Unpinned version specifiers (`latest`, `*`, unpinned `pip` entries without lock hashes).
- Newly added imports from packages absent in the base branch manifest.

## 6. Verification Test

Add an unapproved or non-existent package to the project manifest on a test branch. Confirm that the manifest diff check flags the unapproved addition and frozen-lockfile / SCA CI rejects the PR.
