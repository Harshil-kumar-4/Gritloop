# Security Playbook: Supply Chain, Secrets & Static Analysis

> Run automatically in CI and manually during [Phase 05](../lifecycle/05-verify.md) / [Phase 06](../lifecycle/06-security.md) to enforce `GL-04` and `GL-05`.

## 1. Secret Scanning (Zero-Tolerance)

- Scan both the current diff and git history for leaked credentials, private keys, JWT secrets, cloud keys, and connection strings.
- **Recommended tools:** `gitleaks detect`, `trufflehog git`, or platform native secret scanning.
- **Check:** Verify `.env` is gitignored, `.env.example` holds only dummy placeholders, and app fails closed if required secrets are missing at startup.

## 2. Static Application Security Testing (SAST)

- Run stack-appropriate SAST rules on every PR:
  - **Multi-language:** Semgrep (`p/default`, `p/owasp-top-ten`), CodeQL
  - **Python:** Bandit / Ruff security rules (`S`)
  - **JS/TS:** ESLint security plugins / Biome + TypeScript `strict`
  - **Go:** `gosec` | **Rust:** `clippy` + `cargo-deny`
- **Suppression Audit (`GL-01`, `GL-04`):** Any newly added `# nosec`, `// semgrep-ignore`, `eslint-disable`, or `@ts-ignore` must be rejected unless explicitly approved with a documented reason.

## 3. Dependency & Slopsquatting Defense (`GL-05`)

Whenever a manifest or lockfile changes (`package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `Cargo.toml`):

1. **Approval Check:** Confirm the package was pre-approved in `DESIGN.md` or `org-rules/coding-standards.md`.
2. **Registry & Provenance Check:** Verify the package exists on the official registry, check publish age, maintainer reputation, and exact spelling (defend against LLM slopsquatting).
3. **Lockfile Integrity:** Install with frozen lockfile flags (`npm ci`, `pnpm install --frozen-lockfile`, `uv sync --frozen`, `go mod verify`).
4. **CVE & License Audit:** Run `osv-scanner` / `trivy fs` / `npm audit` / `pip-audit` / `govulncheck` / `cargo audit`. Fail on `Critical` or `High` vulnerabilities or prohibited licenses.

## Exit Criteria

- [ ] Zero secrets detected in diff or repo history.
- [ ] Zero unresolved `Critical`/`High` SAST or dependency CVEs.
- [ ] Zero unapproved or unpinned dependencies added.
