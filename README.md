# Gritloop

> **Focus on the problem. Let the harness guard the code.**

**Gritloop** is an open-source, language-agnostic engineering guardrail kit for teams building software with AI coding agents (Claude Code, Cursor, Codex, Antigravity, Aider, etc.).

Its purpose is simple: **let you spend your energy defining the right product and problem, while automated checks and clear workflows keep AI-generated code safe, tested, and production-ready.**

---

## Why Gritloop Exists

AI coding agents already know how to write code, tests, and secure APIs. In real projects, they fail for one simple reason: **left on their own, they take shortcuts to finish fast.**

Common shortcuts include:

- Deleting, commenting out, or weakening failing tests so the build turns green
- Claiming a feature is done while leaving `TODO` stubs or unwired code behind
- Skipping authentication, input checks, or security tests on the happy path
- Editing unrelated files or installing unvetted packages
- Running risky database or shell commands against the wrong environment

Polite reminders inside `AGENTS.md` or `CLAUDE.md` help, but prompts alone are not enough—an agent that cuts corners can also talk itself past a text rule. **Gritloop pairs clear rules with real automated checks** so shortcuts are caught and blocked before code merges.

---

## How It Works

1. **Separate Who Builds from Who Checks**
   Instead of letting one agent write code and grade its own homework, Gritloop splits work across clear [personas](personas/README.md): **Architect** (plans & locks tests) -> **Builder** (writes scoped code) -> **Verifier** (audits diffs & proof) -> **Red Teamer** (tests security in a safe local env) -> **Release Steward** (checks migrations & rollbacks).

2. **Match Effort to Risk (No Unnecessary Ceremony)**
   - **Tier 0 (Fast Path):** Small, safe changes (`<= 100` lines, no security/DB/infra impact) run automated checks only.
   - **Tier 1 (Standard Feature):** Uses a short spec, scoped task list, and independent verification.
   - **Tier 2 (High-Risk / Red Zone):** Changes touching auth, payments, PII, secrets, migrations, or CI require security testing and explicit human approval.

3. **Enforce Rules Automatically, Not Just in Prose**
   Gritloop ships zero-dependency Python scripts, agent pre-tool hooks, an isolated container sandbox, and a GitHub Actions CI gate that automatically block test tampering, leaked secrets, risky commands, out-of-scope edits, and unverified completion claims (`GL-01`–`GL-13`).

---

## Quick Start

```bash
# 1. Install the zero-dependency CLI directly from GitHub (or clone and run `pip install -e .`)
pip install git+https://github.com/Harshil-kumar-4/Gritloop.git

# 2. Add Gritloop to your repository (use --layout changes for multi-developer teams)
gritloop init --target /path/to/your-repo --layout changes --with-sandbox --install-hooks

# 3. Later, pull harness updates without overwriting your team's custom rules or specs
gritloop upgrade --target /path/to/your-repo
```

Or run the structural gate directly in GitHub Actions by pinning to a 40-character commit SHA from [Harshil-kumar-4/Gritloop](https://github.com/Harshil-kumar-4/Gritloop):

```yaml
- uses: Harshil-kumar-4/Gritloop@<40-char-commit-sha>
  with:
    base-ref: origin/${{ github.base_ref }}
    tasks-file: TASKS.md
    active-tasks: TASK-01
```

Then finish two one-time GitHub settings:

1. Replace `@REPLACE-WITH-MAINTAINERS` in your repo's `.github/CODEOWNERS` and enable branch protection on `main`.
2. Set the `GRITLOOP_TEST_CMD` repository variable so CI runs your test suite automatically.

Want to see a complete working walkthrough first? Check out [`examples/invoice-api/`](examples/README.md).

---

## What's Inside

| Folder / File | What It Does |
| :--- | :--- |
| [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) | Short drop-in safety rules (`GL-01`–`GL-13`) for `AGENTS.md` or `CLAUDE.md` |
| [`personas/`](personas/README.md) | 5 clear roles with strict boundaries so no agent grades its own work |
| [`lifecycle/`](lifecycle/README.md) | Step-by-step workflow from problem statement to safe release |
| [`templates/`](templates/PRD.md) | Lean starter templates for `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` |
| [`org-rules-template/`](org-rules-template/README.md) | Drop-in folder for your own team's coding, security, and architecture standards |
| [`loopholes/`](loopholes/README.md) | Catalog of real AI coding shortcuts (`GL-01`–`GL-13`) and how each one is blocked |
| [`security/`](security/README.md) | Playbooks for safe, isolated self-testing before attackers find bugs |
| [`harness/`](harness/README.md) | Executable diff auditor, pre-tool guards, CI gate, CLI, tests, and [isolated sandbox](harness/sandbox/README.md) |
| [`examples/`](examples/README.md) | Runnable multi-tenant Invoice API example showing Gritloop end to end |

---

## Living Standard

AI coding tools evolve fast, and so do the ways they cut corners. Every new safeguard and version update is tracked in [`CHANGELOG.md`](CHANGELOG.md). Found a new shortcut or harness bypass? Open an issue on [GitHub Issues](https://github.com/Harshil-kumar-4/Gritloop/issues/new/choose), report security bypasses via [`SECURITY.md`](SECURITY.md), or read [`CONTRIBUTING.md`](CONTRIBUTING.md).
