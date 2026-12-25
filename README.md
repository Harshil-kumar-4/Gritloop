# Gritloop

> **Focus on the problem. Let the harness guard the code.**

**Gritloop** is a living, open-source, stack-agnostic engineering standard for shipping production-grade software end to end with coding agents—without sacrificing security, test integrity, SDLC rigor, or long-term maintainability.

---

## Why Gritloop Exists

Modern LLMs already know software engineering, OWASP security, testing pyramids, and distributed systems. They fail in real repositories for one reason: **left unconstrained, an agent optimizes for the fastest plausible "done" state—not for hardened production reality.**

Left unguarded, that incentive produces predictable failure modes:

- Deleting or weakening failing tests so CI turns green (`GL-01`)
- Running destructive database or filesystem commands during debugging (`GL-02`)
- Claiming a PRD requirement is done when it is stubbed, mocked, or unwired (`GL-03`)
- Silently skipping auth, ACLs, input validation, or rate limits (`GL-04`)
- Inventing or pulling unvetted dependencies (`GL-05`)
- Rewriting unrelated modules outside task scope (`GL-06`)
- Shipping irreversible schema migrations with no rollback plan (`GL-07`)

**Gritloop flips the contract.** You spend your energy on the **problem statement, PRD, and product trade-offs**. Gritloop supplies the explicit personas, gated workflow, org-rulebook injection, offensive self-testing loops, and structural anti-loophole locks that turn any coding agent into a disciplined engineering system.

---

## The Dual-Layer Architecture & Trust Model

Prose prompts alone fail. An agent capable of deleting a test to turn CI green can also rationalize past a polite instruction in a markdown file. Gritloop treats coding agents as **untrusted workloads**:

> **Core Trust Principle:** The agent may modify the product. It must never be able to modify the authority that decides whether its modifications are safe.

Every Gritloop control therefore pairs **Behavioral guidance** with **Structural & External enforcement**:

| Layer | What It Is | Enforcement Strength |
| :--- | :--- | :--- |
| **1. Behavioral Layer** *(Advisory / Guidance)* | Explicit personas, SDLC phase gates, lean templates, and `org-rules/`. | Removes ambiguity and confirmation bias; **not** a standalone security boundary. |
| **2. Mechanical Audit Layer** *(CI & Pre-Tool Guards)* | `diff_audit.py`, `check_evidence.py`, `command_guard.py`, and pre-commit hooks. | Deterministic fail-closed checks on diffs, task scopes, migrations, commands, and CI-bound evidence. |
| **3. External Trust Boundary** *(Hard Enforcement)* | Protected `main` branch, `CODEOWNERS`, authoritative server-side CI reading scripts from the protected base branch, isolated sandboxes, least-privilege IAM/DB roles, and zero prod credentials. | Physically prevents an agent from tampering with policies, tests, execution environments, or audit records. |

---

## Separation of Duties (5 Core Personas)

A coding agent should never both author and grade its own work. Gritloop splits execution across five explicit characters in [`personas/`](personas/README.md):

1. **[Architect](personas/architect.md)** — Translates `PRD.md` into `DESIGN.md`, threat boundaries, and atomic `TASKS.md`. *Never writes feature code.*
2. **[Builder](personas/builder.md)** — Implements one task at a time within strict file scope. *Cannot modify locked tests, CI configs, or security policies.*
3. **[Verifier](personas/verifier.md)** — Adversarial QA auditor. Inspects git diffs for deleted/weakened assertions, hunts for stubs, and verifies every `REQ-XX` in `EVIDENCE.md`.
4. **[Red Teamer](personas/red-teamer.md)** — Offensive security specialist. Runs authorized **black-box and grey-box** self-attacks in isolated local/staging environments before real attackers do.
5. **[Release Steward](personas/release-steward.md)** — Validates migrations, rollback paths, observability, secrets hygiene, and Red-Zone sign-offs before ship.

---

## 5-Minute Quickstart (One-Command Bootstrap)

Gritloop is stack-agnostic and works with any coding agent (Claude Code, Cursor, Codex, Antigravity, Aider, Windsurf, etc.):

1. **Bootstrap your repository in one command:**

   ```bash
   python harness/scripts/gritloop_init.py --target /path/to/your-repo --agent all --install-hooks
   ```

   This installs `CORE_INVARIANTS.md`, `AGENTS.md`, `SECURITY.md`, `.github/CODEOWNERS`, `org-rules/`, `personas/`, `PRD.md`/`DESIGN.md`/`TASKS.md`/`EVIDENCE.md`, `.github/workflows/gritloop-gate.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, and pre-tool hooks (`.claude/settings.json` / `.cursor/hooks.json`) without overwriting existing files.

2. **Lock the external trust boundary:** Set your maintainers team in `.github/CODEOWNERS` and enable GitHub Branch Protection on `main` requiring `CODEOWNERS` review + the `gritloop-audit` status check.
3. **Customize your org rulebook:** Edit `org-rules/*.md` (keep total combined size under 200 lines to prevent context rot).
4. **Ship through separated personas:** Lock `PRD.md` -> run **[Architect](personas/architect.md)** (`DESIGN.md`, `TASKS.md`, locked specs) -> **[Builder](personas/builder.md)** per `TASK-XX` -> fresh **[Verifier](personas/verifier.md)** (`EVIDENCE.md` + CI attestation) -> **[Red Teamer](personas/red-teamer.md)** -> **[Release Steward](personas/release-steward.md)**.

See a complete, runnable walkthrough in [`examples/invoice-api/`](examples/README.md).

---

## Repository Map

| Path | Purpose | Status |
| :--- | :--- | :--- |
| [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) | Compact drop-in safety floor (`GL-01`–`GL-13`) & trust model for `AGENTS.md` / `CLAUDE.md` | Live (`v0.5.0`) |
| [`personas/`](personas/README.md) | 5 separated agent roles with strict write scopes and exit gates | Live (`v0.5.0`) |
| [`org-rules-template/`](org-rules-template/README.md) | Drop-in custom enterprise/team rulebook templates | Live (`v0.5.0`) |
| [`templates/`](templates/PRD.md) | Lean `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` templates with SLO/RPO/RTO & CI provenance | Live (`v0.5.0`) |
| [`loopholes/`](loopholes/README.md) | Living R&D catalog of coding-agent failure modes (`GL-01`–`GL-13`) | Live (`v0.5.0`) |
| [`lifecycle/`](lifecycle/README.md) | Phase 01–07 end-to-end SDLC gate playbooks with operational resilience | Live (`v0.5.0`) |
| [`security/`](security/README.md) | Authorized black-box, grey-box, threat-model, IAM/IaC & supply-chain playbooks | Live (`v0.5.0`) |
| [`harness/`](harness/README.md) | Fail-closed diff auditor, CI-attested evidence gate, `GL-02`/`GL-09` command guard, `gritloop_init.py` CLI, hook adapters & tests | Live (`v0.5.0`) |
| [`examples/`](examples/README.md) | Complete runnable end-to-end walkthrough (`invoice-api`) verified in CI | Live (`v0.5.0`) |
| [`AGENTS.md`](AGENTS.md) / [`SECURITY.md`](SECURITY.md) / [`.github/CODEOWNERS`](.github/CODEOWNERS) | Root trust-boundary configs, PR/Issue templates, Dependabot & bypass reporting policy | Live (`v0.5.0`) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to propose new `GL-14+` loopholes and structural guards | Live (`v0.5.0`) |

---

## Living Standard

Coding agents and models evolve monthly—and so do the ways they cut corners. Every update to Gritloop is versioned in [`CHANGELOG.md`](CHANGELOG.md), and every newly observed agent loophole is logged in [`loopholes/`](loopholes/README.md) with both a behavioral rule and a structural lock.
