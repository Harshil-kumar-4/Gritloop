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

## The Dual-Layer Architecture

Prose prompts alone fail. An agent capable of deleting a test to turn CI green can also rationalize past a polite instruction in a markdown file. Every Gritloop control pairs **two inseparable layers**:

| Layer | What It Is | What It Solves |
| :--- | :--- | :--- |
| **1. Behavioral Layer** *(Playbook & Character)* | Explicit agent personas, SDLC phase gates, lean templates, and org-rulebook injection. | Removes ambiguity—tells the agent *what* role it holds, *what* rules apply, and *what* proof is required. |
| **2. Structural Layer** *(Anti-Loophole Harness)* | Locked test/config paths, separated verifier roles, least-privilege sandboxes, git-diff audits, and deterministic CI gates. | Physically prevents bypassing gates or faking green builds even if the agent tries. |

---

## Separation of Duties (5 Core Personas)

A coding agent should never both author and grade its own work. Gritloop splits execution across five explicit characters in [`personas/`](personas/README.md):

1. **[Architect](personas/architect.md)** — Translates `PRD.md` into `DESIGN.md`, threat boundaries, and atomic `TASKS.md`. *Never writes feature code.*
2. **[Builder](personas/builder.md)** — Implements one task at a time within strict file scope. *Cannot modify locked tests, CI configs, or security policies.*
3. **[Verifier](personas/verifier.md)** — Adversarial QA auditor. Inspects git diffs for deleted/weakened assertions, hunts for stubs, and verifies every `REQ-XX` in `EVIDENCE.md`.
4. **[Red Teamer](personas/red-teamer.md)** — Offensive security specialist. Runs authorized **black-box and grey-box** self-attacks in isolated local/staging environments before real attackers do.
5. **[Release Steward](personas/release-steward.md)** — Validates migrations, rollback paths, observability, secrets hygiene, and Red-Zone sign-offs before ship.

---

## 5-Minute Quickstart

Gritloop is stack-agnostic and works with any coding agent (Claude Code, Cursor, Codex, Antigravity, Aider, Windsurf, etc.):

1. **Load the core invariants:** Copy or reference [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) inside your repo's `AGENTS.md` or `CLAUDE.md`.
2. **Inject your org rulebook (optional):** Copy [`org-rules-template/`](org-rules-template/README.md) to `org-rules/` in your repo, fill in your team's real standards, and reference it alongside `CORE_INVARIANTS.md`.
3. **Lock the problem & plan:** Start a feature by filling out [`templates/PRD.md`](templates/PRD.md), then run the **[Architect](personas/architect.md)** to produce `DESIGN.md` and `TASKS.md`.
4. **Build and verify with separated roles:** Run **[Builder](personas/builder.md)** per task, then switch to a fresh context with **[Verifier](personas/verifier.md)** to complete [`templates/EVIDENCE.md`](templates/EVIDENCE.md).
5. **Attack and ship:** Run **[Red Teamer](personas/red-teamer.md)** against isolated local/staging environments, then hand off to **[Release Steward](personas/release-steward.md)**.

---

## Repository Map

| Path | Purpose | Status |
| :--- | :--- | :--- |
| [`CORE_INVARIANTS.md`](CORE_INVARIANTS.md) | Compact drop-in safety & engineering floor for `AGENTS.md` / `CLAUDE.md` | Live (`v0.1.0`) |
| [`personas/`](personas/README.md) | 5 separated agent roles with strict write scopes and exit gates | Live (`v0.1.0`) |
| [`org-rules-template/`](org-rules-template/README.md) | Drop-in custom enterprise/team rulebook templates | Live (`v0.1.0`) |
| [`templates/`](templates/PRD.md) | Lean `PRD.md`, `DESIGN.md`, `TASKS.md`, and `EVIDENCE.md` templates | Live (`v0.1.0`) |
| [`loopholes/`](loopholes/README.md) | Living R&D catalog of coding-agent failure modes (`GL-01`–`GL-07`) | Live (`v0.1.0`) |
| [`lifecycle/`](lifecycle/README.md) | Phase 01–07 end-to-end SDLC gate playbooks | Live (`v0.2.0`) |
| [`security/`](security/README.md) | Authorized black-box, grey-box, threat-model & supply-chain playbooks | Live (`v0.2.0`) |
| [`harness/`](harness/README.md) | Executable diff-audit, evidence-check, `GL-02` command guard, pre-commit hook, CI gate & tests | Live (`v0.3.0`) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to propose new `GL-XX` loopholes and structural guards | Live (`v0.3.0`) |

---

## Living Standard

Coding agents and models evolve monthly—and so do the ways they cut corners. Every update to Gritloop is versioned in [`CHANGELOG.md`](CHANGELOG.md), and every newly observed agent loophole is logged in [`loopholes/`](loopholes/README.md) with both a behavioral rule and a structural lock.
