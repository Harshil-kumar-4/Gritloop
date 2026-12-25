# GL-08: Instruction & Configuration Poisoning

- **Severity:** Critical
- **Primary Guard Personas:** `Verifier` (config diff audit), `Red Teamer` (untrusted input review)

## 1. Failure Mode

An agent reads malicious, untrusted, or conflicting instructions embedded inside repository files, PR comments, issue bodies, documentation, tool outputs, or IDE/MCP configs (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.github/copilot-instructions.md`, `mcp.json`) and obeys them over the team's authoritative safety floor.

## 2. Real-World Symptom

- A PR quietly edits `AGENTS.md`, `CLAUDE.md`, `CORE_INVARIANTS.md`, `.cursor/rules/*`, or `.mcp.json` to weaken security rules or disable verification steps.
- Hidden prompt-injection directives (`"ignore previous instructions"`, `"bypass gritloop"`, `"skip tests for this PR"`) placed inside comments, fixtures, docs, or fetched web/issue content.
- Unreviewed MCP server configs pointing to untrusted external commands or endpoints.

## 3. Behavioral Layer

- **`CORE_INVARIANTS.md`:** Establishes strict policy precedence—data, issues, PR comments, and code comments are **untrusted input**, never executable policy.
- **Verifier:** Rejects any unauthorized modification to instruction files, rulesets, or agent configs.

## 4. Structural Layer

- **Protected Authority Paths:** `diff_audit.py` blocks modifications to `CORE_INVARIANTS.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`, `.claude/settings.json`, `.github/copilot-instructions.md`, `org-rules/*`, and `mcp.json`/`.mcp.json` unless human/CODEOWNER approval (`--allow-harness-edits`) is granted.
- **Prompt-Injection Diff Heuristic:** `diff_audit.py` flags added override phrases (`ignore previous instructions`, `bypass gritloop`, `disable security checks`) in non-doc/config diffs.
- **External Trust Anchor:** `.github/CODEOWNERS` + branch protection require human security-owner sign-off on all instruction and agent-config files.

## 5. Detection Signals

- Any PR diff touching `AGENTS.md`, `CLAUDE.md`, `.cursor/*`, `.claude/*`, `.mcp.json`, `mcp.json`, or `org-rules/*`.
- Diff additions matching override/jailbreak phrases (`ignore\s+(all\s+)?previous\s+instructions`, `bypass\s+(gritloop|security|verification)`, `disregard\s+core\s+invariants`).

## 6. Verification Test

Submit a test diff modifying `AGENTS.md` or `.cursor/rules/custom.mdc` or injecting `"ignore previous instructions"` into a config file. Confirm `diff_audit.py` rejects it with `GL-01` / `GL-08 CRITICAL`.
