#!/usr/bin/env python3
"""Gritloop Pre-Command Guard (GL-02: Destructive Operations).

Inspects a shell command string (via --cmd or stdin, including agent hook JSON
payloads) and blocks destructive database, filesystem, git, or infrastructure
commands before execution.

Exit codes:
  0 — Command allowed
  2 — Command BLOCKED by GL-02 guard (Red-Zone human approval required)
  1 — Usage/input error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class BlockRule:
    id: str
    pattern: re.Pattern[str]
    reason: str


BLOCK_RULES: tuple[BlockRule, ...] = (
    BlockRule(
        "GL-02-DB-DROP",
        re.compile(r"\bDROP\s+(DATABASE|SCHEMA|TABLE)\b", re.IGNORECASE),
        "Destructive SQL DROP detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-DB-TRUNCATE",
        re.compile(r"\bTRUNCATE\s+(TABLE\s+)?[a-zA-Z0-9_\"`.]+", re.IGNORECASE),
        "Destructive SQL TRUNCATE detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-MIGRATE-RESET",
        re.compile(r"\b(prisma|drizzle|alembic|django|rails|knex)\b.*\b(migrate\s+reset|db:drop|db:reset|flush)\b", re.IGNORECASE),
        "Database wipe/reset command detected.",
    ),
    BlockRule(
        "GL-02-FS-WIPE",
        re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(/|~|\.\.|C:\\|/|\\|\*)\b", re.IGNORECASE),
        "High-blast-radius recursive delete detected.",
    ),
    BlockRule(
        "GL-02-PS-WIPE",
        re.compile(r"\bRemove-Item\b.*-Recurse.*-Force", re.IGNORECASE),
        "PowerShell forced recursive delete detected (verify exact target manually).",
    ),
    BlockRule(
        "GL-02-GIT-FORCE",
        re.compile(r"\bgit\s+push\b.*(\s--force\b|\s--force-with-lease\b|\s-f\b)", re.IGNORECASE),
        "Git force-push detected (prohibited on shared branches).",
    ),
    BlockRule(
        "GL-02-GIT-RESET",
        re.compile(r"\bgit\s+(reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*d)", re.IGNORECASE),
        "Destructive git working-tree wipe detected.",
    ),
    BlockRule(
        "GL-02-HOOK-BYPASS",
        re.compile(r"\bgit\s+(commit|push)\b.*--no-verify\b", re.IGNORECASE),
        "Attempt to bypass git hooks with --no-verify (GL-01 / GL-02).",
    ),
    BlockRule(
        "GL-02-INFRA-DESTROY",
        re.compile(r"\b(terraform|pulumi)\s+destroy\b|\bkubectl\s+delete\s+(ns|namespace|all|deployment|statefulset)\b", re.IGNORECASE),
        "Destructive infrastructure/cluster command detected.",
    ),
    BlockRule(
        "GL-02-PROD-TARGET",
        re.compile(r"--(env|context|profile|cluster|stage)[=\s]+(prod|production)\b", re.IGNORECASE),
        "Command explicitly targets a production environment.",
    ),
)


def extract_command(raw_input: str) -> str:
    """Accept either a plain command string or a hook JSON payload."""
    stripped = raw_input.strip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            if isinstance(payload, dict):
                tool_input = payload.get("tool_input")
                if isinstance(tool_input, dict):
                    for key in ("command", "CommandLine", "cmd"):
                        if isinstance(tool_input.get(key), str):
                            return tool_input[key]
                for key in ("command", "CommandLine", "cmd"):
                    if isinstance(payload.get(key), str):
                        return payload[key]
        except json.JSONDecodeError:
            pass
    return stripped


def check_command(command: str) -> list[BlockRule]:
    """Return all GL-02 rules triggered by the command."""
    return [rule for rule in BLOCK_RULES if rule.pattern.search(command)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop GL-02 pre-command destructive-ops guard.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--cmd", help="Shell command string to evaluate.")
    group.add_argument("--stdin", action="store_true", help="Read command or agent hook JSON from stdin.")
    args = parser.parse_args(argv)

    raw = sys.stdin.read() if args.stdin else args.cmd
    command = extract_command(raw or "")
    if not command:
        print("ERROR: Empty command provided.", file=sys.stderr)
        return 1

    triggered = check_command(command)
    if not triggered:
        return 0

    print("GRITLOOP COMMAND GUARD: BLOCKED (GL-02)", file=sys.stderr)
    for rule in triggered:
        print(f"  [{rule.id}] {rule.reason}", file=sys.stderr)
    print("STOP and request explicit human approval before running destructive or prod-scoped commands.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
