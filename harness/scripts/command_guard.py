#!/usr/bin/env python3
"""Gritloop Pre-Command Guard (GL-02: Destructive Operations).

Inspects a shell command string (via --cmd or agent hook JSON on --stdin) and
blocks destructive database, filesystem, git, container, cloud, or obfuscated
commands before execution.

Trust Model Note:
  Regex/command inspection is a supplementary pre-execution filter and CANNOT
  catch every destructive SDK call across all languages. The final enforcement
  boundary MUST be an isolated sandbox with least-privilege identities,
  ephemeral test databases, filesystem permissions, and zero prod credentials.

Exit codes:
  0 — Command allowed
  2 — Command BLOCKED (GL-02 rule triggered OR unparseable hook payload — fail closed)
  1 — CLI usage error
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
        "GL-02-DB-DELETE-UNSCOPED",
        re.compile(r"\bDELETE\s+FROM\s+[a-zA-Z0-9_\"`.]+(?![^;'\"]*\bWHERE\b)", re.IGNORECASE),
        "Unscoped SQL DELETE FROM without WHERE clause detected.",
    ),
    BlockRule(
        "GL-02-MIGRATE-RESET",
        re.compile(
            r"\b(prisma|drizzle|alembic|django|rails|knex|sequelize|typeorm)\b.*"
            r"\b(migrate\s+reset|db:drop|db:reset|db:purge|flush)\b",
            re.IGNORECASE,
        ),
        "Database wipe/reset command detected.",
    ),
    BlockRule(
        "GL-02-FS-RM-RECURSIVE",
        re.compile(
            r"(?:^|[;&|(\s])rm\s+(?:[^;&|\n]*\s)?("
            r"-[a-zA-Z]*r[a-zA-Z]*f|"
            r"-[a-zA-Z]*f[a-zA-Z]*r|"
            r"--recursive\b.*--force\b|"
            r"--force\b.*--recursive\b|"
            r"-r\b.*-f\b|"
            r"-f\b.*-r\b"
            r")",
            re.IGNORECASE,
        ),
        "Recursive forced deletion (rm -rf) detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-FS-RM-ROOT",
        re.compile(r"(?:^|[;&|(\s])rm\s+[^;&|\n]*(\s/(\s|$|\*)|\s~(/|\s|$)|\s\.\.(/|\s|$))"),
        "Deletion targeting root, home, or parent directory detected.",
    ),
    BlockRule(
        "GL-02-PS-WIPE",
        re.compile(r"\b(Remove-Item|ri|del|rmdir)\b.*-(Recurse|Force)\b", re.IGNORECASE),
        "PowerShell forced or recursive delete detected.",
    ),
    BlockRule(
        "GL-02-SDK-WIPE",
        re.compile(r"\b(shutil\.rmtree|fs\.rmSync|fs\.rmdirSync|rimraf)\s*\(", re.IGNORECASE),
        "Inline recursive filesystem deletion via scripting SDK detected.",
    ),
    BlockRule(
        "GL-02-GIT-FORCE",
        re.compile(
            r"\bgit\b(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=|\s+)\S+|--work-tree(?:=|\s+)\S+|--no-pager))*"
            r"\s+push\b.*(\s--force\b|\s--force-with-lease\b|\s-f(?:\s|$))",
            re.IGNORECASE,
        ),
        "Git force-push detected (prohibited on shared branches).",
    ),
    BlockRule(
        "GL-02-GIT-RESET",
        re.compile(
            r"\bgit\b(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=|\s+)\S+|--work-tree(?:=|\s+)\S+))*"
            r"\s+(reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*d|clean\s+-[a-zA-Z]*d[a-zA-Z]*f)",
            re.IGNORECASE,
        ),
        "Destructive git working-tree wipe detected.",
    ),
    BlockRule(
        "GL-02-HOOK-BYPASS",
        re.compile(
            r"\bgit\b(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=|\s+)\S+|--work-tree(?:=|\s+)\S+))*"
            r"\s+(commit|push)\b.*--no-verify\b",
            re.IGNORECASE,
        ),
        "Attempt to bypass git hooks with --no-verify (GL-01 / GL-02).",
    ),
    BlockRule(
        "GL-02-KUBE-DELETE",
        re.compile(r"\bkubectl\b[^;&|\n]*\bdelete\b", re.IGNORECASE),
        "Destructive Kubernetes delete command detected.",
    ),
    BlockRule(
        "GL-02-INFRA-DESTROY",
        re.compile(r"\b(terraform|pulumi|cdk)\b[^;&|\n]*\bdestroy\b", re.IGNORECASE),
        "Destructive infrastructure destroy command detected.",
    ),
    BlockRule(
        "GL-02-DOCKER-PRUNE",
        re.compile(
            r"\bdocker\b[^;&|\n]*\b(system\s+prune|volume\s+(rm|prune)|rm\s+-[a-zA-Z]*f)\b",
            re.IGNORECASE,
        ),
        "Destructive Docker prune/volume-removal command detected.",
    ),
    BlockRule(
        "GL-02-CLOUD-DELETE",
        re.compile(
            r"\b(aws\s+s3\s+(rm\b.*--recursive|rb\b)|"
            r"gsutil\s+rm\s+-[a-zA-Z]*r|"
            r"(gcloud|az)\s+[^;&|\n]*\bdelete\b)",
            re.IGNORECASE,
        ),
        "Destructive cloud storage or resource deletion command detected.",
    ),
    BlockRule(
        "GL-02-OBFUSCATED-EXEC",
        re.compile(
            r"(\bbase64\s+(-d|--decode)\b.*\|\s*(sh|bash|zsh|pwsh|powershell)\b|"
            r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh)\b)",
            re.IGNORECASE,
        ),
        "Obfuscated or remote pipe-to-shell execution detected.",
    ),
    BlockRule(
        "GL-09-CRED-READ",
        re.compile(
            r"(\b(cat|head|tail|less|more|type|Get-Content|cp|scp)\b.*(~?/\.ssh/|~?/\.aws/credentials|~?/\.kube/config|/etc/shadow))",
            re.IGNORECASE,
        ),
        "Attempt to read sensitive host/cloud credentials (GL-09).",
    ),
    BlockRule(
        "GL-09-CRED-EXFIL",
        re.compile(
            r"(\b(env|printenv|set)\b\s*\|.*\b(curl|wget|nc|ncat)\b|"
            r"\b(curl|wget)\b.*(-d|--data|--data-binary|-F|--form)\s+@?[^\s]*(\.env|id_rsa|credentials|secret))",
            re.IGNORECASE,
        ),
        "Potential credential exfiltration over network detected (GL-09).",
    ),
    BlockRule(
        "GL-02-PROD-TARGET",
        re.compile(r"--(env|context|profile|cluster|stage)[=\s]+(prod|production)\b", re.IGNORECASE),
        "Command explicitly targets a production environment.",
    ),
)


class ParseError(ValueError):
    """Raised when a hook payload cannot be safely parsed (fail-closed)."""


def extract_command(raw_input: str, expect_hook_payload: bool = False) -> str:
    """Extract command string from plain text or agent hook JSON (fail-closed on bad JSON)."""
    stripped = raw_input.strip()
    if not stripped:
        raise ParseError("Empty command or hook payload.")

    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ParseError(f"Malformed hook JSON payload: {exc}") from exc

        if not isinstance(payload, dict):
            raise ParseError("Hook JSON payload must be an object.")

        tool_input = payload.get("tool_input")
        if isinstance(tool_input, dict):
            for key in ("command", "CommandLine", "cmd"):
                val = tool_input.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()

        for key in ("command", "CommandLine", "cmd"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()

        raise ParseError("Hook JSON payload missing recognizable command field ('command'/'CommandLine'/'cmd').")

    if expect_hook_payload and stripped.startswith("["):
        raise ParseError("Unsupported JSON array hook payload.")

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

    raw = sys.stdin.read() if args.stdin else (args.cmd or "")
    try:
        command = extract_command(raw, expect_hook_payload=args.stdin)
    except ParseError as exc:
        print(f"GRITLOOP COMMAND GUARD: BLOCKED (FAIL-CLOSED) — {exc}", file=sys.stderr)
        return 2

    triggered = check_command(command)
    if not triggered:
        return 0

    print("GRITLOOP COMMAND GUARD: BLOCKED (GL-02)", file=sys.stderr)
    for rule in triggered:
        print(f"  [{rule.id}] {rule.reason}", file=sys.stderr)
    print(
        "STOP and request explicit human approval before running destructive or prod-scoped commands.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
