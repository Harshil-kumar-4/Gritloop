#!/usr/bin/env python3
"""Gritloop Unified CLI Entrypoint (`gritloop`).

Subcommands:
  version    Print installed Gritloop standard version
  init       Bootstrap Gritloop into a target repository
  upgrade    Upgrade Gritloop-managed enforcement files without touching org-rules/specs
  audit      Run anti-loophole git diff auditor (diff_audit.py)
  guard      Run multi-tool PreToolUse hook guard (tool_guard.py)
  cmd-guard  Run shell pre-command guard (command_guard.py)
  evidence   Run PRD-to-Evidence & CI attestation gate (check_evidence.py)
  attest     Run Code-Tree SHA, JUnit inventory, signing, and Phase 03 Red-to-Green checks
"""

from __future__ import annotations

import sys

from harness import GRITLOOP_VERSION
from harness.scripts import (
    check_evidence,
    ci_attest,
    command_guard,
    diff_audit,
    gritloop_init,
    tool_guard,
)

USAGE = """usage: gritloop <command> [args...]

Commands:
  version    Show Gritloop standard version
  init       Scaffold Gritloop into a target repository
  upgrade    Upgrade managed Gritloop enforcement scripts in a bootstrapped repo
  audit      Run GL-01..GL-13 fail-closed git diff auditor
  guard      Run multi-tool PreToolUse hook guard (Bash/Read/Write/Edit)
  cmd-guard  Run GL-02/GL-09 shell pre-command guard
  evidence   Run PRD-to-Evidence & CI attestation gate
  attest     Compute Code-Tree SHA, build/sign CI attestations, verify Phase 03 Red specs
"""


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print(USAGE)
        return 0

    cmd, rest = args[0], args[1:]
    if cmd == "version":
        print(f"gritloop {GRITLOOP_VERSION}")
        return 0
    if cmd == "init":
        return gritloop_init.main(rest)
    if cmd == "upgrade":
        return gritloop_init.main(["--upgrade", *rest])
    if cmd == "audit":
        return diff_audit.main(rest)
    if cmd == "guard":
        return tool_guard.main(rest)
    if cmd == "cmd-guard":
        return command_guard.main(rest)
    if cmd == "evidence":
        return check_evidence.main(rest)
    if cmd == "attest":
        return ci_attest.main(rest)

    print(f"Unknown gritloop command: {cmd}\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
