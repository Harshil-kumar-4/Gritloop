#!/usr/bin/env python3
"""Gritloop One-Command Bootstrap CLI (gritloop_init.py).

Scaffolds the Gritloop Dual-Layer engineering standard into any target
repository in seconds without overwriting existing files (unless --force):
  - CORE_INVARIANTS.md, AGENTS.md, SECURITY.md, .github/CODEOWNERS
  - org-rules/ (copied from org-rules-template/)
  - PRD.md, DESIGN.md, TASKS.md, EVIDENCE.md starter templates
  - harness/scripts/ (diff_audit.py, check_evidence.py, command_guard.py)
  - .github/workflows/gritloop-gate.yml + .github/PULL_REQUEST_TEMPLATE.md
  - Agent pre-tool hook adapters (.claude/settings.json and/or .cursor/hooks.json)
  - Optional local fail-closed .git/hooks/pre-commit (--install-hooks)
"""

from __future__ import annotations

import argparse
import shutil
import stat
import sys
from pathlib import Path

GRITLOOP_ROOT = Path(__file__).resolve().parents[2]


def copy_file(src: Path, dst: Path, force: bool, report: list[str]) -> None:
    if dst.exists() and not force:
        report.append(f"  [skip]   {dst} (already exists; pass --force to overwrite)")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    report.append(f"  [create] {dst}")


def bootstrap_repo(
    target: Path,
    agent: str = "all",
    install_hooks: bool = False,
    force: bool = False,
    source_root: Path = GRITLOOP_ROOT,
) -> list[str]:
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=True)
    report: list[str] = []

    file_map: list[tuple[str, str]] = [
        ("CORE_INVARIANTS.md", "CORE_INVARIANTS.md"),
        ("harness/agent-configs/AGENTS.md.template", "AGENTS.md"),
        ("SECURITY.md", "SECURITY.md"),
        (".github/CODEOWNERS", ".github/CODEOWNERS"),
        ("harness/ci/gritloop-gate.yml", ".github/workflows/gritloop-gate.yml"),
        ("harness/scripts/diff_audit.py", "harness/scripts/diff_audit.py"),
        ("harness/scripts/check_evidence.py", "harness/scripts/check_evidence.py"),
        ("harness/scripts/command_guard.py", "harness/scripts/command_guard.py"),
        ("harness/hooks/pre-commit.sh", "harness/hooks/pre-commit.sh"),
        ("templates/PRD.md", "PRD.md"),
        ("templates/DESIGN.md", "DESIGN.md"),
        ("templates/TASKS.md", "TASKS.md"),
        ("templates/EVIDENCE.md", "EVIDENCE.md"),
    ]

    pr_tmpl = source_root / ".github/PULL_REQUEST_TEMPLATE.md"
    if pr_tmpl.exists():
        file_map.append((".github/PULL_REQUEST_TEMPLATE.md", ".github/PULL_REQUEST_TEMPLATE.md"))

    for org_file in sorted((source_root / "org-rules-template").glob("*.md")):
        file_map.append((f"org-rules-template/{org_file.name}", f"org-rules/{org_file.name}"))

    for persona_file in sorted((source_root / "personas").glob("*.md")):
        file_map.append((f"personas/{persona_file.name}", f"personas/{persona_file.name}"))

    if agent in {"claude", "all"}:
        file_map.append(("harness/agent-configs/claude-settings.json", ".claude/settings.json"))
    if agent in {"cursor", "all"}:
        file_map.append(("harness/agent-configs/cursor-hooks.json", ".cursor/hooks.json"))

    for rel_src, rel_dst in file_map:
        src = source_root / rel_src
        if not src.exists():
            raise FileNotFoundError(f"Missing Gritloop source file: {src}")
        copy_file(src, target / rel_dst, force=force, report=report)

    if install_hooks:
        git_hooks = target / ".git" / "hooks"
        if git_hooks.exists():
            hook_dst = git_hooks / "pre-commit"
            copy_file(source_root / "harness/hooks/pre-commit.sh", hook_dst, force=force, report=report)
            try:
                hook_dst.chmod(hook_dst.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
        else:
            report.append("  [warn]   .git/hooks not found; run 'git init' before --install-hooks.")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap Gritloop into a target repository.")
    parser.add_argument("--target", type=Path, required=True, help="Target repository directory.")
    parser.add_argument(
        "--agent",
        choices=("claude", "cursor", "all", "none"),
        default="all",
        help="Agent pre-tool hook adapter(s) to install (default: all).",
    )
    parser.add_argument(
        "--install-hooks",
        action="store_true",
        help="Also install fail-closed .git/hooks/pre-commit if target is a git repo.",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing files in target repo.")
    args = parser.parse_args(argv)

    try:
        report = bootstrap_repo(
            target=args.target,
            agent=args.agent,
            install_hooks=args.install_hooks,
            force=args.force,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Gritloop initialized in: {args.target.resolve()}")
    for line in report:
        print(line)
    print("\nNext mandatory human steps (External Trust Boundary):")
    print("  1. Replace @REPLACE-WITH-MAINTAINERS in .github/CODEOWNERS with your real maintainers team.")
    print("  2. Enable GitHub Branch Protection on 'main' with required CODEOWNERS review + 'gritloop-audit' status check.")
    print("  3. Customize org-rules/*.md (keep combined size < 200 lines) and set GRITLOOP_TEST_CMD in gritloop-gate.yml.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
