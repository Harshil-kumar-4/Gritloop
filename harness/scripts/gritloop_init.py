#!/usr/bin/env python3
"""Gritloop Bootstrap & Upgrade CLI (`gritloop_init.py`).

Scaffolds and upgrades the Gritloop engineering standard cleanly:
  - Supports `--layout root` (single-feature / backward compatible) and
    `--layout changes` (`.gritloop/changes/<id>/` for multi-developer concurrent PRs)
  - Writes `.gritloop/manifest.json` tracking version (`0.6.0`) and managed files
  - Supports `--upgrade` to update Gritloop-managed scripts/workflows WITHOUT
    overwriting team-customized `org-rules/`, `CODEOWNERS`, `AGENTS.md`, or specs
  - Optionally installs `.git/hooks/pre-commit` (`--install-hooks`) and isolated
    sandbox / DevContainer files (`--with-sandbox`)
"""

from __future__ import annotations

import argparse
import json
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

GRITLOOP_ROOT = Path(__file__).resolve().parents[2]
try:
    from harness import GRITLOOP_VERSION
except ImportError:
    GRITLOOP_VERSION = "0.6.0"

MANAGED_UPGRADE_FILES: tuple[tuple[str, str], ...] = (
    ("CORE_INVARIANTS.md", "CORE_INVARIANTS.md"),
    ("harness/__init__.py", "harness/__init__.py"),
    ("harness/scripts/__init__.py", "harness/scripts/__init__.py"),
    ("harness/scripts/diff_audit.py", "harness/scripts/diff_audit.py"),
    ("harness/scripts/check_evidence.py", "harness/scripts/check_evidence.py"),
    ("harness/scripts/command_guard.py", "harness/scripts/command_guard.py"),
    ("harness/scripts/tool_guard.py", "harness/scripts/tool_guard.py"),
    ("harness/scripts/ci_attest.py", "harness/scripts/ci_attest.py"),
    ("harness/hooks/pre-commit.sh", "harness/hooks/pre-commit.sh"),
    ("harness/ci/gritloop-gate.yml", ".github/workflows/gritloop-gate.yml"),
)


def _candidate_source_roots(source_root: Path) -> list[Path]:
    roots: list[Path] = []
    for cand in (
        source_root,
        GRITLOOP_ROOT,
        Path(sys.prefix) / "share" / "gritloop",
        Path(sys.base_prefix) / "share" / "gritloop",
    ):
        if cand not in roots:
            roots.append(cand)
    return roots


def _resolve_source_file(rel_src: str, source_root: Path) -> Path:
    for root in _candidate_source_roots(source_root):
        cand = root / rel_src
        if cand.is_file():
            return cand
    searched = ", ".join(str(r) for r in _candidate_source_roots(source_root))
    raise FileNotFoundError(f"Missing Gritloop source file '{rel_src}' (searched: {searched})")


def _resolve_source_dir(rel_dir: str, source_root: Path) -> Path:
    for root in _candidate_source_roots(source_root):
        cand = root / rel_dir
        if cand.is_dir():
            return cand
    searched = ", ".join(str(r) for r in _candidate_source_roots(source_root))
    raise FileNotFoundError(f"Missing Gritloop source directory '{rel_dir}' (searched: {searched})")


def copy_file(src: Path, dst: Path, force: bool, report: list[str]) -> None:
    if dst.exists() and not force:
        report.append(f"  [skip]   {dst} (already exists; pass --force to overwrite)")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    report.append(f"  [create] {dst}" if not force else f"  [update] {dst}")


def bootstrap_repo(
    target: Path,
    agent: str = "all",
    install_hooks: bool = False,
    force: bool = False,
    layout: str = "root",
    change_id: str = "CHG-001",
    with_sandbox: bool = False,
    source_root: Path = GRITLOOP_ROOT,
) -> list[str]:
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=True)
    report: list[str] = []

    spec_prefix = f".gritloop/changes/{change_id}/" if layout == "changes" else ""

    file_map: list[tuple[str, str]] = [
        *MANAGED_UPGRADE_FILES,
        ("harness/agent-configs/AGENTS.md.template", "AGENTS.md"),
        ("SECURITY.md", "SECURITY.md"),
        ("harness/agent-configs/CODEOWNERS.template", ".github/CODEOWNERS"),
        ("templates/PRD.md", f"{spec_prefix}PRD.md"),
        ("templates/DESIGN.md", f"{spec_prefix}DESIGN.md"),
        ("templates/TASKS.md", f"{spec_prefix}TASKS.md"),
        ("templates/EVIDENCE.md", f"{spec_prefix}EVIDENCE.md"),
    ]

    if any((root / ".github/PULL_REQUEST_TEMPLATE.md").is_file() for root in _candidate_source_roots(source_root)):
        file_map.append((".github/PULL_REQUEST_TEMPLATE.md", ".github/PULL_REQUEST_TEMPLATE.md"))

    for org_file in sorted(_resolve_source_dir("org-rules-template", source_root).glob("*.md")):
        file_map.append((f"org-rules-template/{org_file.name}", f"org-rules/{org_file.name}"))

    for persona_file in sorted(_resolve_source_dir("personas", source_root).glob("*.md")):
        file_map.append((f"personas/{persona_file.name}", f"personas/{persona_file.name}"))

    if agent in {"claude", "all"}:
        file_map.append(("harness/agent-configs/claude-settings.json", ".claude/settings.json"))
    if agent in {"cursor", "all"}:
        file_map.append(("harness/agent-configs/cursor-hooks.json", ".cursor/hooks.json"))

    if with_sandbox:
        for sb in ("Dockerfile", "docker-compose.yml", "egress_proxy.py", "README.md"):
            file_map.append((f"harness/sandbox/{sb}", f"harness/sandbox/{sb}"))
        file_map.append(("harness/sandbox/devcontainer.json", ".devcontainer/devcontainer.json"))

    for rel_src, rel_dst in file_map:
        src = _resolve_source_file(rel_src, source_root)
        copy_file(src, target / rel_dst, force=force, report=report)

    manifest_path = target / ".gritloop" / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "gritloop_version": GRITLOOP_VERSION,
        "layout": layout,
        "agent": agent,
        "with_sandbox": with_sandbox,
        "managed_files": [dst for _, dst in MANAGED_UPGRADE_FILES],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    report.append(f"  [write]  {manifest_path} (v{GRITLOOP_VERSION})")

    if install_hooks:
        git_hooks = target / ".git" / "hooks"
        if git_hooks.exists():
            hook_dst = git_hooks / "pre-commit"
            copy_file(_resolve_source_file("harness/hooks/pre-commit.sh", source_root), hook_dst, force=force, report=report)
            try:
                hook_dst.chmod(hook_dst.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
        else:
            report.append("  [warn]   .git/hooks not found; run 'git init' before --install-hooks.")

    return report


def upgrade_repo(target: Path, source_root: Path = GRITLOOP_ROOT) -> list[str]:
    """Upgrade ONLY Gritloop-managed enforcement files while preserving user org-rules & specs."""
    target = target.resolve()
    manifest_path = target / ".gritloop" / "manifest.json"
    prev_version = "unknown"
    existing_meta: dict[str, Any] = {}
    if manifest_path.exists():
        existing_meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        prev_version = str(existing_meta.get("gritloop_version", "unknown"))

    report: list[str] = [f"Upgrading Gritloop managed harness in {target} ({prev_version} -> v{GRITLOOP_VERSION}):"]
    for rel_src, rel_dst in MANAGED_UPGRADE_FILES:
        src = _resolve_source_file(rel_src, source_root)
        copy_file(src, target / rel_dst, force=True, report=report)

    existing_meta["gritloop_version"] = GRITLOOP_VERSION
    existing_meta["managed_files"] = [dst for _, dst in MANAGED_UPGRADE_FILES]
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(existing_meta, indent=2) + "\n", encoding="utf-8")
    report.append(f"  [update] {manifest_path} (v{GRITLOOP_VERSION})")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap or upgrade Gritloop in a target repository.")
    parser.add_argument("--target", type=Path, required=True, help="Target repository directory.")
    parser.add_argument("--upgrade", action="store_true", help="Upgrade managed harness files without overwriting user rules/specs.")
    parser.add_argument(
        "--agent",
        choices=("claude", "cursor", "all", "none"),
        default="all",
        help="Agent pre-tool hook adapter(s) to install (default: all).",
    )
    parser.add_argument(
        "--layout",
        choices=("root", "changes"),
        default="root",
        help="Spec layout: 'root' (PRD.md at root) or 'changes' (.gritloop/changes/<id>/ for multi-dev concurrency).",
    )
    parser.add_argument("--change-id", default="CHG-001", help="Initial change directory name when --layout=changes.")
    parser.add_argument("--with-sandbox", action="store_true", help="Also scaffold harness/sandbox/ and .devcontainer/.")
    parser.add_argument(
        "--install-hooks",
        action="store_true",
        help="Also install tamper-resistant .git/hooks/pre-commit if target is a git repo.",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing files in target repo.")
    args = parser.parse_args(argv)

    try:
        if args.upgrade:
            report = upgrade_repo(target=args.target)
        else:
            report = bootstrap_repo(
                target=args.target,
                agent=args.agent,
                install_hooks=args.install_hooks,
                force=args.force,
                layout=args.layout,
                change_id=args.change_id,
                with_sandbox=args.with_sandbox,
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Gritloop v{GRITLOOP_VERSION} ready in: {args.target.resolve()}")
    for line in report:
        print(line)
    if not args.upgrade:
        print("\nNext mandatory human steps (External Trust Boundary):")
        print("  1. Replace @REPLACE-WITH-MAINTAINERS in .github/CODEOWNERS with your real maintainers team.")
        print("  2. Enable GitHub Branch Protection on 'main' requiring CODEOWNERS review + 'audit-scope-and-diff', 'base-test-inventory', 'run-tests', 'verify-evidence', 'secret-scan', 'sast', and 'sca' checks.")
        print("  3. Set required repository variables GRITLOOP_TEST_CMD and GRITLOOP_JUNIT_PATH (plus optional secret GRITLOOP_ATTESTATION_KEY or variable GRITLOOP_CI_ONLY).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
