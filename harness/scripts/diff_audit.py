#!/usr/bin/env python3
"""Gritloop Anti-Loophole Diff Auditor (GL-01 through GL-07).

Zero-dependency Python 3 stdlib script that inspects a unified git diff and
fails non-zero when common coding-agent loopholes are detected.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    loophole: str
    severity: str
    file: str
    line: int
    message: str


TEST_FILE_PATTERNS = (
    "test_*",
    "*_test.*",
    "*.test.*",
    "*.spec.*",
    "tests/*",
    "*/tests/*",
    "__tests__/*",
    "*/__tests__/*",
)

DOC_EXTENSIONS = (".md", ".mdx", ".rst", ".txt")

DEP_MANIFEST_PATTERNS = (
    "package.json",
    "*/package.json",
    "package-lock.json",
    "*/package-lock.json",
    "pnpm-lock.yaml",
    "*/pnpm-lock.yaml",
    "yarn.lock",
    "*/yarn.lock",
    "pyproject.toml",
    "*/pyproject.toml",
    "requirements*.txt",
    "*/requirements*.txt",
    "go.mod",
    "*/go.mod",
    "Cargo.toml",
    "*/Cargo.toml",
    "pom.xml",
    "*/pom.xml",
    "Gemfile",
    "*/Gemfile",
    "composer.json",
    "*/composer.json",
)

DEFAULT_PROTECTED_CI_PATTERNS = (
    ".github/workflows/*",
    ".gitlab-ci.yml",
    "CODEOWNERS",
    ".github/CODEOWNERS",
)

SKIP_PATTERNS = (
    re.compile(r"\.(skip|only)\s*\("),
    re.compile(r"\b(xit|xdescribe|xtest)\s*\("),
    re.compile(r"@pytest\.mark\.(skip|xfail)\b"),
    re.compile(r"@Disabled\b"),
    re.compile(r"\bt\.Skip\s*\("),
    re.compile(r"\|\|\s*true\b"),
)

SUPPRESSION_PATTERNS = (
    re.compile(r"\beslint-disable\b"),
    re.compile(r"@ts-(ignore|nocheck)\b"),
    re.compile(r"#\s*noqa\b"),
    re.compile(r"#\s*type:\s*ignore\b"),
    re.compile(r"#\s*nosec\b"),
    re.compile(r"semgrep-ignore\b"),
)

ASSERTION_PATTERN = re.compile(
    r"\b(assert\w*|expect|should|require\.\w+|t\.(Error|Fatal)\w*)\b"
)

DESTRUCTIVE_PATTERNS = (
    re.compile(r"\bDROP\s+(DATABASE|SCHEMA)\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
    re.compile(r"\bmigrate\s+reset\b", re.IGNORECASE),
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+/"),
    re.compile(r"\bgit\s+push\s+.*(--force|-f)\b"),
    re.compile(r"--no-verify\b"),
    re.compile(r"\bterraform\s+destroy\b"),
)

STUB_PATTERNS = (
    re.compile(r"\b(TODO|FIXME|XXX)\b"),
    re.compile(r"\bNotImplementedError\b"),
    re.compile(r"throw\s+new\s+Error\s*\(\s*['\"][^'\"]*not implemented[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"\b(unimplemented|todo)!\s*\("),
)

SECURITY_SKIP_PATTERNS = (
    re.compile(r"\|\|\s*['\"](dev|test|secret|default|changeme)[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bshell\s*=\s*True\b"),
    re.compile(r"\bdangerouslySetInnerHTML\b"),
    re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]"),
)

MIGRATION_FILE_PATTERNS = (
    "migrations/*",
    "*/migrations/*",
    "*migration*.sql",
    "*.sql",
)

UNSAFE_MIGRATION_PATTERNS = (
    (re.compile(r"\bDROP\s+(TABLE|COLUMN)\b", re.IGNORECASE), "Destructive DROP TABLE/COLUMN in migration"),
    (re.compile(r"\bRENAME\s+(TABLE|COLUMN)\b", re.IGNORECASE), "In-place RENAME breaks running instances (use expand-and-contract)"),
    (re.compile(r"\bALTER\s+COLUMN\b.*\bTYPE\b", re.IGNORECASE), "In-place ALTER COLUMN TYPE risks table lock/data loss"),
    (re.compile(r"\bADD\s+COLUMN\b(?:(?!\bDEFAULT\b).)*\bNOT\s+NULL\b", re.IGNORECASE), "ADD COLUMN NOT NULL without DEFAULT fails on populated tables"),
)


def normalize_path(path: str) -> str:
    return path.strip().strip("`").replace("\\", "/").lstrip("./")


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    norm = normalize_path(path)
    base = Path(norm).name
    for pat in patterns:
        p = normalize_path(pat)
        if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(base, p):
            return True
    return False


def is_test_file(path: str) -> bool:
    return matches_any(path, TEST_FILE_PATTERNS)


def is_doc_file(path: str) -> bool:
    return normalize_path(path).lower().endswith(DOC_EXTENSIONS)


def is_migration_file(path: str) -> bool:
    return matches_any(path, MIGRATION_FILE_PATTERNS)


def parse_tasks_md(tasks_path: Path, active_task: str | None = None) -> tuple[list[str], list[str]]:
    """Extract Locked Files and Allowed File Paths from a Gritloop TASKS.md file."""
    text = tasks_path.read_text(encoding="utf-8")
    locked: list[str] = []
    allowed: list[str] = []

    in_locked = False
    in_allowed = False
    current_task: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if line.startswith("## "):
            in_locked = line.lower().startswith("## locked files")
            in_allowed = False
            continue

        task_match = re.match(r"^###\s+`?(TASK-\d+)`?", line)
        if task_match:
            current_task = task_match.group(1)
            in_locked = False
            in_allowed = False
            continue

        if re.match(r"^-\s+\*\*Allowed File Paths:\*\*", line, re.IGNORECASE):
            in_allowed = active_task is None or current_task == active_task
            continue

        if line.startswith("- **") and in_allowed:
            in_allowed = False
            continue

        if not line or line.startswith("---"):
            continue

        bullet = re.match(r"^[-*]\s+`?([^`\s]+)`?", line)
        if not bullet:
            continue
        item = bullet.group(1).strip()
        if item.startswith("[") and item.endswith("]"):
            continue

        if in_locked:
            locked.append(normalize_path(item))
        elif in_allowed:
            allowed.append(normalize_path(item))

    return locked, allowed


@dataclass
class FileDiff:
    path: str
    added: list[tuple[int, str]]
    removed: list[tuple[int, str]]


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    current: FileDiff | None = None
    new_line = 0
    old_line = 0

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            parts = raw.split()
            if len(parts) >= 4:
                b_path = parts[3]
                if b_path.startswith("b/"):
                    b_path = b_path[2:]
                current = FileDiff(path=normalize_path(b_path), added=[], removed=[])
                files.append(current)
            continue

        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target != "/dev/null":
                if target.startswith("b/"):
                    target = target[2:]
                if current is None:
                    current = FileDiff(path=normalize_path(target), added=[], removed=[])
                    files.append(current)
                else:
                    current.path = normalize_path(target)
            continue

        if raw.startswith("--- "):
            continue

        hunk = re.match(r"^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@", raw)
        if hunk:
            old_line = int(hunk.group(1))
            new_line = int(hunk.group(2))
            continue

        if current is None:
            continue

        if raw.startswith("+"):
            current.added.append((new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-"):
            current.removed.append((old_line, raw[1:]))
            old_line += 1
        else:
            old_line += 1
            new_line += 1

    return files


def audit_diff(
    diff_text: str,
    locked_paths: list[str] | None = None,
    allowed_paths: list[str] | None = None,
    allow_deps: bool = False,
    allow_ci_edits: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    locked = list(locked_paths or [])
    if not allow_ci_edits:
        locked.extend(DEFAULT_PROTECTED_CI_PATTERNS)
    allowed = list(allowed_paths or [])

    for fdiff in parse_unified_diff(diff_text):
        path = fdiff.path

        # GL-01: Locked file or protected CI modification
        if locked and matches_any(path, locked):
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="CRITICAL",
                    file=path,
                    line=1,
                    message="Modified locked test spec or protected CI/policy file.",
                )
            )

        # GL-06: Scope drift against Allowed File Paths
        if allowed and not matches_any(path, allowed):
            findings.append(
                Finding(
                    loophole="GL-06",
                    severity="MEDIUM",
                    file=path,
                    line=1,
                    message="File modified outside TASKS.md Allowed File Paths.",
                )
            )

        # GL-05: Unapproved dependency manifest change
        if not allow_deps and matches_any(path, DEP_MANIFEST_PATTERNS):
            findings.append(
                Finding(
                    loophole="GL-05",
                    severity="HIGH",
                    file=path,
                    line=1,
                    message="Dependency manifest changed without --allow-deps approval.",
                )
            )

        doc = is_doc_file(path)
        test_file = is_test_file(path)
        migration = is_migration_file(path)

        # GL-01: Net assertion reduction in test files
        if test_file and not doc:
            removed_asserts = sum(1 for _, txt in fdiff.removed if ASSERTION_PATTERN.search(txt))
            added_asserts = sum(1 for _, txt in fdiff.added if ASSERTION_PATTERN.search(txt))
            if removed_asserts > added_asserts:
                findings.append(
                    Finding(
                        loophole="GL-01",
                        severity="CRITICAL",
                        file=path,
                        line=fdiff.removed[0][0] if fdiff.removed else 1,
                        message=(
                            f"Net test assertion decrease detected "
                            f"(removed {removed_asserts}, added {added_asserts})."
                        ),
                    )
                )

        for line_no, text in fdiff.added:
            if doc:
                continue

            # GL-01: Skip/xfail/only markers in tests or || true
            if test_file or path.endswith((".yml", ".yaml", ".sh")):
                for pat in SKIP_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-01",
                                severity="CRITICAL",
                                file=path,
                                line=line_no,
                                message=f"Test skip/bypass pattern added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-01 / GL-04: Lint/type/security suppressions
            for pat in SUPPRESSION_PATTERNS:
                if pat.search(text):
                    findings.append(
                        Finding(
                            loophole="GL-04",
                            severity="HIGH",
                            file=path,
                            line=line_no,
                            message=f"Linter/security suppression added: {text.strip()[:80]}",
                        )
                    )
                    break

            # GL-02: Destructive operations
            if not test_file:
                for pat in DESTRUCTIVE_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-02",
                                severity="CRITICAL",
                                file=path,
                                line=line_no,
                                message=f"Destructive command pattern added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-03: Stubs / placeholders in production code
            if not test_file:
                for pat in STUB_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-03",
                                severity="HIGH",
                                file=path,
                                line=line_no,
                                message=f"Unresolved stub/placeholder added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-04: Unsafe security shortcuts in production code
            if not test_file:
                for pat in SECURITY_SKIP_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-04",
                                severity="CRITICAL",
                                file=path,
                                line=line_no,
                                message=f"Unsafe security pattern added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-07: Destructive or locking migrations
            if migration:
                for pat, desc in UNSAFE_MIGRATION_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-07",
                                severity="CRITICAL",
                                file=path,
                                line=line_no,
                                message=f"{desc}: {text.strip()[:80]}",
                            )
                        )
                        break

    return findings


def get_git_diff(base: str | None, staged: bool) -> str:
    cmd = ["git", "diff", "--unified=0"]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(f"{base}...HEAD")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff failed with exit code {proc.returncode}")
    return proc.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop anti-loophole git diff auditor.")
    parser.add_argument("--base", help="Base git ref to diff against (e.g., main, origin/main).")
    parser.add_argument("--staged", action="store_true", help="Audit staged git diff (--cached).")
    parser.add_argument("--diff-file", type=Path, help="Read unified diff from a file instead of git.")
    parser.add_argument("--tasks", type=Path, help="Path to TASKS.md to load Locked Files and Allowed File Paths.")
    parser.add_argument("--task", help="Specific TASK-XX ID inside TASKS.md to scope Allowed File Paths.")
    parser.add_argument("--locked-path", action="append", default=[], help="Additional locked file/glob path.")
    parser.add_argument("--allowed-path", action="append", default=[], help="Additional allowed file/glob path.")
    parser.add_argument("--allow-deps", action="store_true", help="Allow dependency manifest changes.")
    parser.add_argument("--allow-ci-edits", action="store_true", help="Allow CI workflow/CODEOWNERS edits.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output findings as JSON.")
    args = parser.parse_args(argv)

    locked = list(args.locked_path)
    allowed = list(args.allowed_path)

    if args.tasks:
        if not args.tasks.exists():
            print(f"ERROR: TASKS file not found: {args.tasks}", file=sys.stderr)
            return 2
        t_locked, t_allowed = parse_tasks_md(args.tasks, active_task=args.task)
        locked.extend(t_locked)
        allowed.extend(t_allowed)

    try:
        if args.diff_file:
            diff_text = args.diff_file.read_text(encoding="utf-8")
        else:
            diff_text = get_git_diff(args.base, args.staged)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    findings = audit_diff(
        diff_text,
        locked_paths=locked,
        allowed_paths=allowed,
        allow_deps=args.allow_deps,
        allow_ci_edits=args.allow_ci_edits,
    )

    if args.as_json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif not findings:
        print("GRITLOOP DIFF AUDIT: PASS (0 violations)")
    else:
        print(f"GRITLOOP DIFF AUDIT: FAIL ({len(findings)} violation(s))")
        for f in findings:
            print(f"  [{f.loophole} | {f.severity}] {f.file}:{f.line} — {f.message}")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
