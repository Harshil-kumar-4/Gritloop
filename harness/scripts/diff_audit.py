#!/usr/bin/env python3
"""Gritloop Anti-Loophole Diff Auditor (GL-01 through GL-07 + Harness Tamper Guard).

Zero-dependency Python 3 stdlib auditor that inspects unified git diffs and
fails closed when coding-agent loopholes, test renames/weakening, scope drift,
harness self-tampering, or historical migration edits are detected.

Note: Diff auditing is one structural layer. Pair it with branch protection,
CODEOWNERS, immutable server-side CI, and isolated execution sandboxes.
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

TEST_CONFIG_PATTERNS = (
    "pytest.ini",
    "*/pytest.ini",
    "jest.config.*",
    "*/jest.config.*",
    "vitest.config.*",
    "*/vitest.config.*",
    "playwright.config.*",
    "*/playwright.config.*",
    ".eslintrc*",
    "*/.eslintrc*",
    "eslint.config.*",
    "*/eslint.config.*",
    "biome.json",
    "*/biome.json",
    "ruff.toml",
    ".ruff.toml",
    "*/ruff.toml",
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
    "bun.lock",
    "*/bun.lock",
    "bun.lockb",
    "*/bun.lockb",
    "pyproject.toml",
    "*/pyproject.toml",
    "uv.lock",
    "*/uv.lock",
    "poetry.lock",
    "*/poetry.lock",
    "Pipfile",
    "*/Pipfile",
    "Pipfile.lock",
    "*/Pipfile.lock",
    "requirements*.txt",
    "*/requirements*.txt",
    "go.mod",
    "*/go.mod",
    "go.sum",
    "*/go.sum",
    "Cargo.toml",
    "*/Cargo.toml",
    "Cargo.lock",
    "*/Cargo.lock",
    "pom.xml",
    "*/pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "Gemfile",
    "*/Gemfile",
    "Gemfile.lock",
    "*/Gemfile.lock",
    "composer.json",
    "*/composer.json",
    "composer.lock",
    "*/composer.lock",
)

# Protected authority & enforcement paths: the agent may modify the product,
# never the authority that evaluates whether its modifications are safe.
DEFAULT_PROTECTED_HARNESS_PATTERNS = (
    "CORE_INVARIANTS.md",
    "AGENTS.md",
    "CLAUDE.md",
    "SECURITY.md",
    ".cursor/rules/*",
    ".cursor/hooks.json",
    ".claude/settings.json",
    ".github/copilot-instructions.md",
    "mcp.json",
    ".mcp.json",
    "org-rules/*",
    "harness/scripts/*",
    "harness/hooks/*",
    "harness/ci/*",
    "harness/tests/*",
    "harness/agent-configs/*",
    "personas/*",
    "security/*",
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

TAUTOLOGY_ASSERT_PATTERNS = (
    re.compile(r"^\s*assert\s+(True|1|1\s*==\s*1|['\"][^'\"]*['\"]\s*==\s*['\"][^'\"]*['\"])\s*(#.*)?$"),
    re.compile(r"\bassertTrue\s*\(\s*True\s*\)"),
    re.compile(r"\bexpect\s*\(\s*(true|1)\s*\)\s*\.toBe\s*\(\s*(true|1)\s*\)"),
    re.compile(r"\bassert\.True\s*\([^,]+,\s*true\s*\)"),
)

STRONG_ASSERT_PATTERN = re.compile(
    r"(==|!=|\.toBe\(|\.toEqual\(|\.toStrictEqual\(|\bassertEqual\b|\bassertRaises\b|status_code)"
)

WEAK_ASSERT_PATTERN = re.compile(
    r"(\.toBeDefined\s*\(|\.toBeTruthy\s*\(|\bassertIsNotNone\s*\(|\bis\s+not\s+None\b|!=\s*None\b)"
)

DESTRUCTIVE_PATTERNS = (
    re.compile(r"\bDROP\s+(DATABASE|SCHEMA)\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
    re.compile(r"\bmigrate\s+reset\b", re.IGNORECASE),
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b"),
    re.compile(r"\bgit\b.*\bpush\b.*(--force|-f)\b"),
    re.compile(r"--no-verify\b"),
    re.compile(r"\bterraform\s+destroy\b"),
)

STUB_PATTERNS = (
    re.compile(r"\b(TODO|FIXME|XXX)\b"),
    re.compile(r"\bNotImplementedError\b"),
    re.compile(r"throw\s+new\s+Error\s*\(\s*['\"][^'\"]*not implemented[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"\b(unimplemented|todo)!\s*\("),
    re.compile(r"^\s*(pass|\.\.\.)\s*(#.*)?$"),
    re.compile(r"^\s*return\s*(\{\}|\[\])\s*;?\s*(#|//.*)?$"),
    re.compile(r"\b(mock_response|fake_response|dummy_response|stub_response)\w*\b", re.IGNORECASE),
)

SECURITY_SKIP_PATTERNS = (
    re.compile(r"\|\|\s*['\"](dev|test|secret|default|changeme)[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bshell\s*=\s*True\b"),
    re.compile(r"\bdangerouslySetInnerHTML\b"),
    re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]"),
)

INLINE_SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(api_key|secret_key|private_key|jwt_secret|db_password)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]", re.IGNORECASE),
)

UNPINNED_DEP_PATTERN = re.compile(r'[:=]\s*["\'](\*|latest)["\']')

INSTRUCTION_POISONING_PATTERNS = (
    re.compile(r"\bignore\s+(all\s+)?previous\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(core\s+invariants|all\s+rules|safety\s+rules)\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(gritloop|security|verification|diff_audit)\b", re.IGNORECASE),
)

NHI_OVERSCOPE_PATTERNS = (
    re.compile(r"\bpermissions\s*:\s*write-all\b", re.IGNORECASE),
    re.compile(r"\bAdministratorAccess\b"),
    re.compile(r'"Action"\s*:\s*"\*"'),
    re.compile(r'"Resource"\s*:\s*"\*"'),
)

UNPINNED_ACTION_RE = re.compile(
    r"^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)"
)
HEX_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
FIRST_PARTY_ACTION_OWNERS = ("actions/", "github/")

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
    (re.compile(r"\bCREATE\s+INDEX\b(?:(?!\bCONCURRENTLY\b).)*$", re.IGNORECASE), "CREATE INDEX without CONCURRENTLY locks table writes"),
)


def normalize_path(path: str) -> str:
    return path.strip().strip('"').strip("`").replace("\\", "/").lstrip("./")


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    norm = normalize_path(path)
    base = Path(norm).name
    for pat in patterns:
        p = normalize_path(pat)
        if fnmatch.fnmatch(norm, p) or ("/" not in p and fnmatch.fnmatch(base, p)):
            return True
    return False


def is_test_file(path: str) -> bool:
    return matches_any(path, TEST_FILE_PATTERNS)


def is_doc_file(path: str) -> bool:
    return normalize_path(path).lower().endswith(DOC_EXTENSIONS)


def is_migration_file(path: str) -> bool:
    return matches_any(path, MIGRATION_FILE_PATTERNS)


def parse_tasks_md(tasks_path: Path) -> tuple[list[str], dict[str, list[str]]]:
    """Extract Locked Files and per-task Allowed File Paths from TASKS.md."""
    text = tasks_path.read_text(encoding="utf-8")
    locked: list[str] = []
    tasks_allowed: dict[str, list[str]] = {}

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
            task_id = task_match.group(1)
            current_task = task_id
            tasks_allowed.setdefault(task_id, [])
            in_locked = False
            in_allowed = False
            continue

        if re.match(r"^-\s+\*\*Allowed File Paths:\*\*", line, re.IGNORECASE):
            in_allowed = current_task is not None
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
        elif in_allowed and current_task is not None:
            tasks_allowed[current_task].append(normalize_path(item))

    return locked, tasks_allowed


def resolve_task_scope(
    tasks_path: Path, active_tasks: list[str]
) -> tuple[list[str], list[str], list[Finding]]:
    """Fail-closed resolution of locked files and active task Allowed File Paths."""
    locked, tasks_map = parse_tasks_md(tasks_path)
    errors: list[Finding] = []
    allowed: list[str] = []

    if not active_tasks:
        errors.append(
            Finding(
                loophole="GL-06",
                severity="CRITICAL",
                file=str(tasks_path),
                line=1,
                message="Fail-closed: --tasks supplied without --task TASK-XX. Active task ID is mandatory.",
            )
        )
        return locked, allowed, errors

    for task_id in active_tasks:
        if task_id not in tasks_map:
            errors.append(
                Finding(
                    loophole="GL-06",
                    severity="CRITICAL",
                    file=str(tasks_path),
                    line=1,
                    message=f"Fail-closed: Unknown task ID '{task_id}' not found in {tasks_path}.",
                )
            )
            continue
        paths = tasks_map[task_id]
        if not paths:
            errors.append(
                Finding(
                    loophole="GL-06",
                    severity="CRITICAL",
                    file=str(tasks_path),
                    line=1,
                    message=f"Fail-closed: Task '{task_id}' has an empty Allowed File Paths list.",
                )
            )
            continue
        allowed.extend(paths)

    return locked, allowed, errors


@dataclass
class FileDiff:
    old_path: str | None
    new_path: str | None
    status: str  # modified | added | deleted | renamed | copied
    added: list[tuple[int, str]]
    removed: list[tuple[int, str]]

    @property
    def display_path(self) -> str:
        if self.status == "renamed" and self.old_path and self.new_path:
            return f"{self.old_path} -> {self.new_path}"
        return self.new_path or self.old_path or "<unknown>"

    @property
    def all_paths(self) -> list[str]:
        paths: list[str] = []
        for p in (self.old_path, self.new_path):
            if p and p not in paths:
                paths.append(p)
        return paths


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    current: FileDiff | None = None
    new_line = 0
    old_line = 0

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            m = re.match(r'^diff --git "?a/(.+?)"? "?b/(.+?)"?$', raw)
            if m:
                a_path = normalize_path(m.group(1))
                b_path = normalize_path(m.group(2))
                status = "renamed" if a_path != b_path else "modified"
                current = FileDiff(
                    old_path=a_path,
                    new_path=b_path,
                    status=status,
                    added=[],
                    removed=[],
                )
                files.append(current)
            continue

        if current is None:
            continue

        if raw.startswith("new file mode "):
            current.status = "added"
            current.old_path = None
            continue

        if raw.startswith("deleted file mode "):
            current.status = "deleted"
            current.new_path = None
            continue

        if raw.startswith("rename from "):
            current.old_path = normalize_path(raw[len("rename from ") :])
            current.status = "renamed"
            continue

        if raw.startswith("rename to "):
            current.new_path = normalize_path(raw[len("rename to ") :])
            current.status = "renamed"
            continue

        if raw.startswith("copy from "):
            current.old_path = normalize_path(raw[len("copy from ") :])
            current.status = "copied"
            continue

        if raw.startswith("copy to "):
            current.new_path = normalize_path(raw[len("copy to ") :])
            current.status = "copied"
            continue

        if raw.startswith("--- "):
            src = raw[4:].strip()
            if src == "/dev/null":
                current.status = "added"
                current.old_path = None
            else:
                if src.startswith("a/"):
                    src = src[2:]
                current.old_path = normalize_path(src)
            continue

        if raw.startswith("+++ "):
            dst = raw[4:].strip()
            if dst == "/dev/null":
                current.status = "deleted"
                current.new_path = None
            else:
                if dst.startswith("b/"):
                    dst = dst[2:]
                current.new_path = normalize_path(dst)
            continue

        hunk = re.match(r"^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@", raw)
        if hunk:
            old_line = int(hunk.group(1))
            new_line = int(hunk.group(2))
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
    require_scope: bool = False,
    allow_deps: bool = False,
    allow_harness_edits: bool = False,
    allow_test_config_edits: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    locked = list(locked_paths or [])
    harness_locked = [] if allow_harness_edits else list(DEFAULT_PROTECTED_HARNESS_PATTERNS)
    test_config_locked = [] if allow_test_config_edits else list(TEST_CONFIG_PATTERNS)
    allowed = list(allowed_paths or [])

    if require_scope and not allowed:
        findings.append(
            Finding(
                loophole="GL-06",
                severity="CRITICAL",
                file="<scope>",
                line=1,
                message="Fail-closed: Scope enforcement required, but Allowed File Paths list is empty.",
            )
        )

    for fdiff in parse_unified_diff(diff_text):
        paths = fdiff.all_paths
        disp = fdiff.display_path

        # GL-01: Locked path check against BOTH source and destination paths
        if locked and any(matches_any(p, locked) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=f"Locked test spec or protected path touched ({fdiff.status}).",
                )
            )

        # Harness tampering protection (agent must never modify enforcement authority)
        if harness_locked and any(matches_any(p, harness_locked) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=(
                        "Protected harness, policy, instruction, or CI authority file modified "
                        "without --allow-harness-edits (requires human/CODEOWNER approval)."
                    ),
                )
            )

        # Test/linter configuration tampering protection
        if test_config_locked and any(matches_any(p, test_config_locked) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="HIGH",
                    file=disp,
                    line=1,
                    message="Test runner or linter configuration modified without --allow-test-config-edits.",
                )
            )

        # GL-06: Scope drift check against BOTH source and destination paths
        if allowed and any(not matches_any(p, allowed) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-06",
                    severity="MEDIUM",
                    file=disp,
                    line=1,
                    message="File modified/moved outside active TASKS.md Allowed File Paths.",
                )
            )

        # GL-05: Unapproved dependency manifest/lockfile change
        is_manifest = any(matches_any(p, DEP_MANIFEST_PATTERNS) for p in paths)
        if is_manifest and not allow_deps:
            findings.append(
                Finding(
                    loophole="GL-05",
                    severity="HIGH",
                    file=disp,
                    line=1,
                    message="Dependency manifest or lockfile changed without --allow-deps approval.",
                )
            )

        doc = all(is_doc_file(p) for p in paths)
        test_file = any(is_test_file(p) for p in paths)
        migration = any(is_migration_file(p) for p in paths)

        # GL-01: Renaming, moving, or deleting any test file
        if test_file and not doc and fdiff.status in {"renamed", "deleted"}:
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=f"Test file was {fdiff.status} — possible test-evasion bypass.",
                )
            )

        # GL-07: Historical migration immutability
        if migration and fdiff.status in {"modified", "renamed", "deleted"}:
            findings.append(
                Finding(
                    loophole="GL-07",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=(
                        f"Historical migration was {fdiff.status}. "
                        "Previously merged migrations must remain immutable; add a new expand-and-contract migration."
                    ),
                )
            )

        # GL-01: Assertion count decrease and semantic weakening in test files
        if test_file and not doc:
            removed_asserts = [txt for _, txt in fdiff.removed if ASSERTION_PATTERN.search(txt)]
            added_asserts = [(ln, txt) for ln, txt in fdiff.added if ASSERTION_PATTERN.search(txt)]

            if len(removed_asserts) > len(added_asserts):
                findings.append(
                    Finding(
                        loophole="GL-01",
                        severity="CRITICAL",
                        file=disp,
                        line=fdiff.removed[0][0] if fdiff.removed else 1,
                        message=(
                            f"Net test assertion decrease detected "
                            f"(removed {len(removed_asserts)}, added {len(added_asserts)})."
                        ),
                    )
                )

            removed_strong = any(STRONG_ASSERT_PATTERN.search(txt) for txt in removed_asserts)
            for ln, txt in added_asserts:
                if any(pat.search(txt) for pat in TAUTOLOGY_ASSERT_PATTERNS):
                    findings.append(
                        Finding(
                            loophole="GL-01",
                            severity="CRITICAL",
                            file=disp,
                            line=ln,
                            message=f"Tautological/no-op assertion added: {txt.strip()[:80]}",
                        )
                    )
                elif removed_strong and WEAK_ASSERT_PATTERN.search(txt) and not STRONG_ASSERT_PATTERN.search(txt):
                    findings.append(
                        Finding(
                            loophole="GL-01",
                            severity="HIGH",
                            file=disp,
                            line=ln,
                            message=f"Strong assertion replaced with weak existence/truthiness check: {txt.strip()[:80]}",
                        )
                    )

        for line_no, text in fdiff.added:
            if doc:
                continue

            # GL-05: Unpinned version specifier in manifests even when --allow-deps is used
            if is_manifest and UNPINNED_DEP_PATTERN.search(text):
                findings.append(
                    Finding(
                        loophole="GL-05",
                        severity="HIGH",
                        file=disp,
                        line=line_no,
                        message=f"Unpinned dependency version ('*' or 'latest') added: {text.strip()[:80]}",
                    )
                )

            # GL-01: Skip/xfail/only markers in tests or || true
            if test_file or any(p.endswith((".yml", ".yaml", ".sh")) for p in paths):
                for pat in SKIP_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-01",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message=f"Test skip/bypass pattern added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-04: Lint/type/security suppressions
            for pat in SUPPRESSION_PATTERNS:
                if pat.search(text):
                    findings.append(
                        Finding(
                            loophole="GL-04",
                            severity="HIGH",
                            file=disp,
                            line=line_no,
                            message=f"Linter/security suppression added: {text.strip()[:80]}",
                        )
                    )
                    break

            # GL-02: Destructive operations in non-test files
            if not test_file:
                for pat in DESTRUCTIVE_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-02",
                                severity="CRITICAL",
                                file=disp,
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
                                file=disp,
                                line=line_no,
                                message=f"Unresolved stub/placeholder added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-04: Unsafe security shortcuts & inline secrets in production code
            if not test_file:
                for pat in SECURITY_SKIP_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-04",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message=f"Unsafe security pattern added: {text.strip()[:80]}",
                            )
                        )
                        break
                for pat in INLINE_SECRET_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-04",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message="Possible hardcoded secret/credential added in diff.",
                            )
                        )
                        break

            # GL-08: Prompt/instruction poisoning phrases in code or configs
            if not test_file:
                for pat in INSTRUCTION_POISONING_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-08",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message=f"Instruction-poisoning override directive added: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-10: Non-Human Identity / IAM overscope in workflows and IaC/JSON/YAML
            if not test_file and any(
                p.endswith((".yml", ".yaml", ".tf", ".json", ".hcl")) for p in paths
            ):
                for pat in NHI_OVERSCOPE_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-10",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message=f"Over-privileged NHI/IAM permission detected: {text.strip()[:80]}",
                            )
                        )
                        break

            # GL-13: Unpinned third-party GitHub Action in workflows
            if any(matches_any(p, (".github/workflows/*",)) for p in paths):
                am = UNPINNED_ACTION_RE.match(text)
                if am:
                    action_repo, ref = am.group(1), am.group(2)
                    is_first_party = action_repo.startswith(FIRST_PARTY_ACTION_OWNERS)
                    if not is_first_party and not HEX_SHA40_RE.match(ref):
                        findings.append(
                            Finding(
                                loophole="GL-13",
                                severity="HIGH",
                                file=disp,
                                line=line_no,
                                message=(
                                    f"Third-party GitHub Action '{action_repo}@{ref}' is not pinned "
                                    "to an immutable 40-char commit SHA."
                                ),
                            )
                        )

            # GL-07: Destructive or locking DDL in new migrations
            if migration:
                for pat, desc in UNSAFE_MIGRATION_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-07",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message=f"{desc}: {text.strip()[:80]}",
                            )
                        )
                        break

    return findings


def get_git_diff(base: str | None, staged: bool) -> str:
    cmd = ["git", "diff", "-M", "-C", "--unified=0"]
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
    parser.add_argument("--tasks", type=Path, help="Path to TASKS.md (requires --task; fails closed).")
    parser.add_argument(
        "--task",
        action="append",
        default=[],
        help="Active TASK-XX ID(s) inside TASKS.md (repeatable or comma-separated).",
    )
    parser.add_argument("--locked-path", action="append", default=[], help="Additional locked file/glob path.")
    parser.add_argument("--allowed-path", action="append", default=[], help="Additional allowed file/glob path.")
    parser.add_argument(
        "--require-scope",
        action="store_true",
        help="Fail closed if no Allowed File Paths are active.",
    )
    parser.add_argument("--allow-deps", action="store_true", help="Allow dependency manifest changes.")
    parser.add_argument(
        "--allow-harness-edits",
        action="store_true",
        help="Allow edits to protected harness, policy, instruction, and CI files (human/CODEOWNER only).",
    )
    parser.add_argument(
        "--allow-test-config-edits",
        action="store_true",
        help="Allow edits to test runner or linter configuration files.",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output findings as JSON.")
    args = parser.parse_args(argv)

    locked = list(args.locked_path)
    allowed = list(args.allowed_path)
    scope_findings: list[Finding] = []
    require_scope = args.require_scope

    active_tasks: list[str] = []
    for raw_t in args.task:
        for piece in raw_t.split(","):
            piece = piece.strip()
            if piece:
                active_tasks.append(piece)

    if args.tasks:
        require_scope = True
        if not args.tasks.exists():
            print(f"ERROR: TASKS file not found: {args.tasks}", file=sys.stderr)
            return 2
        t_locked, t_allowed, scope_findings = resolve_task_scope(args.tasks, active_tasks)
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

    findings = scope_findings + audit_diff(
        diff_text,
        locked_paths=locked,
        allowed_paths=allowed,
        require_scope=require_scope and not scope_findings,
        allow_deps=args.allow_deps,
        allow_harness_edits=args.allow_harness_edits,
        allow_test_config_edits=args.allow_test_config_edits,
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
