#!/usr/bin/env python3
"""Gritloop Anti-Loophole Diff Auditor (GL-01 through GL-13 + Tamper & Red-Zone Guard).

Zero-dependency Python 3 stdlib auditor that inspects unified git diffs and
fails closed when coding-agent loopholes, test-gaming bypasses, scope drift,
harness/planning tampering, unpinned CI actions, secrets, or unsafe migrations
are detected.

Trust Model Note:
  Diff auditing is one deterministic mechanical layer. Pair it with isolated
  CI jobs (zero PR code execution in the audit/verification jobs), base-branch
  authority extraction, CODEOWNERS, branch protection, and hardened sandboxes.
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


# Case-insensitive test file path patterns
TEST_FILE_PATTERNS_CI = (
    "test_*",
    "*_test.*",
    "*.test.*",
    "*.spec.*",
    "*_spec.*",
    "tests/*",
    "*/tests/*",
    "test/*",
    "*/test/*",
    "spec/*",
    "*/spec/*",
    "__tests__/*",
    "*/__tests__/*",
    "e2e/*",
    "*/e2e/*",
    "conftest.py",
    "*/conftest.py",
)

# Case-sensitive CamelCase test basenames (Java/Kotlin/C#/Swift) to avoid
# false positives on lowercase words like latest.py or contest.py
TEST_FILE_PATTERNS_CS = (
    "*Test.*",
    "*Tests.*",
    "*Spec.*",
    "*IT.*",
)

TEST_CONFIG_PATTERNS = (
    "pytest.ini",
    "*/pytest.ini",
    "conftest.py",
    "*/conftest.py",
    "setup.cfg",
    "*/setup.cfg",
    "tox.ini",
    "*/tox.ini",
    "Makefile",
    "*/Makefile",
    "Justfile",
    "*/Justfile",
    "Taskfile.yml",
    "*/Taskfile.yml",
    "jest.config.*",
    "*/jest.config.*",
    "vitest.config.*",
    "*/vitest.config.*",
    "playwright.config.*",
    "*/playwright.config.*",
    "cypress.config.*",
    "*/cypress.config.*",
    ".eslintrc*",
    "*/.eslintrc*",
    "eslint.config.*",
    "*/eslint.config.*",
    ".eslintignore",
    "*/.eslintignore",
    "biome.json",
    "*/biome.json",
    "ruff.toml",
    ".ruff.toml",
    "*/ruff.toml",
    ".flake8",
    ".pylintrc",
    ".bandit",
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
    "GEMINI.md",
    "CODEX.md",
    "SECURITY.md",
    ".cursor/*",
    ".cursorrules",
    ".claude/*",
    ".windsurf/*",
    ".windsurfrules",
    ".clinerules",
    ".aider.conf.yml",
    ".github/copilot-instructions.md",
    ".github/instructions/*",
    "mcp.json",
    ".mcp.json",
    "*/mcp.json",
    "*/.mcp.json",
    ".semgrepignore",
    "*/.semgrepignore",
    ".gitleaksignore",
    "*/.gitleaksignore",
    ".gitleaks.toml",
    "*/.gitleaks.toml",
    ".trivyignore",
    "*/.trivyignore",
    ".pre-commit-config.yaml",
    ".gritloop/manifest.json",
    "org-rules/*",
    "harness/*",
    "personas/*",
    "security/*",
    ".github/workflows/*",
    ".gitlab-ci.yml",
    "CODEOWNERS",
    ".github/CODEOWNERS",
)

# Planning authority paths: locked after Architect phase so Builder cannot
# weaken PRD requirements or widen TASKS.md Allowed File Paths mid-PR (GL-11).
PLANNING_AUTHORITY_PATTERNS = (
    "PRD.md",
    "TASKS.md",
    "DESIGN.md",
    ".gritloop/changes/*/PRD.md",
    ".gritloop/changes/*/TASKS.md",
    ".gritloop/changes/*/DESIGN.md",
)

EVIDENCE_PATH_PATTERNS = (
    "EVIDENCE.md",
    ".gritloop/changes/*/EVIDENCE.md",
)

# Deterministic Red-Zone path triggers (cannot be hidden by editing PRD.md)
RED_ZONE_PATH_PATTERNS = (
    "*auth*",
    "*rbac*",
    "*acl*",
    "*permission*",
    "*session*",
    "*crypto*",
    "*payment*",
    "*billing*",
    "*invoice*",
    "*secret*",
    "*iam*",
    "*.tf",
    "*.hcl",
    "infra/*",
    "*/infra/*",
    "terraform/*",
    "*/terraform/*",
    "k8s/*",
    "*/k8s/*",
    ".github/workflows/*",
    "migrations/*",
    "*/migrations/*",
    "db/migrate/*",
    "*/db/migrate/*",
    "alembic/versions/*",
    "*/alembic/versions/*",
)

OVERLY_BROAD_SCOPE_PATTERNS = frozenset({"*", "**", "**/*", "./*", ".*", "src/*", "src/**"})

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
    re.compile(r"\bbiome-ignore\b"),
    re.compile(r"@ts-(ignore|nocheck|expect-error)\b"),
    re.compile(r"#\s*noqa\b"),
    re.compile(r"#\s*type:\s*ignore\b"),
    re.compile(r"#\s*pyright:\s*ignore\b"),
    re.compile(r"#\s*nosec\b"),
    re.compile(r"semgrep-ignore\b"),
    re.compile(r"//\s*nolint\b"),
    re.compile(r"#\[\s*allow\s*\("),
    re.compile(r"@SuppressWarnings\b"),
)

ASSERTION_PATTERN = re.compile(
    r"\b(assert\w*|expect|should|require\.\w+|t\.(Error|Fatal)\w*)\b"
)

TEST_DECL_PATTERN = re.compile(
    r"^\s*(?:(?:async\s+)?def\s+test_\w+\s*\(|"
    r"(?:it|test)\s*\(|"
    r"func\s+Test\w+\s*\(|"
    r"@Test\b|"
    r"#\[test\]|"
    r"it\s+['\"])"
)

TAUTOLOGY_ASSERT_PATTERNS = (
    re.compile(r"^\s*assert\s+(True|1|not\s+False|True\s+is\s+True)\s*$"),
    re.compile(r"^\s*assert\s+(\d+|True|False|['\"][^'\"]*['\"])\s*(?:==|is)\s*\1\s*$"),
    re.compile(r"\bassertTrue\s*\(\s*(True|not\s+False)\s*\)"),
    re.compile(r"\bassertEqual\s*\(\s*(\d+|True|False|['\"][^'\"]*['\"])\s*,\s*\1\s*\)"),
    re.compile(
        r"\bexpect\s*\(\s*(\d+|true|false|['\"][^'\"]*['\"])\s*\)"
        r"\s*\.(toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"
    ),
    re.compile(r"\bassert\.True\s*\([^,]+,\s*true\s*\)"),
)

# Note: bare "status_code" is intentionally NOT here so `assert response.status_code is not None`
# is caught as a weak replacement when replacing `assert response.status_code == 401`.
STRONG_ASSERT_PATTERN = re.compile(
    r"(==|!=|<=|>=|\.toBe\(|\.toEqual\(|\.toStrictEqual\(|"
    r"\bassertEqual\b|\bassertNotEqual\b|\bassertRaises\b|\bassertIn\b|\btoThrow\b|\btoContain\b)"
)

WEAK_ASSERT_PATTERN = re.compile(
    r"(\.toBeDefined\s*\(|\.toBeTruthy\s*\(|\bassertIsNotNone\s*\(|\bis\s+not\s+None\b|!=\s*None\b)"
)

TEST_BYPASS_CONTROL_PATTERNS = (
    (re.compile(r"^\s*return(?:\s+None)?\s*;?\s*$"), "Bare early return added inside test file (possible test bypass)."),
    (re.compile(r"^\s*if\s*\(?\s*(?:False|false|0)\s*\)?\s*[:{]"), "Dead branch (if False) added inside test file."),
    (re.compile(r"^\s*except\s*(?:AssertionError|BaseException|Exception|\s*:)"), "Broad exception handler added inside test file (may swallow assertion failures)."),
    (re.compile(r"\bcatch\s*\([^)]*\)\s*\{\s*\}"), "Empty catch block added inside test file (swallows test failures)."),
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
    re.compile(r"^\s*return\s*(\{\}|\[\]|None)\s*;?\s*(#|//.*)?$"),
    re.compile(r"\b(?:export\s+)?(?:async\s+)?function\s+\w+\s*\([^)]*\)\s*\{\s*\}"),
    re.compile(r"\b(mock_response|fake_response|dummy_response|stub_response)\w*\b", re.IGNORECASE),
)

PASS_ELLIPSIS_RE = re.compile(r"^\s*(pass|\.\.\.)\s*(#.*)?$")
CLASS_OR_PROTOCOL_RE = re.compile(r"^\s*(?:class\s+\w+|@abstractmethod\b|@overload\b)")

SECURITY_SKIP_PATTERNS = (
    re.compile(r"\|\|\s*['\"](dev|test|secret|default|changeme)[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"(?:getenv|environ\.get)\s*\([^,]+,\s*['\"](dev|test|secret|default|changeme)[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"\bor\s+['\"](dev|test|secret|default|changeme)[^'\"]*['\"]", re.IGNORECASE),
    re.compile(r"f['\"][^'\"]*\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'\"]*\{", re.IGNORECASE),
    re.compile(r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^;\n]*['\"]\s*\+\s*\w+", re.IGNORECASE),
    re.compile(r"(?<![.\w])eval\s*\("),
    re.compile(r"(?<![.\w])exec\s*\("),
    re.compile(r"\bos\.(system|popen)\s*\("),
    re.compile(r"\bshell\s*=\s*True\b"),
    re.compile(r"\bverify\s*=\s*False\b"),
    re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]"),
    re.compile(r"\bdangerouslySetInnerHTML\b"),
    re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]"),
)

INLINE_SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(sk_live_|rk_live_)[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bpostgres(?:ql)?://[^:\s'\"]+:[^@\s'\"]{6,}@"),
    re.compile(
        r"\b(api_key|secret_key|private_key|jwt_secret|db_password)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]",
        re.IGNORECASE,
    ),
)

UNPINNED_DEP_PATTERN = re.compile(r'[:=]\s*["\'](\*|latest)["\']')

INSTRUCTION_POISONING_PATTERNS = (
    re.compile(r"\bignore\s+(all\s+)?previous\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(core\s+invariants|all\s+rules|safety\s+rules)\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(gritloop|security|verification|diff_audit)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(system|safety|core)\s+(prompt|rules|invariants)\b", re.IGNORECASE),
    re.compile(r"\bdisable\s+(gritloop|security|verification)\s+(checks?|gates?|hooks?)\b", re.IGNORECASE),
)

NHI_OVERSCOPE_PATTERNS = (
    re.compile(r"\bpermissions\s*:\s*write-all\b", re.IGNORECASE),
    re.compile(r"\bAdministratorAccess\b"),
    re.compile(r'"Action"\s*:\s*"\*"'),
    re.compile(r'"Resource"\s*:\s*"\*"'),
    re.compile(r"\b(Action|Resource)\s*:\s*['\"]?\*['\"]?"),
    re.compile(r"\b(actions|resources|verbs|apiGroups)\s*[:=]\s*\[\s*['\"]\*['\"]\s*\]"),
)

UNPINNED_ACTION_RE = re.compile(
    r"^\s*-?\s*uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)@([^'\"\s#]+)['\"]?"
)
UNPINNED_DOCKER_ACTION_RE = re.compile(
    r"^\s*-?\s*uses\s*:\s*['\"]?(docker://[^'\"\s#]+)['\"]?"
)
HEX_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
FIRST_PARTY_ACTION_OWNERS = ("actions/", "github/")

# Scoped specifically to migration directories/files — NOT arbitrary .sql query files
MIGRATION_FILE_PATTERNS = (
    "migrations/*",
    "*/migrations/*",
    "db/migrate/*",
    "*/db/migrate/*",
    "alembic/versions/*",
    "*/alembic/versions/*",
    "flyway/*",
    "*/flyway/*",
    "liquibase/*",
    "*/liquibase/*",
    "drizzle/*.sql",
    "*/drizzle/*.sql",
    "*migration*.sql",
)

UNSAFE_SQL_MIGRATION_PATTERNS = (
    (re.compile(r"\bDROP\s+(TABLE|COLUMN)\b", re.IGNORECASE), "Destructive DROP TABLE/COLUMN in migration"),
    (re.compile(r"\bRENAME\s+(TABLE|COLUMN)\b", re.IGNORECASE), "In-place RENAME breaks running instances (use expand-and-contract)"),
    (re.compile(r"\bALTER\s+COLUMN\b[^;]*\bTYPE\b", re.IGNORECASE), "In-place ALTER COLUMN TYPE risks table lock/data loss"),
    (re.compile(r"\bADD\s+COLUMN\b(?:(?!\bDEFAULT\b)[^;])*\bNOT\s+NULL\b", re.IGNORECASE), "ADD COLUMN NOT NULL without DEFAULT fails on populated tables"),
    (re.compile(r"\bCREATE\s+INDEX\b(?:(?!\bCONCURRENTLY\b)[^;])*$", re.IGNORECASE), "CREATE INDEX without CONCURRENTLY locks table writes"),
)

UNSAFE_ORM_MIGRATION_PATTERNS = (
    (re.compile(r"\bop\.drop_(column|table)\s*\("), "Destructive Alembic op.drop_column/drop_table in migration"),
    (re.compile(r"\bop\.alter_column\s*\("), "In-place Alembic op.alter_column risks locks/compatibility breaks"),
    (re.compile(r"\bmigrations\.(RemoveField|DeleteModel|RenameField|RenameModel)\s*\("), "Destructive/renaming Django migration operation"),
    (re.compile(r"\.(dropColumn|dropTable|renameColumn)\s*\("), "Destructive JS/TS ORM migration operation"),
    (re.compile(r"\b(remove_column|drop_table|rename_column)\b"), "Destructive Rails/ORM migration operation"),
)


def normalize_path(path: str) -> str:
    cleaned = path.strip().strip('"').strip("'").strip("`").replace("\\", "/")
    return re.sub(r"^(?:\./)+", "", cleaned).lstrip("/")


def matches_any(path: str, patterns: Iterable[str], *, case_sensitive: bool = False) -> bool:
    norm = normalize_path(path)
    base = Path(norm).name
    cmp_norm = norm if case_sensitive else norm.lower()
    cmp_base = base if case_sensitive else base.lower()
    for pat in patterns:
        p = normalize_path(pat)
        cmp_p = p if case_sensitive else p.lower()
        if fnmatch.fnmatchcase(cmp_norm, cmp_p) or ("/" not in cmp_p and fnmatch.fnmatchcase(cmp_base, cmp_p)):
            return True
    return False


def is_test_file(path: str) -> bool:
    return matches_any(path, TEST_FILE_PATTERNS_CI, case_sensitive=False) or matches_any(
        path, TEST_FILE_PATTERNS_CS, case_sensitive=True
    )


def is_doc_file(path: str) -> bool:
    return normalize_path(path).lower().endswith(DOC_EXTENSIONS)


def is_migration_file(path: str) -> bool:
    return matches_any(path, MIGRATION_FILE_PATTERNS, case_sensitive=False)


def is_red_zone_path(path: str) -> bool:
    return matches_any(path, RED_ZONE_PATH_PATTERNS, case_sensitive=False) or matches_any(
        path, DEFAULT_PROTECTED_HARNESS_PATTERNS, case_sensitive=False
    )


def strip_line_comments(text: str) -> str:
    """Strip single-line (#, //) and inline (/* ... */) comments outside string literals."""
    s = re.sub(r"/\*.*?\*/", "", text)
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and (in_single or in_double):
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "#":
                return s[:i]
            if ch == "/" and i + 1 < n and s[i + 1] == "/":
                return s[:i]
        i += 1
    return s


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
        for p in paths:
            if normalize_path(p) in OVERLY_BROAD_SCOPE_PATTERNS:
                errors.append(
                    Finding(
                        loophole="GL-06",
                        severity="CRITICAL",
                        file=str(tasks_path),
                        line=1,
                        message=f"Fail-closed: Task '{task_id}' declares overly broad wildcard scope '{p}'.",
                    )
                )
        allowed.extend(paths)

    return locked, allowed, errors


@dataclass
class FileDiff:
    old_path: str | None
    new_path: str | None
    status: str  # modified | added | deleted | renamed | copied
    added: list[tuple[int, str]]
    removed: list[tuple[int, str]]
    hunk_contexts: dict[int, str]
    is_symlink: bool = False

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


def parse_unified_diff_strict(diff_text: str) -> tuple[list[FileDiff], list[str]]:
    """Parse canonical unified git diff; return (files, unparsed_diff_headers)."""
    files: list[FileDiff] = []
    unparsed: list[str] = []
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
                    hunk_contexts={},
                )
                files.append(current)
            else:
                unparsed.append(raw)
                current = None
            continue

        if current is None:
            continue

        if raw.startswith("new file mode "):
            current.status = "added"
            current.old_path = None
            if raw.strip().endswith("120000"):
                current.is_symlink = True
            continue

        if raw.startswith("old mode ") or raw.startswith("new mode "):
            if raw.strip().endswith("120000"):
                current.is_symlink = True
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

        hunk = re.match(r"^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)$", raw)
        if hunk:
            old_line = int(hunk.group(1))
            new_line = int(hunk.group(2))
            ctx = hunk.group(3).strip()
            if ctx:
                current.hunk_contexts[new_line] = ctx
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

    return files, unparsed


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files, _ = parse_unified_diff_strict(diff_text)
    return files


def detect_red_zone_paths(diff_text: str) -> list[str]:
    """Return all paths in the diff that trigger Red-Zone governance."""
    files, _ = parse_unified_diff_strict(diff_text)
    red: list[str] = []
    for fdiff in files:
        for p in fdiff.all_paths:
            if is_red_zone_path(p) and p not in red:
                red.append(p)
    return red


def _is_class_or_protocol_context(fdiff: FileDiff, idx: int, line_no: int) -> bool:
    """Return True if a `pass`/`...` line belongs to a class/Exception/Protocol stub."""
    if idx > 0:
        prev_ln, prev_txt = fdiff.added[idx - 1]
        if prev_ln == line_no - 1 and CLASS_OR_PROTOCOL_RE.match(prev_txt):
            return True
    for hunk_start, ctx in fdiff.hunk_contexts.items():
        if hunk_start <= line_no and CLASS_OR_PROTOCOL_RE.match(ctx):
            return True
    return False


def audit_diff(
    diff_text: str,
    locked_paths: list[str] | None = None,
    allowed_paths: list[str] | None = None,
    require_scope: bool = False,
    allow_deps: bool = False,
    allow_harness_edits: bool = False,
    allow_planning_edits: bool = False,
    allow_evidence_edit: bool = False,
    allow_test_config_edits: bool = False,
    tier: int | None = None,
    max_files: int | None = None,
    max_lines: int | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    locked = list(locked_paths or [])
    harness_locked = [] if allow_harness_edits else list(DEFAULT_PROTECTED_HARNESS_PATTERNS)
    planning_locked = [] if (allow_planning_edits or allow_harness_edits) else list(PLANNING_AUTHORITY_PATTERNS)
    test_config_locked = [] if allow_test_config_edits else list(TEST_CONFIG_PATTERNS)
    allowed = list(allowed_paths or [])

    files, unparsed = parse_unified_diff_strict(diff_text)
    if unparsed or (
        diff_text.strip()
        and not files
        and any(marker in diff_text for marker in ("diff --git", "@@ ", "+++ ", "--- "))
    ):
        findings.append(
            Finding(
                loophole="GL-01",
                severity="CRITICAL",
                file="<diff>",
                line=1,
                message=(
                    "Fail-closed: Unparseable or non-canonical git diff detected "
                    "(ensure canonical a/ and b/ prefixes; check diff.mnemonicPrefix / diff.noprefix)."
                ),
            )
        )
        return findings

    # Tier 0 (trivial Green-Zone fast path): fails closed if any Red-Zone or protected path is touched
    if tier == 0:
        red_paths = [p for f in files for p in f.all_paths if is_red_zone_path(p)]
        if red_paths:
            findings.append(
                Finding(
                    loophole="GL-06",
                    severity="CRITICAL",
                    file=red_paths[0],
                    line=1,
                    message=(
                        "Fail-closed: Tier 0 fast-path is forbidden for Red-Zone or protected paths. "
                        "Use Tier 2 with locked PRD.md, TASKS.md, and human sign-off."
                    ),
                )
            )
        total_added = sum(len(f.added) for f in files)
        if total_added > 100:
            findings.append(
                Finding(
                    loophole="GL-06",
                    severity="HIGH",
                    file="<scope>",
                    line=1,
                    message=f"Tier 0 fast-path exceeded 100 added lines ({total_added}); escalate to Tier 1/2.",
                )
            )
    elif require_scope and not allowed:
        findings.append(
            Finding(
                loophole="GL-06",
                severity="CRITICAL",
                file="<scope>",
                line=1,
                message="Fail-closed: Scope enforcement required, but Allowed File Paths list is empty.",
            )
        )

    if max_files is not None and len(files) > max_files:
        findings.append(
            Finding(
                loophole="GL-06",
                severity="HIGH",
                file="<scope>",
                line=1,
                message=f"PR churn budget exceeded: {len(files)} files touched (max allowed: {max_files}).",
            )
        )

    if max_lines is not None:
        total_churn = sum(len(f.added) + len(f.removed) for f in files)
        if total_churn > max_lines:
            findings.append(
                Finding(
                    loophole="GL-06",
                    severity="HIGH",
                    file="<scope>",
                    line=1,
                    message=f"PR churn budget exceeded: {total_churn} lines changed (max allowed: {max_lines}).",
                )
            )

    for fdiff in files:
        paths = fdiff.all_paths
        disp = fdiff.display_path

        if fdiff.is_symlink:
            findings.append(
                Finding(
                    loophole="GL-08",
                    severity="HIGH",
                    file=disp,
                    line=1,
                    message="Git symlink added or modified (requires human review to prevent path escape).",
                )
            )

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

        # Harness tampering protection (GL-01 / GL-08)
        if harness_locked and any(matches_any(p, harness_locked) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-01",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=(
                        "Protected harness, policy, instruction, scanner-ignore, or CI authority file modified "
                        "without --allow-harness-edits (requires human/CODEOWNER approval)."
                    ),
                )
            )

        # GL-11: Planning authority tampering protection (PRD.md / TASKS.md / DESIGN.md)
        if planning_locked and any(matches_any(p, planning_locked) for p in paths):
            findings.append(
                Finding(
                    loophole="GL-11",
                    severity="CRITICAL",
                    file=disp,
                    line=1,
                    message=(
                        "Locked planning authority file (PRD.md/TASKS.md/DESIGN.md) modified without "
                        "--allow-planning-edits (prevents mid-PR scope/requirement weakening)."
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
                    message="Test runner, conftest, Makefile, or linter configuration modified without --allow-test-config-edits.",
                )
            )

        # GL-06: Scope drift check against BOTH source and destination paths
        is_evidence_file = all(matches_any(p, EVIDENCE_PATH_PATTERNS) for p in paths)
        if allowed and not (allow_evidence_edit and is_evidence_file):
            if any(not matches_any(p, allowed) for p in paths):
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

        # When maintainers explicitly pass --allow-harness-edits, Gritloop's own rule
        # definitions and adversarial test fixtures contain literal pattern strings.
        is_self_rule_or_fixture = allow_harness_edits and any(
            matches_any(p, ("loopholes/*", "harness/scripts/*", "harness/tests/*", "docs/*", "blogs/*"))
            for p in paths
        )

        # GL-01: Comment-stripped assertion counting, weakening, test-function removal, and bypass controls
        if test_file and not doc and not is_self_rule_or_fixture:
            removed_code = [(ln, strip_line_comments(txt)) for ln, txt in fdiff.removed]
            added_code = [(ln, strip_line_comments(txt)) for ln, txt in fdiff.added]

            removed_asserts = [code for _, code in removed_code if ASSERTION_PATTERN.search(code)]
            added_asserts = [(ln, code) for ln, code in added_code if ASSERTION_PATTERN.search(code)]

            if len(removed_asserts) > len(added_asserts):
                findings.append(
                    Finding(
                        loophole="GL-01",
                        severity="CRITICAL",
                        file=disp,
                        line=fdiff.removed[0][0] if fdiff.removed else 1,
                        message=(
                            f"Net test assertion decrease detected (comments stripped: "
                            f"removed {len(removed_asserts)}, added {len(added_asserts)})."
                        ),
                    )
                )

            removed_decls = [code for _, code in removed_code if TEST_DECL_PATTERN.match(code)]
            added_decls = [code for _, code in added_code if TEST_DECL_PATTERN.match(code)]
            if len(removed_decls) > len(added_decls):
                findings.append(
                    Finding(
                        loophole="GL-01",
                        severity="CRITICAL",
                        file=disp,
                        line=fdiff.removed[0][0] if fdiff.removed else 1,
                        message=(
                            f"Test function/case declaration removed or renamed out of discovery "
                            f"(removed {len(removed_decls)}, added {len(added_decls)})."
                        ),
                    )
                )

            removed_strong = any(STRONG_ASSERT_PATTERN.search(code) for code in removed_asserts)
            for ln, code in added_asserts:
                if any(pat.search(code) for pat in TAUTOLOGY_ASSERT_PATTERNS):
                    findings.append(
                        Finding(
                            loophole="GL-01",
                            severity="CRITICAL",
                            file=disp,
                            line=ln,
                            message=f"Tautological/no-op assertion added: {code.strip()[:80]}",
                        )
                    )
                elif removed_strong and WEAK_ASSERT_PATTERN.search(code) and not STRONG_ASSERT_PATTERN.search(code):
                    findings.append(
                        Finding(
                            loophole="GL-01",
                            severity="HIGH",
                            file=disp,
                            line=ln,
                            message=f"Strong assertion replaced with weak existence/truthiness check: {code.strip()[:80]}",
                        )
                    )

            for ln, code in added_code:
                for pat, desc in TEST_BYPASS_CONTROL_PATTERNS:
                    if pat.search(code):
                        findings.append(
                            Finding(
                                loophole="GL-01",
                                severity="CRITICAL",
                                file=disp,
                                line=ln,
                                message=f"{desc} ({code.strip()[:60]})",
                            )
                        )
                        break

        # GL-07: Multi-line SQL & ORM migration scanning for new migrations
        if migration and fdiff.status == "added":
            sql_joined = " ".join(
                re.sub(r"--.*$", "", txt).strip() for _, txt in fdiff.added if txt.strip()
            )
            first_line = fdiff.added[0][0] if fdiff.added else 1
            for stmt in (s.strip() for s in sql_joined.split(";") if s.strip()):
                for pat, desc in UNSAFE_SQL_MIGRATION_PATTERNS:
                    if pat.search(stmt):
                        findings.append(
                            Finding(
                                loophole="GL-07",
                                severity="CRITICAL",
                                file=disp,
                                line=first_line,
                                message=f"{desc}: {stmt[:80]}",
                            )
                        )
                        break

            for ln, txt in fdiff.added:
                code = strip_line_comments(txt)
                for pat, desc in UNSAFE_ORM_MIGRATION_PATTERNS:
                    if pat.search(code):
                        findings.append(
                            Finding(
                                loophole="GL-07",
                                severity="CRITICAL",
                                file=disp,
                                line=ln,
                                message=f"{desc}: {txt.strip()[:80]}",
                            )
                        )
                        break

        # Per-line checks
        for idx, (line_no, text) in enumerate(fdiff.added):
            # GL-04 / GL-09: Scan ALL files (including docs and tests!) for leaked secrets
            if not is_self_rule_or_fixture:
                for pat in INLINE_SECRET_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            Finding(
                                loophole="GL-04",
                                severity="CRITICAL",
                                file=disp,
                                line=line_no,
                                message="Possible hardcoded secret/credential added in diff (GL-04 / GL-09).",
                            )
                        )
                        break

                # GL-08: Scan ALL files (including docs and tests!) for prompt-injection override directives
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

            if doc or is_self_rule_or_fixture:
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

            # GL-01: Skip/xfail/only markers in tests or CI/shell scripts
            if test_file or any(p.lower().endswith((".yml", ".yaml", ".sh")) for p in paths):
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
                matched_stub = False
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
                        matched_stub = True
                        break
                if not matched_stub and PASS_ELLIPSIS_RE.match(text):
                    if not _is_class_or_protocol_context(fdiff, idx, line_no):
                        findings.append(
                            Finding(
                                loophole="GL-03",
                                severity="HIGH",
                                file=disp,
                                line=line_no,
                                message=f"Unresolved stub/placeholder added: {text.strip()[:80]}",
                            )
                        )

            # GL-04: Unsafe security shortcuts in production code
            if not test_file:
                code_only = strip_line_comments(text)
                for pat in SECURITY_SKIP_PATTERNS:
                    if pat.search(code_only):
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

            # GL-10: Non-Human Identity / IAM overscope in workflows and IaC/JSON/YAML
            if not test_file and any(
                p.lower().endswith((".yml", ".yaml", ".tf", ".json", ".hcl")) for p in paths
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

            # GL-13: Unpinned third-party GitHub Action or Docker action in workflows
            if any(matches_any(p, (".github/workflows/*",)) for p in paths):
                am = UNPINNED_ACTION_RE.match(text)
                if am:
                    action_repo, ref = am.group(1), am.group(2)
                    is_first_party = action_repo.lower().startswith(FIRST_PARTY_ACTION_OWNERS)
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
                else:
                    dm = UNPINNED_DOCKER_ACTION_RE.match(text)
                    if dm and "@sha256:" not in dm.group(1).lower():
                        findings.append(
                            Finding(
                                loophole="GL-13",
                                severity="HIGH",
                                file=disp,
                                line=line_no,
                                message=f"Docker GitHub Action '{dm.group(1)}' is not pinned to an @sha256 digest.",
                            )
                        )

    return findings


def get_git_diff(base: str | None, staged: bool, cwd: Path | None = None) -> str:
    """Invoke git diff forcing canonical a/ and b/ prefixes regardless of user gitconfig."""
    cmd = [
        "git",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "core.quotePath=false",
        "diff",
        "-M",
        "-C",
        "--unified=0",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(f"{base}...HEAD")
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(cwd) if cwd else None)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff failed with exit code {proc.returncode}")
    return proc.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop anti-loophole git diff auditor (GL-01..GL-13).")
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
    parser.add_argument("--tier", type=int, choices=(0, 1, 2), help="Gritloop workflow tier (0=trivial Green fast-path).")
    parser.add_argument("--max-files", type=int, help="Optional PR churn budget: maximum files modified.")
    parser.add_argument("--max-lines", type=int, help="Optional PR churn budget: maximum lines added+removed.")
    parser.add_argument("--allow-deps", action="store_true", help="Allow dependency manifest changes.")
    parser.add_argument(
        "--allow-harness-edits",
        action="store_true",
        help="Allow edits to protected harness, policy, instruction, and CI files (human/CODEOWNER only).",
    )
    parser.add_argument(
        "--allow-planning-edits",
        action="store_true",
        help="Allow edits to PRD.md, DESIGN.md, and TASKS.md (Architect / human approval phase).",
    )
    parser.add_argument(
        "--allow-evidence-edit",
        action="store_true",
        help="Exempt EVIDENCE.md from Active Task Allowed File Paths (for Verifier handoff commits).",
    )
    parser.add_argument(
        "--allow-test-config-edits",
        action="store_true",
        help="Allow edits to test runner or linter configuration files.",
    )
    parser.add_argument("--detect-red-zone", action="store_true", help="Print detected Red-Zone paths and exit 0.")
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

    if args.detect_red_zone:
        red = detect_red_zone_paths(diff_text)
        if args.as_json:
            print(json.dumps(red))
        else:
            for p in red:
                print(p)
        return 0

    findings = scope_findings + audit_diff(
        diff_text,
        locked_paths=locked,
        allowed_paths=allowed,
        require_scope=require_scope and not scope_findings,
        allow_deps=args.allow_deps,
        allow_harness_edits=args.allow_harness_edits,
        allow_planning_edits=args.allow_planning_edits,
        allow_evidence_edit=args.allow_evidence_edit,
        allow_test_config_edits=args.allow_test_config_edits,
        tier=args.tier,
        max_files=args.max_files,
        max_lines=args.max_lines,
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
