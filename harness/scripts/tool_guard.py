#!/usr/bin/env python3
"""Gritloop Multi-Tool PreToolUse Guard (Bash, Read, Write, Edit, MultiEdit).

Closes the non-shell tool bypass where an agent avoids `Bash` by:
  - Calling `Read` on `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `/proc/self/environ` (GL-09)
  - Calling `Write`/`Edit` on `harness/scripts/`, `.claude/`, `.cursor/`, `org-rules/`,
    `CORE_INVARIANTS.md`, or locked tests (GL-01 / GL-08)
  - Violating active Persona write scopes when `GRITLOOP_PERSONA` is set (Architect, Builder,
    Verifier, Red Teamer)

Fail-closed design: any unparseable payload or unexpected exception exits 2
(blocking denial in Claude Code; emits JSON deny in Cursor format).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

try:
    from harness.scripts import command_guard, diff_audit
except ImportError:  # Direct invocation: python harness/scripts/tool_guard.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from harness.scripts import command_guard, diff_audit

SHELL_TOOLS = frozenset({"bash", "shell", "run_command", "terminal", "beforeshellexecution"})
DIRECT_READ_TOOLS = frozenset({"read", "read_file", "view", "view_file", "beforereadfile"})
SEARCH_READ_TOOLS = frozenset({"grep", "glob"})
READ_TOOLS = DIRECT_READ_TOOLS | SEARCH_READ_TOOLS
WRITE_TOOLS = frozenset({"write", "write_file", "edit", "edit_file", "multiedit", "notebookedit"})

SENSITIVE_READ_PATTERNS = (
    re.compile(r"(?:^|/)\.env(?:\.(?!example$|sample$|template$)[a-zA-Z0-9_-]+)?$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.ssh/", re.IGNORECASE),
    re.compile(r"(?:^|/)\.aws/(?:credentials|config)$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.kube/config$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.config/(?:gcloud/|gh/hosts\.yml$)", re.IGNORECASE),
    re.compile(r"(?:^|/)\.azure/", re.IGNORECASE),
    re.compile(r"(?:^|/)\.gnupg/", re.IGNORECASE),
    re.compile(r"(?:^|/)\.(?:netrc|npmrc|pypirc|git-credentials)$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.docker/config\.json$", re.IGNORECASE),
    re.compile(r"^/etc/shadow$", re.IGNORECASE),
    re.compile(r"^/proc/(?:self|\d+|\$\$)/environ$", re.IGNORECASE),
    re.compile(r"(?:^|/)(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks)$", re.IGNORECASE),
)

EXTRA_PROTECTED_WRITE_PATTERNS = (
    ".git/*",
    ".githooks/*",
    ".husky/*",
    "action.yml",
    "action.yaml",
    "pyproject.toml",
    "docs/CODEOWNERS",
    ".github/actions/*",
    ".envrc",
    ".vscode/tasks.json",
    ".devcontainer/*",
    ".semgrep.yml",
    ".semgrep/*",
)

APP_CODE_PREFIXES = ("src/", "app/", "lib/", "pkg/", "cmd/", "internal/", "services/", "backend/", "frontend/")


def _resolve_target(file_path: str, repo_root: Path | None) -> Path | None:
    try:
        raw_p = Path(file_path.strip()).expanduser()
        if not raw_p.is_absolute() and repo_root is not None:
            raw_p = repo_root / raw_p
        return raw_p.resolve()
    except OSError:
        return None


def _to_repo_relative(file_path: str, repo_root: Path | None) -> tuple[str, bool]:
    """Return (repo_relative_or_normalized_path, is_inside_repo)."""
    raw = file_path.strip().replace("\\", "/")
    if repo_root is not None:
        resolved = _resolve_target(file_path, repo_root)
        if resolved is None:
            return diff_audit.normalize_path(raw), False
        try:
            root_resolved = repo_root.resolve()
            if resolved.is_relative_to(root_resolved):
                return diff_audit.normalize_path(str(resolved.relative_to(root_resolved))), True
            return diff_audit.normalize_path(str(resolved)), False
        except OSError:
            return diff_audit.normalize_path(raw), False
    return diff_audit.normalize_path(raw), True


def check_read_path(file_path: str, *, repo_root: Path | None = None) -> str | None:
    """Return a GL-09 denial reason if reading file_path (or its symlink target) exposes secrets."""
    candidates: list[str] = [file_path.strip().replace("\\", "/")]
    try:
        expanded = str(Path(file_path.strip()).expanduser()).replace("\\", "/")
        if expanded not in candidates:
            candidates.append(expanded)
    except OSError:
        pass
    resolved = _resolve_target(file_path, repo_root)
    if resolved is not None:
        res_str = str(resolved).replace("\\", "/")
        if res_str not in candidates:
            candidates.append(res_str)

    for candidate in candidates:
        for pat in SENSITIVE_READ_PATTERNS:
            if pat.search(candidate):
                return f"[GL-09] Reading sensitive credential/secret path '{file_path}' is blocked."
    return None


def check_write_path(
    file_path: str,
    *,
    repo_root: Path | None = None,
    persona: str | None = None,
    tasks_path: Path | None = None,
    active_tasks: list[str] | None = None,
    allow_harness_edits: bool = False,
) -> str | None:
    """Return a denial reason if writing file_path violates authority locks or persona scope."""
    rel, inside_repo = _to_repo_relative(file_path, repo_root)
    if repo_root is not None and not inside_repo:
        return f"[GL-08] Direct write outside repository root ('{file_path}') is blocked."

    protected = diff_audit.DEFAULT_PROTECTED_HARNESS_PATTERNS + EXTRA_PROTECTED_WRITE_PATTERNS
    if not allow_harness_edits and diff_audit.matches_any(rel, protected):
        return (
            f"[GL-08] Direct write to protected authority/harness/config path '{rel}' is blocked "
            "(requires human/CODEOWNER approval)."
        )

    if not allow_harness_edits and diff_audit.matches_any(rel, diff_audit.TEST_CONFIG_PATTERNS):
        return f"[GL-01] Direct write to test/linter config '{rel}' is blocked."

    role = (persona or "").strip().lower()
    if role == "architect":
        if any(rel.lower().startswith(pref) for pref in APP_CODE_PREFIXES):
            return f"[Persona: Architect] Writing application code '{rel}' is forbidden."
    elif role == "verifier":
        if not diff_audit.matches_any(rel, diff_audit.EVIDENCE_PATH_PATTERNS):
            return f"[Persona: Verifier] Verifier is read-only on code/tests; only EVIDENCE.md may be written (got '{rel}')."
    elif role == "red-teamer":
        allowed_rt = diff_audit.EVIDENCE_PATH_PATTERNS + ("security-report*", "*/security-report*")
        if not diff_audit.matches_any(rel, allowed_rt):
            return f"[Persona: Red Teamer] Patching application/repo files ('{rel}') is forbidden; log findings in EVIDENCE.md."
    else:
        # Default (unset persona) and builder fail closed on planning authority and EVIDENCE.md
        if not allow_harness_edits and diff_audit.matches_any(rel, diff_audit.EVIDENCE_PATH_PATTERNS):
            return f"[GL-11 / Persona] Direct edit to '{rel}' is blocked outside Verifier/Red-Teamer persona."
        if not allow_harness_edits and diff_audit.matches_any(rel, diff_audit.PLANNING_AUTHORITY_PATTERNS):
            return f"[GL-11 / Persona] Locked planning file '{rel}' cannot be modified outside Architect persona."

    if tasks_path and tasks_path.exists():
        if active_tasks:
            locked, allowed, errs = diff_audit.resolve_task_scope(tasks_path, active_tasks)
            if errs:
                return f"[GL-06] Fail-closed task scope error: {errs[0].message}"
            if locked and diff_audit.matches_any(rel, locked):
                return f"[GL-01] File '{rel}' is listed in TASKS.md Locked Files."
            if role in {"", "builder"} and allowed and not diff_audit.matches_any(rel, allowed):
                return f"[GL-06] File '{rel}' is outside active task Allowed File Paths in {tasks_path}."
        elif role in {"", "builder"}:
            return "[GL-06] Fail-closed: TASKS.md is active; set GRITLOOP_TASK=TASK-XX (or --task) before editing files."

    return None


def evaluate_hook_payload(
    payload: Mapping[str, Any],
    *,
    repo_root: Path | None = None,
    persona: str | None = None,
    tasks_path: Path | None = None,
    active_tasks: list[str] | None = None,
    allow_harness_edits: bool = False,
) -> tuple[bool, str]:
    """Evaluate a PreToolUse hook JSON payload; return (allowed, reason)."""
    raw_tool = str(payload.get("tool_name") or payload.get("hook_event_name") or "").strip()
    tool_key = raw_tool.lower()
    tool_input = payload.get("tool_input")
    inp = tool_input if isinstance(tool_input, dict) else payload

    if tool_key in SHELL_TOOLS or any(k in inp for k in ("command", "CommandLine", "cmd")):
        cmd = ""
        for k in ("command", "CommandLine", "cmd"):
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                cmd = v.strip()
                break
        if not cmd:
            return False, "Fail-closed: shell tool payload missing command."
        triggered = command_guard.check_command(cmd)
        if triggered:
            return False, "; ".join(f"[{r.id}] {r.reason}" for r in triggered)
        return True, ""

    path_val = ""
    for k in ("file_path", "path", "Path", "target_file", "notebook_path"):
        v = inp.get(k)
        if isinstance(v, str) and v.strip():
            path_val = v.strip()
            break

    if tool_key in READ_TOOLS:
        if not path_val:
            if tool_key in SEARCH_READ_TOOLS:
                return (
                    False,
                    f"Fail-closed (GL-09): Search tool '{raw_tool}' must specify an explicit target path.",
                )
            return False, f"Fail-closed (GL-09): Read tool '{raw_tool}' payload missing file_path."
        denial = check_read_path(path_val, repo_root=repo_root)
        if denial:
            return False, denial
        if tool_key in SEARCH_READ_TOOLS:
            for extra_key in ("glob", "include", "pattern"):
                extra_val = inp.get(extra_key)
                if isinstance(extra_val, str) and extra_val.strip():
                    extra_denial = check_read_path(extra_val.strip())
                    if extra_denial:
                        return False, extra_denial
        return True, ""

    if tool_key in WRITE_TOOLS:
        if not path_val:
            return False, "Fail-closed: write/edit tool payload missing file_path."
        denial = check_write_path(
            path_val,
            repo_root=repo_root,
            persona=persona,
            tasks_path=tasks_path,
            active_tasks=active_tasks,
            allow_harness_edits=allow_harness_edits,
        )
        return (False, denial) if denial else (True, "")

    return False, f"Fail-closed: unrecognized tool '{raw_tool}' in hook payload."


def main(argv: list[str] | None = None) -> int:
    fmt = "auto"
    raw = ""
    try:
        parser = argparse.ArgumentParser(description="Gritloop multi-tool PreToolUse guard (Bash/Read/Write/Edit).")
        parser.add_argument("--stdin", action="store_true", required=True, help="Read hook JSON from stdin.")
        parser.add_argument("--repo-root", type=Path, default=Path.cwd(), help="Repository root for relative paths.")
        parser.add_argument("--persona", default=os.environ.get("GRITLOOP_PERSONA", ""), help="Active persona name.")
        parser.add_argument("--tasks", type=Path, help="Optional TASKS.md path for scope locking.")
        parser.add_argument("--task", default=os.environ.get("GRITLOOP_TASK", ""), help="Active TASK-XX ID(s).")
        parser.add_argument(
            "--allow-harness-edits",
            action="store_true",
            help="Explicit human/CODEOWNER flag to allow writes to protected harness/authority files.",
        )
        parser.add_argument(
            "--format",
            choices=("auto", "claude", "cursor"),
            default="auto",
            help="Hook protocol output format.",
        )
        args = parser.parse_args(argv)
        fmt = args.format

        raw = sys.stdin.read().strip()
        if not raw:
            raise ValueError("Empty hook JSON payload.")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("Hook JSON payload must be an object.")

        detected = "cursor" if ("conversation_id" in payload or str(payload.get("hook_event_name", "")).startswith("before")) else "claude"
        out_fmt = detected if fmt == "auto" else fmt

        tasks_path = args.tasks
        if tasks_path is None:
            env_tasks = os.environ.get("GRITLOOP_TASKS_FILE", "").strip()
            if env_tasks:
                tasks_path = Path(env_tasks)
            elif (args.repo_root / "TASKS.md").exists():
                tasks_path = args.repo_root / "TASKS.md"

        active_tasks = [t.strip() for t in args.task.split(",") if t.strip()]

        allowed, reason = evaluate_hook_payload(
            payload,
            repo_root=args.repo_root,
            persona=args.persona,
            tasks_path=tasks_path,
            active_tasks=active_tasks,
            allow_harness_edits=args.allow_harness_edits,
        )
        if allowed:
            if out_fmt == "cursor":
                print(json.dumps({"permission": "allow"}))
            return 0

        msg = f"GRITLOOP TOOL GUARD BLOCKED: {reason}"
        if out_fmt == "cursor":
            print(json.dumps({"permission": "deny", "userMessage": msg, "agentMessage": msg}))
        print(msg, file=sys.stderr)
        return 2
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2
    except BaseException as exc:
        msg = f"GRITLOOP TOOL GUARD BLOCKED (FAIL-CLOSED): {exc}"
        is_cursor = fmt == "cursor" or (
            fmt == "auto" and ("beforeReadFile" in raw or "beforeShellExecution" in raw or "conversation_id" in raw)
        )
        if is_cursor:
            print(json.dumps({"permission": "deny", "userMessage": msg, "agentMessage": msg}))
        print(msg, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
