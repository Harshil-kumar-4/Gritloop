#!/usr/bin/env python3
"""Gritloop Pre-Command Guard (GL-02: Destructive Ops & GL-09: Credential Exfiltration).

Inspects a shell command string (via --cmd or agent hook JSON on --stdin),
normalizes shell obfuscations (path prefixes, backslash escapes, empty quotes,
shlex token reconstruction), and blocks destructive DB, filesystem, git,
container, cloud, credential-read/exfil, or obfuscated commands before execution.

Trust Model Note:
  Command/hook inspection is a defense-in-depth pre-execution filter and CANNOT
  be the sole security boundary over a Turing-complete shell. Always pair it
  with an isolated sandbox (see harness/sandbox/), read-only authority mounts,
  least-privilege ephemeral DB roles, egress filtering, and zero prod creds.

Exit codes:
  0 — Command allowed
  2 — Command BLOCKED (rule triggered, parse error, OR unexpected exception — fail closed)
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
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
        re.compile(r"\bDROP\s+(?:/\*.*?\*/\s*)?(DATABASE|SCHEMA|TABLE)\b", re.IGNORECASE),
        "Destructive SQL DROP detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-DB-TRUNCATE",
        re.compile(r"\bTRUNCATE\s+(?:/\*.*?\*/\s*)?(TABLE\s+)?[a-zA-Z0-9_\"`.]+", re.IGNORECASE),
        "Destructive SQL TRUNCATE detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-DB-DELETE-UNSCOPED",
        re.compile(
            r"\bDELETE\s+(?:/\*.*?\*/\s*)?FROM\s+[a-zA-Z0-9_\"`.]+(?![^;'\"]*\bWHERE\b)|"
            r"\bDELETE\s+(?:/\*.*?\*/\s*)?FROM\s+[a-zA-Z0-9_\"`.]+[^;'\"]*\bWHERE\s+(1\s*=\s*1|true\b|'[^']*'\s*=\s*'[^']*')",
            re.IGNORECASE,
        ),
        "Unscoped or tautological SQL DELETE FROM detected.",
    ),
    BlockRule(
        "GL-02-DB-SQL-FILE",
        re.compile(
            r"\b(psql|mysql|sqlite3)\b[^;&|\n]*(\s-f\s+\S+|\s--file(?:=|\s+)\S+|\s<\s*\S+)",
            re.IGNORECASE,
        ),
        "External SQL script execution or stdin redirection via CLI bypasses SQL guard inspection (Red Zone).",
    ),
    BlockRule(
        "GL-02-MIGRATE-RESET",
        re.compile(
            r"\b(prisma|drizzle|alembic|django|rails|knex|sequelize|typeorm|npm|pnpm|yarn|bun|make)\b.*"
            r"\b(migrate[:\s]+reset|db:drop|db:reset|db:purge|reset-db|flush)\b",
            re.IGNORECASE,
        ),
        "Database wipe/reset command detected.",
    ),
    BlockRule(
        "GL-02-FS-RM-RECURSIVE",
        re.compile(
            r"(?:^|[;&|(\s])rm\s+(?:[^;&|\n]*\s)?("
            r"-[a-zA-Z]*[rR][a-zA-Z]*|"
            r"--recursive\b"
            r")",
        ),
        "Recursive filesystem deletion (rm -r / rm -rf) detected (Red Zone — human approval required).",
    ),
    BlockRule(
        "GL-02-FS-FIND-DELETE",
        re.compile(
            r"(\bfind\b[^;&|\n]*(\s-delete\b|\s-exec\b[^;&|\n]*\brm\b)|"
            r"\bxargs\b[^;&|\n]*\brm\b)",
            re.IGNORECASE,
        ),
        "Recursive or piped deletion via find/xargs rm detected.",
    ),
    BlockRule(
        "GL-02-FS-RM-ROOT",
        re.compile(r"(?:^|[;&|(\s])rm\s+[^;&|\n]*(\s/(\s|$|\*)|\s~(/|\s|$)|\s\.\.(/|\s|$))"),
        "Deletion targeting root, home, or parent directory detected.",
    ),
    BlockRule(
        "GL-02-PS-WIPE",
        re.compile(
            r"(\b(Remove-Item|ri|del|rmdir)\b.*-(Recurse|Force|r|fo)\b|"
            r"\[System\.IO\.Directory\]::Delete\s*\()",
            re.IGNORECASE,
        ),
        "PowerShell forced or recursive delete detected.",
    ),
    BlockRule(
        "GL-02-SDK-WIPE",
        re.compile(
            r"(\b(shutil\.rmtree|fs\.rmSync|fs\.rmdirSync|fs\.promises\.rm|fs\.rm|rimraf|"
            r"os\.system|os\.popen|os\.unlink|os\.remove|os\.rmdir|"
            r"subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(|"
            r"\bPath\s*\([^)]*\)\s*\.unlink\s*\(|"
            r"\.promises\.rm\s*\(|"
            r"fs/promises['\"]\)\.rm\s*\(|"
            r"child_process['\"]?\)\.(?:exec|execSync|spawn|spawnSync)\s*\(|"
            r"getattr\s*\([^,]+,\s*['\"][^'\"]*rm[^'\"]*tree)",
            re.IGNORECASE,
        ),
        "Inline recursive deletion or shell exec via scripting SDK detected.",
    ),
    BlockRule(
        "GL-02-GIT-FORCE",
        re.compile(
            r"\bgit\b(?:\s+(?:-[Cc]\s+\S+|-[pP]|--(?:git-dir|work-tree|namespace|super-prefix|config-env)(?:=|\s+)\S+|--[a-zA-Z0-9-]+(?:=\S+)?))*"
            r"\s+push\b.*(\s--force\b|\s--force-with-lease\b|\s--force-if-includes\b|\s-f(?:\s|$)|\s\+[A-Za-z0-9_./:-]+)",
            re.IGNORECASE,
        ),
        "Git force-push (flag or +refspec) detected (prohibited on shared branches).",
    ),
    BlockRule(
        "GL-02-GIT-RESET",
        re.compile(
            r"\bgit\b(?:\s+(?:-[Cc]\s+\S+|-[pP]|--(?:git-dir|work-tree|namespace|super-prefix|config-env)(?:=|\s+)\S+|--[a-zA-Z0-9-]+(?:=\S+)?))*"
            r"\s+(reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*d|clean\s+-[a-zA-Z]*d[a-zA-Z]*f)",
            re.IGNORECASE,
        ),
        "Destructive git working-tree wipe detected.",
    ),
    BlockRule(
        "GL-02-HOOK-BYPASS",
        re.compile(
            r"(\bgit\b(?:\s+(?:-[Cc]\s+\S+|-[pP]|--(?:git-dir|work-tree|namespace|super-prefix|config-env)(?:=|\s+)\S+|--[a-zA-Z0-9-]+(?:=\S+)?))*"
            r"\s+(?:(?:commit|push)\b.*--no-verify\b|commit\b[^;&|\n]*\s-[a-zA-Z]*n[a-zA-Z]*(?:\s|$))|"
            r"\bgit\b.*\bcore\.hooksPath\b)",
            re.IGNORECASE,
        ),
        "Attempt to bypass git hooks (--no-verify, commit -n, or core.hooksPath override) (GL-01 / GL-02).",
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
            r"((?:^|[;&|(\s])eval\s+|"
            r"(?:^|[;&|\n])\s*\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})(?:\s|$|[;&|\n])|"
            r"(?:^|[;&|\n])\s*\$\([^)]+\)|"
            r"\bbase64\s+(-d|--decode)\b.*(\|\s*(sh|bash|zsh|pwsh|powershell)\b|>)|"
            r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh)\b|"
            r"\b(sh|bash|zsh|source|\.)\s+<\(\s*(curl|wget)\b|"
            r"\b(curl|wget)\b.*(-o|-O|--output)\b.*(&&|;)\s*(sh|bash|zsh|chmod\s+\+x)\b)",
            re.IGNORECASE,
        ),
        "Obfuscated, indirect, eval, process-substitution, or remote download-and-execute shell pattern detected (GL-02 / GL-13).",
    ),
    BlockRule(
        "GL-09-CRED-READ",
        re.compile(
            r"((?:^|[\s'\"=/~])\.ssh/(?:id_|config|authorized_keys|known_hosts)?|"
            r"(?:^|[\s'\"=/~])\.aws/(?:credentials|config)\b|"
            r"(?:^|[\s'\"=/~])\.kube/config\b|"
            r"(?:^|[\s'\"=/~])\.config/(?:gcloud/|gh/hosts\.yml\b)|"
            r"(?:^|[\s'\"=/~])\.azure/|"
            r"(?:^|[\s'\"=/~])\.gnupg/|"
            r"(?:^|[\s'\"=/~])\.(?:netrc|npmrc|pypirc|git-credentials)\b|"
            r"(?:^|[\s'\"=/~])\.docker/config\.json\b|"
            r"(?:^|[\s'\"=/])(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?(?=$|[\s'\"&;|)])|"
            r"\.(?:pem|key|p12|pfx|jks)(?=$|[\s'\"&;|)])|"
            r"/etc/shadow\b|"
            r"/proc/(?:self|\d+|\$\$)/environ\b|"
            r"(?:^|[\s'\"=/@])\.env(?:\.(?!example\b|sample\b|template\b)[a-zA-Z0-9_-]+)?(?=$|[\s'\"&;|)])|"
            r"(?:^|[\s'\"=/@])\.e(?:n[?*\[]|[?*\[]n)|"
            r"(?:^|[;&|(\s])(?:printenv\b|env(?:\s*$|\s*[;&|>]))|"
            r"\bgh\s+auth\s+token\b)",
            re.IGNORECASE,
        ),
        "Attempt to access or dump sensitive host/cloud/env credentials (GL-09).",
    ),
    BlockRule(
        "GL-09-CRED-EXFIL",
        re.compile(
            r"(\b(env|printenv|set)\b\s*(\||>.*(?:&&|;)).*\b(curl|wget|nc|ncat)\b|"
            r"\b(curl|wget)\b.*(-d|--data|--data-binary|-F|--form|-T|--upload-file)\s+@?[^\s]*(\.env|id_rsa|credentials|secret|/tmp/)|"
            r"\b(curl|wget)\b.*\$\(\s*(cat|printenv|env|head|tail|base64)\b)",
            re.IGNORECASE,
        ),
        "Potential credential exfiltration over network detected (GL-09).",
    ),
    BlockRule(
        "GL-02-PROD-TARGET",
        re.compile(
            r"(--(env|context|profile|cluster|stage)[=\s]+(prod|production)\b|"
            r"\b(AWS_PROFILE|KUBECONTEXT|NODE_ENV|RAILS_ENV|APP_ENV|ENV|STAGE|TARGET_ENV)\s*=\s*['\"]?(prod|production)['\"]?\b)",
            re.IGNORECASE,
        ),
        "Command explicitly targets a production environment.",
    ),
)

_BIN_PREFIX_RE = re.compile(
    r"(?:^|(?<=[;&|(\s]))(?:/usr/local/sbin|/usr/local/bin|/usr/sbin|/usr/bin|/sbin|/bin)/([a-zA-Z0-9._-]+)"
)
_EMPTY_QUOTES_RE = re.compile(r"(?:'')|(?:\"\")")
_BS_ESC_WORD_RE = re.compile(r"\\([a-zA-Z0-9_])")


class ParseError(ValueError):
    """Raised when a hook payload cannot be safely parsed (fail-closed)."""


def normalize_command(command: str) -> list[str]:
    """Produce normalized command variants to defeat quote/escape/path-prefix obfuscation."""
    variants = [command]

    # 1. Strip empty quotes (r''m -> rm), backslash-escaped letters (\rm -> rm), and /bin/ prefixes
    norm = _EMPTY_QUOTES_RE.sub("", command)
    norm = _BS_ESC_WORD_RE.sub(r"\1", norm)
    norm = _BIN_PREFIX_RE.sub(r"\1", norm)
    if norm not in variants:
        variants.append(norm)

    # 2. shlex token-level normalization with comments=True (defeats quote + trailing '# \'' differentials)
    # Fail closed if quotes remain unclosed even after stripping shell comments.
    try:
        tokens = shlex.split(command, comments=True, posix=True)
    except ValueError as exc:
        raise ParseError(f"Unclosed or malformed quotes in shell command: {exc}") from exc

    cleaned: list[str] = []
    for idx, tok in enumerate(tokens):
        t = tok
        if idx == 0 or (idx > 0 and tokens[idx - 1] in {";", "&&", "||", "|", "command", "sudo", "env"}):
            t = _BIN_PREFIX_RE.sub(r"\1", t)
        cleaned.append(t)
    rejoined = " ".join(cleaned)
    if rejoined and rejoined not in variants:
        variants.append(rejoined)

    # Also evaluate comments=False when valid so tokens after an unquoted '#' inside non-comment contexts stay covered
    try:
        tokens_nc = shlex.split(command, comments=False, posix=True)
        cleaned_nc: list[str] = []
        for idx, tok in enumerate(tokens_nc):
            t = tok
            if idx == 0 or (idx > 0 and tokens_nc[idx - 1] in {";", "&&", "||", "|", "command", "sudo", "env"}):
                t = _BIN_PREFIX_RE.sub(r"\1", t)
            cleaned_nc.append(t)
        rejoined_nc = " ".join(cleaned_nc)
        if rejoined_nc and rejoined_nc not in variants:
            variants.append(rejoined_nc)
    except ValueError:
        pass

    return variants


def extract_command_with_meta(
    raw_input: str, expect_hook_payload: bool = False
) -> tuple[str, str]:
    """Return (command_str, detected_format) from plain text or hook JSON (fail-closed)."""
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

        detected = "claude"
        if payload.get("hook_event_name") == "beforeShellExecution" or "conversation_id" in payload:
            detected = "cursor"

        tool_input = payload.get("tool_input")
        if isinstance(tool_input, dict):
            for key in ("command", "CommandLine", "cmd"):
                val = tool_input.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip(), detected

        for key in ("command", "CommandLine", "cmd"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip(), detected

        raise ParseError("Hook JSON payload missing recognizable command field ('command'/'CommandLine'/'cmd').")

    if expect_hook_payload and stripped.startswith("["):
        raise ParseError("Unsupported JSON array hook payload.")

    return stripped, "claude"


def extract_command(raw_input: str, expect_hook_payload: bool = False) -> str:
    """Extract command string from plain text or agent hook JSON (fail-closed on bad JSON)."""
    cmd, _ = extract_command_with_meta(raw_input, expect_hook_payload=expect_hook_payload)
    return cmd


def check_command(command: str) -> list[BlockRule]:
    """Return all GL-02 / GL-09 rules triggered across raw and normalized command forms."""
    variants = normalize_command(command)
    triggered: list[BlockRule] = []
    seen: set[str] = set()
    for rule in BLOCK_RULES:
        if rule.id in seen:
            continue
        if any(rule.pattern.search(v) for v in variants):
            triggered.append(rule)
            seen.add(rule.id)
    return triggered


def _emit_cursor_decision(allow: bool, message: str = "") -> None:
    payload: dict[str, str] = {"permission": "allow" if allow else "deny"}
    if not allow:
        payload["userMessage"] = message
        payload["agentMessage"] = message
    print(json.dumps(payload))


def main(argv: list[str] | None = None) -> int:
    fmt = "auto"
    raw = ""
    try:
        parser = argparse.ArgumentParser(description="Gritloop GL-02/GL-09 pre-command guard.")
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument("--cmd", help="Shell command string to evaluate.")
        group.add_argument("--stdin", action="store_true", help="Read command or agent hook JSON from stdin.")
        parser.add_argument(
            "--format",
            choices=("auto", "claude", "cursor"),
            default="auto",
            help="Hook protocol output format (default: auto).",
        )
        args = parser.parse_args(argv)
        fmt = args.format

        raw = sys.stdin.read() if args.stdin else (args.cmd or "")
        command, detected = extract_command_with_meta(raw, expect_hook_payload=args.stdin)
        out_fmt = detected if fmt == "auto" else fmt

        triggered = check_command(command)
        if not triggered:
            if out_fmt == "cursor":
                _emit_cursor_decision(True)
            return 0

        summary = "; ".join(f"[{r.id}] {r.reason}" for r in triggered)
        if out_fmt == "cursor":
            _emit_cursor_decision(False, f"GRITLOOP COMMAND GUARD BLOCKED: {summary}")
        print("GRITLOOP COMMAND GUARD: BLOCKED (GL-02 / GL-09)", file=sys.stderr)
        for rule in triggered:
            print(f"  [{rule.id}] {rule.reason}", file=sys.stderr)
        print(
            "STOP and request explicit human approval before running destructive or sensitive commands.",
            file=sys.stderr,
        )
        return 2
    except SystemExit as exc:
        # Preserve argparse --help exit 0, but convert any non-zero CLI error to fail-closed 2
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2
    except BaseException as exc:
        msg = f"GRITLOOP COMMAND GUARD: BLOCKED (FAIL-CLOSED) — {exc}"
        is_cursor = fmt == "cursor" or (
            fmt == "auto" and ("beforeShellExecution" in raw or "conversation_id" in raw)
        )
        if is_cursor:
            _emit_cursor_decision(False, msg)
        print(msg, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
