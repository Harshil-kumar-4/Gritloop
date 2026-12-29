#!/usr/bin/env python3
"""Gritloop CI Attestation, Code-Tree Binding & Test-Inventory Gate (GL-01 / GL-03 / GL-12).

Solves three structural weaknesses in self-reported Markdown evidence:
1. Code-Tree SHA Binding: computes a deterministic SHA-256 over all repository files
   EXCLUDING EVIDENCE.md — eliminating the git commit SHA-1 fixed-point deadlock
   while cryptographically binding evidence to the exact code/test snapshot.
2. Machine-Parsed JUnit XML & Test-Inventory Diffing: counts real executed/skipped
   tests, maps REQ-XX tags from executed test IDs, and fails closed if any test
   present on the base branch disappeared or became skipped (defeats GL-01 renaming,
   conftest.py deselection, and multi-language test hiding).
3. Signed Attestations & Phase 03 Red-to-Green Spec Verification: supports HMAC-SHA256
   attestation signing, GitHub PR approver verification, and proving locked specs
   actually fail before Builder starts.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from pathlib import Path
from typing import Any

try:
    from harness import GRITLOOP_VERSION
except ImportError:
    GRITLOOP_VERSION = "0.6.0"

EXCLUDED_WALK_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"})
REQ_TAG_RE = re.compile(r"\b(REQ[-_]?0*(\d+))\b", re.IGNORECASE)
TRUSTED_APPROVER_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _is_evidence_path(rel_posix: str, change_dir: str | None = None) -> bool:
    low = rel_posix.lower().lstrip("./")
    if low in {"evidence.md", "ci-attestation.json"}:
        return True
    if change_dir:
        cd = change_dir.strip().replace("\\", "/").strip("./").lower()
        if cd and low in {f"{cd}/evidence.md", f"{cd}/ci-attestation.json"}:
            return True
    return low.startswith(".gritloop/changes/") and (
        low.endswith("/evidence.md") or low.endswith("/ci-attestation.json")
    )


def compute_code_tree_sha(repo_root: Path, *, change_dir: str | None = None) -> str:
    """Compute a deterministic SHA-256 over repo files (including untracked non-ignored) excluding EVIDENCE.md."""
    root = repo_root.resolve()
    rel_paths: list[str] = []

    git_dir = root / ".git"
    if git_dir.exists():
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True,
            cwd=str(root),
        )
        if proc.returncode == 0 and proc.stdout:
            for entry in proc.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
                if not entry:
                    continue
                norm = entry.replace("\\", "/")
                if _is_evidence_path(norm, change_dir=change_dir):
                    continue
                if (root / norm).is_file():
                    rel_paths.append(norm)

    if not rel_paths:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root)
            if any(part in EXCLUDED_WALK_DIRS for part in rel.parts):
                continue
            norm = rel.as_posix()
            if _is_evidence_path(norm, change_dir=change_dir):
                continue
            rel_paths.append(norm)

    hasher = hashlib.sha256()
    for norm in sorted(set(rel_paths)):
        data = (root / norm).read_bytes()
        # Normalize CRLF -> LF on text files so Windows/macOS/Linux CI compute identical digests
        if b"\x00" not in data:
            data = data.replace(b"\r\n", b"\n")
        file_digest = hashlib.sha256(data).hexdigest()
        hasher.update(f"{norm}\0{file_digest}\n".encode("utf-8"))
    return hasher.hexdigest()


def _extract_reqs_from_text(text: str) -> list[str]:
    found: list[str] = []
    for m in REQ_TAG_RE.finditer(text):
        num = int(m.group(2))
        req_id = f"REQ-{num:02d}"
        if req_id not in found:
            found.append(req_id)
    return found


def parse_junit_xml(junit_path: Path) -> dict[str, Any]:
    """Parse standard JUnit XML (pytest, unittest-xml, Vitest, Jest, Maven, Go) via stdlib."""
    tree = ET.parse(junit_path)
    root = tree.getroot()

    testcases = list(root.iter("testcase"))
    executed = 0
    failed = 0
    skipped = 0
    test_ids: list[str] = []
    req_coverage: dict[str, list[str]] = {}

    for tc in testcases:
        classname = (tc.attrib.get("classname") or "").strip()
        name = (tc.attrib.get("name") or "").strip()
        tid = f"{classname}::{name}" if classname else name
        if not tid:
            continue

        is_skipped = tc.find("skipped") is not None
        is_failed = tc.find("failure") is not None or tc.find("error") is not None

        if is_skipped:
            skipped += 1
        elif is_failed:
            executed += 1
            failed += 1
        else:
            executed += 1

        test_ids.append(tid)

        # Collect REQ-XX tags from test ID or <properties><property name="req" value="REQ-01"/>
        if not is_skipped and not is_failed:
            reqs = _extract_reqs_from_text(tid)
            for prop in tc.iter("property"):
                pname = (prop.attrib.get("name") or "").lower()
                pval = prop.attrib.get("value") or ""
                if "req" in pname:
                    for r in _extract_reqs_from_text(pval):
                        if r not in reqs:
                            reqs.append(r)
            for req_id in reqs:
                req_coverage.setdefault(req_id, []).append(tid)

    return {
        "tests_executed": executed,
        "tests_passed": max(0, executed - failed),
        "tests_failed": failed,
        "tests_skipped": skipped,
        "test_ids": sorted(set(test_ids)),
        "req_coverage": {k: sorted(set(v)) for k, v in sorted(req_coverage.items())},
    }


def diff_test_inventories(base_ids: list[str], head_ids: list[str]) -> list[str]:
    """Return sorted test IDs present in base_ids that disappeared in head_ids."""
    head_set = set(head_ids)
    return sorted(tid for tid in set(base_ids) if tid not in head_set)


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    cleaned = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_attestation(payload: Mapping[str, Any], secret: str) -> str:
    """Compute HMAC-SHA256 hex signature over canonical attestation JSON."""
    return hmac.new(secret.encode("utf-8"), _canonical_json(payload), hashlib.sha256).hexdigest()


def verify_attestation_signature(payload: Mapping[str, Any], secret: str) -> bool:
    sig = payload.get("signature")
    if not isinstance(sig, str) or not sig:
        return False
    expected = sign_attestation(payload, secret)
    return hmac.compare_digest(sig.lower(), expected.lower())


def fetch_github_pr_approvers(
    repo: str,
    pr_number: int,
    token: str,
    pr_author: str | None = None,
    *,
    max_pages: int = 20,
) -> list[str]:
    """Query all pages of GitHub PR Reviews API for maintainer approvers (latest state == APPROVED)."""
    url: str | None = f"https://api.github.com/repos/{repo}/pulls/{pr_number}/reviews?per_page=100"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"gritloop-ci-attest/{GRITLOOP_VERSION}",
    }

    latest_state: dict[str, str] = {}
    pages = 0
    while url and pages < max_pages:
        pages += 1
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            reviews = json.loads(resp.read().decode("utf-8"))
            link_hdr = resp.headers.get("Link", "") if hasattr(resp, "headers") and resp.headers else ""

        if not isinstance(reviews, list):
            raise ValueError("Unexpected non-list response from GitHub PR reviews API.")

        for rev in reviews:
            if not isinstance(rev, dict):
                continue
            user = rev.get("user") or {}
            login = str(user.get("login") or "").strip()
            user_type = str(user.get("type") or "")
            assoc = str(rev.get("author_association") or "").upper()
            state = str(rev.get("state") or "").upper()
            if not login or user_type.lower() == "bot" or state not in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
                continue
            if assoc not in TRUSTED_APPROVER_ASSOCIATIONS:
                continue
            if pr_author and login.lower() == pr_author.lower():
                continue
            latest_state[login] = state

        next_m = NEXT_LINK_RE.search(link_hdr)
        url = next_m.group(1) if next_m else None

    return sorted(login for login, st in latest_state.items() if st == "APPROVED")


def verify_spec_red(test_cmd: str, cwd: Path | None = None) -> tuple[bool, str]:
    """Phase 03 Red-to-Green gate: verify newly locked acceptance specs fail on base code."""
    proc = subprocess.run(test_cmd, shell=True, capture_output=True, text=True, cwd=str(cwd) if cwd else None)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode == 0:
        return False, "Phase 03 FAIL-CLOSED: Locked acceptance specs already PASS on base branch (vacuous or tautological specs)."
    if "SyntaxError" in combined or "IndentationError" in combined or "ImportError" in combined:
        return False, f"Phase 03 FAIL-CLOSED: Locked specs failed due to syntax/import error instead of missing behavior (exit {proc.returncode})."
    return True, f"Phase 03 PASS: Locked specs failed cleanly on base code (exit {proc.returncode}) — ready for Builder."


def build_attestation(
    *,
    repo_root: Path,
    head_sha: str,
    ci_run_id: str,
    verifier_identity: str,
    test_exit_code: int,
    diff_audit_exit_code: int = 0,
    junit_path: Path | None = None,
    base_inventory_path: Path | None = None,
    approvers: list[str] | None = None,
    extra_checks: dict[str, dict[str, Any]] | None = None,
    hmac_secret: str | None = None,
    change_dir: str | None = None,
) -> dict[str, Any]:
    """Build (and optionally HMAC-sign) a machine-generated CI attestation JSON object."""
    code_tree_sha = compute_code_tree_sha(repo_root, change_dir=change_dir)
    junit_info: dict[str, Any] = {}
    missing_tests: list[str] = []

    if junit_path is not None and junit_path.exists():
        junit_info = parse_junit_xml(junit_path)
        if base_inventory_path is not None and base_inventory_path.exists():
            base_data = json.loads(base_inventory_path.read_text(encoding="utf-8"))
            base_ids = base_data.get("test_ids", []) if isinstance(base_data, dict) else list(base_data)
            missing_tests = diff_test_inventories(base_ids, list(junit_info.get("test_ids", [])))

    test_passed = test_exit_code == 0 and not missing_tests
    if junit_info:
        if int(junit_info.get("tests_executed", 0)) <= 0:
            test_passed = False
        if int(junit_info.get("tests_skipped", 0)) > 0:
            test_passed = False

    checks: dict[str, dict[str, Any]] = {
        "diff_audit": {
            "status": "pass" if diff_audit_exit_code == 0 else "fail",
            "exit_code": diff_audit_exit_code,
        },
        "test": {
            "status": "pass" if test_passed else "fail",
            "exit_code": test_exit_code,
        },
    }
    if extra_checks:
        checks.update(extra_checks)

    attestation: dict[str, Any] = {
        "schema_version": GRITLOOP_VERSION,
        "commit_sha": head_sha,
        "code_tree_sha": code_tree_sha,
        "ci_run_id": ci_run_id,
        "verifier_identity": verifier_identity,
        "checks": checks,
    }
    if junit_info:
        attestation["tests_executed"] = junit_info["tests_executed"]
        attestation["tests_passed"] = junit_info["tests_passed"]
        attestation["tests_failed"] = junit_info["tests_failed"]
        attestation["tests_skipped"] = junit_info["tests_skipped"]
        attestation["test_ids"] = junit_info["test_ids"]
        attestation["req_coverage"] = junit_info["req_coverage"]
        attestation["missing_tests"] = missing_tests
    if approvers is not None:
        attestation["approvers"] = sorted(set(approvers))

    if hmac_secret:
        attestation["signature_alg"] = "hmac-sha256"
        attestation["signature"] = sign_attestation(attestation, hmac_secret)

    return attestation


def render_evidence_summary(attestation: Mapping[str, Any], prd_reqs: list[str] | None = None) -> str:
    """Render machine-generated Markdown summary for GitHub Step Summary / PR artifacts."""
    lines = [
        "# Gritloop Machine-Generated Verification Summary",
        "",
        f"- **Commit SHA:** `{attestation.get('commit_sha', 'unknown')}`",
        f"- **Code Tree SHA (excl. EVIDENCE.md):** `{attestation.get('code_tree_sha', 'unknown')}`",
        f"- **CI Run ID:** `{attestation.get('ci_run_id', 'unknown')}`",
        f"- **Verifier Identity:** `{attestation.get('verifier_identity', 'unknown')}`",
    ]
    if "tests_executed" in attestation:
        lines.append(
            f"- **Tests:** `{attestation.get('tests_passed', 0)} passed / "
            f"{attestation.get('tests_failed', 0)} failed / "
            f"{attestation.get('tests_skipped', 0)} skipped "
            f"(total executed: {attestation.get('tests_executed', 0)})`"
        )
    missing = attestation.get("missing_tests")
    if isinstance(missing, list) and missing:
        lines.append(f"- **Missing Base Tests (GL-01 FAIL):** `{len(missing)}`")
    approvers = attestation.get("approvers")
    if isinstance(approvers, list) and approvers:
        lines.append(f"- **GitHub PR Approvers:** `{', '.join(map(str, approvers))}`")

    lines.extend(["", "## Checks", "", "| Check | Status | Exit Code |", "| :--- | :--- | :--- |"])
    checks = attestation.get("checks") or {}
    if isinstance(checks, dict):
        for name, val in checks.items():
            if isinstance(val, dict):
                lines.append(f"| `{name}` | `{val.get('status')}` | `{val.get('exit_code')}` |")
            else:
                lines.append(f"| `{name}` | `{val}` | `-` |")

    if prd_reqs:
        req_cov = attestation.get("req_coverage") or {}
        lines.extend(["", "## Requirement Coverage", "", "| PRD ID | Executed Tests | Status |", "| :--- | :--- | :--- |"])
        for req in prd_reqs:
            matched = req_cov.get(req, []) if isinstance(req_cov, dict) else []
            status = "PASS" if matched else "UNMAPPED"
            lines.append(f"| `{req}` | `{', '.join(matched) if matched else 'none'}` | `{status}` |")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop CI attestation, code-tree hash & spec verification CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tree = sub.add_parser("code-tree-sha", help="Print deterministic SHA-256 of repo excluding EVIDENCE.md.")
    p_tree.add_argument("--repo-root", type=Path, default=Path("."))
    p_tree.add_argument("--change-dir", default=None, help="Optional custom change directory whose EVIDENCE.md is excluded.")

    p_red = sub.add_parser("verify-spec-red", help="Phase 03 gate: verify newly locked specs fail on base code.")
    p_red.add_argument("--cmd", required=True, help="Acceptance test command to execute.")
    p_red.add_argument("--cwd", type=Path, default=Path("."))

    p_att = sub.add_parser("attest", help="Build machine-generated CI attestation JSON from test results.")
    p_att.add_argument("--repo-root", type=Path, default=Path("."))
    p_att.add_argument("--change-dir", default=None, help="Optional custom change directory whose EVIDENCE.md is excluded.")
    p_att.add_argument("--head-sha", required=True)
    p_att.add_argument("--ci-run-id", required=True)
    p_att.add_argument("--verifier-identity", required=True)
    p_att.add_argument("--test-exit-code", type=int, required=True)
    p_att.add_argument("--diff-audit-exit-code", type=int, default=0)
    p_att.add_argument("--junit", type=Path, help="Optional JUnit XML path.")
    p_att.add_argument("--base-inventory", type=Path, help="Optional base-branch test inventory JSON.")
    p_att.add_argument("--hmac-key-env", help="Env var holding HMAC-SHA256 signing secret.")
    p_att.add_argument("--approvers", help="Comma-separated approved GitHub logins.")
    p_att.add_argument("--out", type=Path, required=True, help="Output attestation JSON path.")
    p_att.add_argument("--summary-out", type=Path, help="Optional Markdown summary output path.")

    args = parser.parse_args(argv)

    if args.cmd == "code-tree-sha":
        print(compute_code_tree_sha(args.repo_root, change_dir=args.change_dir))
        return 0

    if args.cmd == "verify-spec-red":
        ok, msg = verify_spec_red(args.cmd, cwd=args.cwd)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.cmd == "attest":
        hmac_secret = os.environ.get(args.hmac_key_env, "") if args.hmac_key_env else ""
        approvers = [a.strip() for a in args.approvers.split(",") if a.strip()] if args.approvers else None
        att = build_attestation(
            repo_root=args.repo_root,
            head_sha=args.head_sha,
            ci_run_id=args.ci_run_id,
            verifier_identity=args.verifier_identity,
            test_exit_code=args.test_exit_code,
            diff_audit_exit_code=args.diff_audit_exit_code,
            junit_path=args.junit,
            base_inventory_path=args.base_inventory,
            approvers=approvers,
            hmac_secret=hmac_secret or None,
            change_dir=args.change_dir,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(att, indent=2) + "\n", encoding="utf-8")
        if args.summary_out:
            args.summary_out.parent.mkdir(parents=True, exist_ok=True)
            args.summary_out.write_text(render_evidence_summary(att), encoding="utf-8")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
