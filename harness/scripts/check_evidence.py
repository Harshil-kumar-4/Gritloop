#!/usr/bin/env python3
"""Gritloop PRD-to-Evidence & Trusted CI Attestation Gate (GL-03 / GL-04 / GL-12).

Stops coding agents from manufacturing a fake PASS by editing EVIDENCE.md:
1. Requires every REQ-XX in PRD.md to map to PASS proof with real existing code files
   strictly inside repo_root (rejects directories, traversal, README/doc paths, and
   no-op verification commands like `echo ok` / `true`).
2. Requires distinct checked [x] items for every mandatory GL-01..GL-07 audit control
   (and GL-08..GL-13 under --strict-audit), defeating one-line stuffed checkboxes.
3. Enforces Red Teamer PASS + human sign-off (and GitHub PR approvers when supplied)
   whenever PRD.md or deterministic diff path analysis flags Red-Zone scope.
4. Supports Code-Tree SHA binding (excluding EVIDENCE.md — solving the git SHA-1
   fixed-point deadlock), JUnit test-count/disappearance checks, HMAC-SHA256
   attestation signatures, and machine-generated CI-only verification mode.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from harness.scripts import ci_attest
except ImportError:  # Direct invocation: python harness/scripts/check_evidence.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from harness.scripts import ci_attest

REQ_ID_RE = re.compile(r"\b(REQ-\d+)\b")
SHA_RE = re.compile(r"\b([0-9a-fA-F]{7,64})\b")
PLACEHOLDER_RE = re.compile(r"^\[.*\]$|^TBD$|^N/A$|^TODO$|^PENDING$", re.IGNORECASE)
TRIVIAL_CMD_RE = re.compile(r"^\s*(echo\b.*|true|:|exit\s+0|pass|printf\b.*)\s*$", re.IGNORECASE)
NON_CODE_EVIDENCE_FILES = frozenset({
    "readme.md",
    "changelog.md",
    "license",
    ".gitignore",
    "prd.md",
    "design.md",
    "tasks.md",
    "evidence.md",
    "agents.md",
    "core_invariants.md",
})
MANDATORY_AUDIT_IDS = ("GL-01", "GL-02", "GL-03", "GL-04", "GL-05", "GL-06", "GL-07")
EXTENDED_AUDIT_IDS = ("GL-08", "GL-09", "GL-10", "GL-11", "GL-12", "GL-13")


def extract_prd_info(prd_text: str) -> tuple[list[str], bool]:
    """Return ordered unique REQ-XX IDs and whether PRD contains any Red-Zone scope."""
    found: list[str] = []
    seen: set[str] = set()
    for match in REQ_ID_RE.finditer(prd_text):
        req_id = match.group(1)
        if req_id not in seen:
            seen.add(req_id)
            found.append(req_id)

    is_red_zone = False
    tier_match = re.search(r"\*\*Overall Risk Tier:\*\*\s*`?([^`\n]+?)`?\s*$", prd_text, re.MULTILINE | re.IGNORECASE)
    if tier_match:
        val = tier_match.group(1).strip()
        if "|" not in val and re.search(r"\bred\b", val, re.IGNORECASE):
            is_red_zone = True

    for line in prd_text.splitlines():
        s = line.strip()
        if s.startswith("|"):
            cells = [c.strip().strip("`") for c in s.strip("|").split("|")]
            if len(cells) >= 3 and REQ_ID_RE.fullmatch(cells[0]):
                zone = cells[2]
                if "|" not in zone and re.search(r"\bred\b", zone, re.IGNORECASE):
                    is_red_zone = True

    return found, is_red_zone


def _extract_field(text: str, label: str) -> str | None:
    m = re.search(rf"\*\*{re.escape(label)}:\*\*\s*`?([^`\n]+?)`?\s*$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


def _extract_sha_from_field(field_value: str) -> str | None:
    """Extract hex SHA safely — if '@' is present, search only after '@' to ignore branch names."""
    target = field_value.rsplit("@", 1)[-1] if "@" in field_value else field_value
    m = SHA_RE.search(target)
    return m.group(1).lower() if m else None


@dataclass(frozen=True)
class ParsedEvidence:
    verifier_verdict: str | None
    red_teamer_verdict: str | None
    release_verdict: str | None
    commit_sha: str | None
    code_tree_sha: str | None
    red_zone_signoff: str
    rows: dict[str, tuple[str, str, str, str]]
    checked_audit_ids: set[str]
    stuffed_audit_lines: list[str]
    unchecked_audit: list[str]
    checked_ops_count: int
    unchecked_ops: list[str]


def parse_evidence(evidence_text: str) -> ParsedEvidence:
    """Parse verdicts, SHAs, REQ-XX matrix rows, distinct audit checkboxes, and ops sign-off."""
    verifier_verdict = (_extract_field(evidence_text, "Verifier Verdict") or "").upper() or None
    red_teamer_verdict = (_extract_field(evidence_text, "Red Teamer Verdict") or "").upper() or None
    release_verdict = (_extract_field(evidence_text, "Release Steward Verdict") or "").upper() or None

    sha_field = _extract_field(evidence_text, "Branch / Commit SHA") or ""
    commit_sha = _extract_sha_from_field(sha_field)

    tree_field = _extract_field(evidence_text, "Code Tree SHA") or ""
    code_tree_sha = _extract_sha_from_field(tree_field)

    red_zone_signoff = _extract_field(evidence_text, "Red-Zone Human Sign-Off") or ""

    rows: dict[str, tuple[str, str, str, str]] = {}
    for line in evidence_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in stripped.strip("|").split("|")]
        if len(cells) < 5:
            continue
        req_match = REQ_ID_RE.fullmatch(cells[0])
        if req_match:
            rows[req_match.group(1)] = (cells[1], cells[2], cells[3], cells[4].upper())

    checked_audit_ids: set[str] = set()
    stuffed_audit_lines: list[str] = []
    unchecked_audit: list[str] = []
    checked_ops_count = 0
    unchecked_ops: list[str] = []
    section = ""

    all_gl_ids = MANDATORY_AUDIT_IDS + EXTENDED_AUDIT_IDS

    for line in evidence_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            low = stripped.lower()
            if "diff" in low and "audit" in low:
                section = "audit"
            elif "release" in low or "operations" in low:
                section = "ops"
            else:
                section = ""
            continue

        if section == "audit":
            if stripped.startswith("- [ ]"):
                unchecked_audit.append(stripped[5:].strip())
            elif re.match(r"^-\s+\[[xX]\]", stripped):
                matched_here = [gl for gl in all_gl_ids if re.search(rf"\b{gl}\b", stripped)]
                if len(matched_here) > 2:
                    stuffed_audit_lines.append(stripped[:80])
                else:
                    for gl in matched_here:
                        checked_audit_ids.add(gl)
        elif section == "ops":
            if stripped.startswith("- [ ]"):
                unchecked_ops.append(stripped[5:].strip())
            elif re.match(r"^-\s+\[[xX]\]", stripped):
                checked_ops_count += 1

    return ParsedEvidence(
        verifier_verdict=verifier_verdict,
        red_teamer_verdict=red_teamer_verdict,
        release_verdict=release_verdict,
        commit_sha=commit_sha,
        code_tree_sha=code_tree_sha,
        red_zone_signoff=red_zone_signoff,
        rows=rows,
        checked_audit_ids=checked_audit_ids,
        stuffed_audit_lines=stuffed_audit_lines,
        unchecked_audit=unchecked_audit,
        checked_ops_count=checked_ops_count,
        unchecked_ops=unchecked_ops,
    )


def _sha_matches(a: str, b: str) -> bool:
    al, bl = a.lower(), b.lower()
    if min(len(al), len(bl)) < 7:
        return False
    return al == bl or al.startswith(bl) or bl.startswith(al)


def _tree_sha_matches(a: str, b: str) -> bool:
    """Require full 64-char SHA-256 exact match for Code-Tree SHA binding."""
    al, bl = a.strip().lower(), b.strip().lower()
    if len(al) != 64 or len(bl) != 64:
        return False
    return al == bl and bool(re.fullmatch(r"[0-9a-f]{64}", al))


def validate_ci_artifact(
    artifact: Mapping[str, Any],
    *,
    evidence_sha: str | None = None,
    expected_sha: str | None = None,
    evidence_code_tree_sha: str | None = None,
    expected_code_tree_sha: str | None = None,
    prd_reqs: list[str] | None = None,
    is_red_zone: bool = False,
    require_human_review: bool = False,
    strict_ci: bool = False,
    hmac_secret: str | None = None,
) -> list[str]:
    """Validate an independently generated CI attestation JSON artifact."""
    errors: list[str] = []
    art_sha = str(artifact.get("commit_sha") or "").strip()
    art_tree_sha = str(artifact.get("code_tree_sha") or "").strip()
    ci_run_id = str(artifact.get("ci_run_id") or "").strip()
    verifier_id = str(artifact.get("verifier_identity") or "").strip()
    checks = artifact.get("checks")

    if hmac_secret:
        if not ci_attest.verify_attestation_signature(artifact, hmac_secret):
            errors.append("GL-12: CI attestation HMAC-SHA256 signature is missing or invalid.")

    if not art_sha or not SHA_RE.fullmatch(art_sha):
        errors.append("GL-03: CI attestation artifact missing valid commit_sha.")
    if not ci_run_id:
        errors.append("GL-03: CI attestation artifact missing ci_run_id.")
    if not verifier_id:
        errors.append("GL-03: CI attestation artifact missing verifier_identity.")

    # Prefer Code-Tree SHA binding (avoids SHA-1 fixed-point deadlock with committed EVIDENCE.md)
    if expected_code_tree_sha:
        if not art_tree_sha or not _tree_sha_matches(art_tree_sha, expected_code_tree_sha):
            errors.append(
                f"GL-12: Expected code_tree_sha ({expected_code_tree_sha[:12]}) does not match "
                f"CI attestation code_tree_sha ({art_tree_sha[:12] if art_tree_sha else 'MISSING'})."
            )
        if evidence_code_tree_sha is not None and not _tree_sha_matches(art_tree_sha, evidence_code_tree_sha):
            errors.append(
                f"GL-12: EVIDENCE.md Code Tree SHA ({evidence_code_tree_sha[:12]}) does not match "
                f"CI attestation code_tree_sha ({art_tree_sha[:12]})."
            )
    else:
        if art_sha and evidence_sha and not _sha_matches(art_sha, evidence_sha):
            errors.append(
                f"GL-03: EVIDENCE.md commit SHA ({evidence_sha}) does not match CI attestation SHA ({art_sha})."
            )
        if art_sha and expected_sha and not _sha_matches(art_sha, expected_sha):
            errors.append(
                f"GL-03: Expected commit SHA ({expected_sha}) does not match CI attestation SHA ({art_sha})."
            )

    if not isinstance(checks, dict) or not checks:
        errors.append("GL-03: CI attestation artifact missing 'checks' execution results.")
        return errors

    if "test" not in checks:
        errors.append("GL-03: CI attestation artifact must include a 'test' check result.")
    if strict_ci and "diff_audit" not in checks:
        errors.append("GL-12: Strict CI attestation must include a 'diff_audit' check result.")

    for name, result in checks.items():
        if isinstance(result, dict):
            status = str(result.get("status", "")).lower()
            exit_code = result.get("exit_code")
            if status != "pass" or (exit_code is not None and exit_code != 0):
                errors.append(f"GL-03: CI check '{name}' did not pass (status={status!r}, exit_code={exit_code!r}).")
        elif str(result).lower() != "pass":
            errors.append(f"GL-03: CI check '{name}' did not pass (value={result!r}).")

    # Machine-verified test execution counts & disappearance guard (GL-01 / GL-03)
    if "tests_executed" in artifact or strict_ci:
        executed = artifact.get("tests_executed")
        if not isinstance(executed, int) or executed <= 0:
            errors.append(f"GL-01: CI attestation recorded zero executed tests (tests_executed={executed!r}).")
    skipped = artifact.get("tests_skipped")
    if isinstance(skipped, int) and skipped > 0:
        errors.append(f"GL-01: CI attestation recorded {skipped} skipped test(s) (zero skips permitted).")
    missing = artifact.get("missing_tests")
    if isinstance(missing, list) and missing:
        errors.append(f"GL-01: {len(missing)} base-branch test(s) disappeared in this PR: {', '.join(map(str, missing[:5]))}")

    req_cov = artifact.get("req_coverage")
    if strict_ci and prd_reqs:
        if not isinstance(req_cov, dict):
            errors.append("GL-03: Strict CI attestation missing 'req_coverage' mapping from JUnit execution.")
        else:
            for req_id in prd_reqs:
                if not req_cov.get(req_id):
                    errors.append(f"GL-03: CI test run did not execute any test tagged with '{req_id}'.")

    if is_red_zone and require_human_review:
        approvers = artifact.get("approvers")
        if not isinstance(approvers, list) or not approvers:
            errors.append("GL-04: Red-Zone PR requires recorded GitHub PR human approval in CI attestation ('approvers').")

    return errors


def validate_evidence(
    prd_text: str,
    evidence_text: str | None = None,
    *,
    repo_root: Path | None = None,
    expected_sha: str | None = None,
    expected_code_tree_sha: str | None = None,
    ci_artifact: Mapping[str, Any] | None = None,
    require_ci_artifact: bool = False,
    require_release: bool = False,
    force_red_zone: bool = False,
    require_human_review: bool = False,
    strict_audit: bool = False,
    strict_ci: bool = False,
    hmac_secret: str | None = None,
) -> list[str]:
    """Validate PRD requirements against EVIDENCE.md and/or a machine-generated CI attestation."""
    errors: list[str] = []
    reqs, prd_red_zone = extract_prd_info(prd_text)
    is_red_zone = prd_red_zone or force_red_zone
    if not reqs:
        errors.append("No REQ-XX requirements found in PRD.md.")
        return errors

    # Machine-only CI verification mode (no tracked EVIDENCE.md required)
    if evidence_text is None:
        if ci_artifact is None:
            errors.append("GL-12: Neither EVIDENCE.md nor --ci-artifact supplied.")
            return errors
        errors.extend(
            validate_ci_artifact(
                ci_artifact,
                expected_sha=expected_sha,
                expected_code_tree_sha=expected_code_tree_sha,
                prd_reqs=reqs,
                is_red_zone=is_red_zone,
                require_human_review=require_human_review,
                strict_ci=strict_ci,
                hmac_secret=hmac_secret,
            )
        )
        return errors

    parsed = parse_evidence(evidence_text)

    if parsed.verifier_verdict != "PASS":
        errors.append(f"GL-03: Verifier Verdict must be PASS (found: {parsed.verifier_verdict or 'MISSING'}).")

    if expected_code_tree_sha:
        if not parsed.code_tree_sha:
            errors.append("GL-12: EVIDENCE.md must record a 64-char Code Tree SHA when Code-Tree verification is enabled.")
        elif not _tree_sha_matches(parsed.code_tree_sha, expected_code_tree_sha):
            errors.append(
                f"GL-12: EVIDENCE.md Code Tree SHA ({parsed.code_tree_sha[:12]}) does not match "
                f"expected Code Tree SHA ({expected_code_tree_sha[:12]})."
            )
    else:
        if not parsed.commit_sha:
            errors.append("GL-03: EVIDENCE.md must record a valid Commit SHA (7–64 hex chars).")
        elif expected_sha and not _sha_matches(parsed.commit_sha, expected_sha):
            errors.append(
                f"GL-03: EVIDENCE.md Commit SHA ({parsed.commit_sha}) does not match expected HEAD ({expected_sha})."
            )

    resolved_root = repo_root.resolve() if repo_root is not None else None

    for req_id in reqs:
        if req_id not in parsed.rows:
            errors.append(f"GL-03: {req_id} from PRD.md is missing from EVIDENCE.md matrix.")
            continue
        code_path, command, observed, status = parsed.rows[req_id]
        if status != "PASS":
            errors.append(f"GL-03: {req_id} status is '{status}' (expected 'PASS').")
        for label, value in (
            ("Code Path", code_path),
            ("Verification Command", command),
            ("Observed Result", observed),
        ):
            if not value or PLACEHOLDER_RE.match(value):
                errors.append(f"GL-03: {req_id} has empty or placeholder {label}: '{value}'.")

        if command and TRIVIAL_CMD_RE.match(command):
            errors.append(f"GL-03: {req_id} uses a trivial no-op Verification Command: '{command}'.")

        if resolved_root is not None and code_path and not PLACEHOLDER_RE.match(code_path):
            raw_paths = [p.strip().strip("`") for p in re.split(r"[,;]", code_path) if p.strip()]
            for rp in raw_paths:
                candidate = (resolved_root / rp).resolve()
                if not candidate.is_relative_to(resolved_root):
                    errors.append(f"GL-03: {req_id} Code Path escapes repository root: '{rp}'.")
                    continue
                if not candidate.exists():
                    errors.append(f"GL-03: {req_id} references non-existent Code Path '{rp}'.")
                    continue
                if not candidate.is_file():
                    errors.append(f"GL-03: {req_id} Code Path must be a file, not a directory: '{rp}'.")
                    continue
                if candidate.name.lower() in NON_CODE_EVIDENCE_FILES:
                    errors.append(f"GL-03: {req_id} references non-code documentation file '{rp}' as Code Path.")

    for stuffed in parsed.stuffed_audit_lines:
        errors.append(f"GL-03: Stuffed multi-ID audit checkbox line rejected (use one distinct line per control): {stuffed}")

    required_ids = MANDATORY_AUDIT_IDS + (EXTENDED_AUDIT_IDS if strict_audit else ())
    for gl_id in required_ids:
        if gl_id not in parsed.checked_audit_ids:
            errors.append(f"GL-03: Mandatory Verifier Diff Audit item '{gl_id}' is missing or unchecked in Section 2.")

    for item in parsed.unchecked_audit:
        errors.append(f"GL-03: Unchecked Verifier Diff Audit item: {item[:80]}")

    if is_red_zone:
        if parsed.red_teamer_verdict != "PASS":
            errors.append(
                f"GL-04: PRD/diff contains Red-Zone scope; Red Teamer Verdict must be PASS (found: {parsed.red_teamer_verdict or 'MISSING'})."
            )
        if not parsed.red_zone_signoff or PLACEHOLDER_RE.match(parsed.red_zone_signoff):
            errors.append("GL-04: PRD/diff contains Red-Zone scope; Red-Zone Human Sign-Off is missing or placeholder.")

    if require_release:
        if parsed.release_verdict != "SHIP":
            errors.append(f"GL-07: Release Steward Verdict must be SHIP (found: {parsed.release_verdict or 'MISSING'}).")
        if parsed.checked_ops_count < 3:
            errors.append(
                f"GL-07: Section 4 Release & Operations checklist is empty or incomplete "
                f"(found {parsed.checked_ops_count} checked item(s), minimum 3 required)."
            )
        for item in parsed.unchecked_ops:
            errors.append(f"GL-07: Unchecked Release & Operations item: {item[:80]}")

    if require_ci_artifact and ci_artifact is None:
        errors.append(
            "GL-03: Fail-closed — trusted CI attestation artifact (--ci-artifact) is required; "
            "self-reported Markdown alone is not authoritative proof."
        )
    elif ci_artifact is not None:
        errors.extend(
            validate_ci_artifact(
                ci_artifact,
                evidence_sha=parsed.commit_sha,
                expected_sha=expected_sha,
                evidence_code_tree_sha=parsed.code_tree_sha,
                expected_code_tree_sha=expected_code_tree_sha,
                prd_reqs=reqs,
                is_red_zone=is_red_zone,
                require_human_review=require_human_review,
                strict_ci=strict_ci,
                hmac_secret=hmac_secret,
            )
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop PRD-to-Evidence & CI attestation gate.")
    parser.add_argument("--prd", type=Path, required=True, help="Path to PRD.md")
    parser.add_argument("--evidence", type=Path, help="Path to EVIDENCE.md (optional if --ci-only)")
    parser.add_argument("--ci-only", action="store_true", help="Verify purely from machine-generated --ci-artifact.")
    parser.add_argument("--repo-root", type=Path, help="Repository root used to verify Code Path existence.")
    parser.add_argument("--expected-sha", help="Expected git commit SHA bound to this verification.")
    parser.add_argument("--expected-code-tree-sha", help="Expected code-tree SHA-256 (excluding EVIDENCE.md).")
    parser.add_argument("--ci-artifact", type=Path, help="Path to trusted CI attestation JSON file.")
    parser.add_argument("--require-ci-artifact", action="store_true", help="Fail closed without valid --ci-artifact.")
    parser.add_argument("--require-release", action="store_true", help="Enforce Release Steward SHIP + Section 4 checks.")
    parser.add_argument("--force-red-zone", action="store_true", help="Force Red-Zone requirements (e.g. from diff path scan).")
    parser.add_argument("--require-human-review", action="store_true", help="Require GitHub PR approvers in CI artifact for Red Zone.")
    parser.add_argument("--strict-audit", action="store_true", help="Require GL-01..GL-13 checked in Section 2.")
    parser.add_argument("--strict-ci", action="store_true", help="Require diff_audit check, tests_executed>0, and REQ coverage.")
    parser.add_argument("--hmac-key-env", help="Env var holding HMAC-SHA256 key to verify attestation signature.")
    args = parser.parse_args(argv)

    if not args.prd.exists():
        print(f"ERROR: PRD file not found: {args.prd}", file=sys.stderr)
        return 2

    evidence_text: str | None = None
    if not args.ci_only:
        if not args.evidence or not args.evidence.exists():
            print(f"ERROR: EVIDENCE file not found: {args.evidence}", file=sys.stderr)
            return 2
        evidence_text = args.evidence.read_text(encoding="utf-8")

    ci_data: dict[str, Any] | None = None
    if args.ci_artifact:
        if not args.ci_artifact.exists():
            print(f"ERROR: CI attestation artifact not found: {args.ci_artifact}", file=sys.stderr)
            return 2
        try:
            ci_data = json.loads(args.ci_artifact.read_text(encoding="utf-8"))
            if not isinstance(ci_data, dict):
                raise ValueError("CI attestation JSON must be an object.")
        except Exception as exc:
            print(f"ERROR: Invalid CI attestation artifact: {exc}", file=sys.stderr)
            return 2

    hmac_secret = os.environ.get(args.hmac_key_env, "") if args.hmac_key_env else ""

    errors = validate_evidence(
        args.prd.read_text(encoding="utf-8"),
        evidence_text,
        repo_root=args.repo_root,
        expected_sha=args.expected_sha,
        expected_code_tree_sha=args.expected_code_tree_sha,
        ci_artifact=ci_data,
        require_ci_artifact=args.require_ci_artifact or args.ci_only,
        require_release=args.require_release,
        force_red_zone=args.force_red_zone,
        require_human_review=args.require_human_review,
        strict_audit=args.strict_audit,
        strict_ci=args.strict_ci,
        hmac_secret=hmac_secret or None,
    )

    if not errors:
        print("GRITLOOP EVIDENCE GATE: PASS (all REQ-XX, audit items, and proof verified)")
        return 0

    print(f"GRITLOOP EVIDENCE GATE: FAIL ({len(errors)} issue(s))")
    for err in errors:
        print(f"  - {err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
