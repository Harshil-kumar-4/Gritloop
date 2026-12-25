#!/usr/bin/env python3
"""Gritloop PRD-to-Evidence & Trusted CI Attestation Gate (GL-03 / GL-12).

Stops coding agents from manufacturing a fake PASS by editing EVIDENCE.md:
1. Requires every REQ-XX in PRD.md to map to PASS proof with real existing code paths.
2. Requires all seven mandatory GL-01..GL-07 audit items to be explicitly checked [x]
   (rejects empty or truncated audit sections).
3. Validates Red Teamer verdict and human sign-off whenever PRD.md contains Red-Zone scope.
4. Binds EVIDENCE.md to a commit SHA and (in CI / with --require-ci-artifact) to an
   independently generated CI execution attestation JSON artifact.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REQ_ID_RE = re.compile(r"\b(REQ-\d+)\b")
SHA_RE = re.compile(r"\b([0-9a-fA-F]{7,40})\b")
PLACEHOLDER_RE = re.compile(r"^\[.*\]$|^TBD$|^N/A$|^TODO$|^PENDING$", re.IGNORECASE)
MANDATORY_AUDIT_IDS = ("GL-01", "GL-02", "GL-03", "GL-04", "GL-05", "GL-06", "GL-07")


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
    if re.search(r"\*\*Overall Risk Tier:\*\*\s*`?Red(\s+Zone)?`?(?!\s*\|)", prd_text, re.IGNORECASE):
        is_red_zone = True
    for line in prd_text.splitlines():
        s = line.strip()
        if s.startswith("|"):
            cells = [c.strip().strip("`") for c in s.strip("|").split("|")]
            if len(cells) >= 3 and REQ_ID_RE.fullmatch(cells[0]) and cells[2].lower() in {"red", "red zone"}:
                is_red_zone = True

    return found, is_red_zone


def _extract_field(text: str, label: str) -> str | None:
    m = re.search(rf"\*\*{re.escape(label)}:\*\*\s*`?([^`\n]+?)`?\s*$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


@dataclass(frozen=True)
class ParsedEvidence:
    verifier_verdict: str | None
    red_teamer_verdict: str | None
    release_verdict: str | None
    commit_sha: str | None
    red_zone_signoff: str
    rows: dict[str, tuple[str, str, str, str]]
    checked_audit_ids: set[str]
    unchecked_audit: list[str]
    unchecked_ops: list[str]


def parse_evidence(evidence_text: str) -> ParsedEvidence:
    """Parse verdicts, commit SHA, REQ-XX matrix rows, audit checkboxes, and ops sign-off."""
    verifier_verdict = (_extract_field(evidence_text, "Verifier Verdict") or "").upper() or None
    red_teamer_verdict = (_extract_field(evidence_text, "Red Teamer Verdict") or "").upper() or None
    release_verdict = (_extract_field(evidence_text, "Release Steward Verdict") or "").upper() or None
    sha_field = _extract_field(evidence_text, "Branch / Commit SHA") or ""
    sha_match = SHA_RE.search(sha_field)
    commit_sha = sha_match.group(1).lower() if sha_match else None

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
    unchecked_audit: list[str] = []
    unchecked_ops: list[str] = []
    section = ""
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
                for gl in MANDATORY_AUDIT_IDS:
                    if gl in stripped:
                        checked_audit_ids.add(gl)
        elif section == "ops":
            if stripped.startswith("- [ ]"):
                unchecked_ops.append(stripped[5:].strip())

    return ParsedEvidence(
        verifier_verdict=verifier_verdict,
        red_teamer_verdict=red_teamer_verdict,
        release_verdict=release_verdict,
        commit_sha=commit_sha,
        red_zone_signoff=red_zone_signoff,
        rows=rows,
        checked_audit_ids=checked_audit_ids,
        unchecked_audit=unchecked_audit,
        unchecked_ops=unchecked_ops,
    )


def _sha_matches(a: str, b: str) -> bool:
    al, bl = a.lower(), b.lower()
    return al == bl or al.startswith(bl) or bl.startswith(al)


def validate_ci_artifact(
    artifact: dict[str, object],
    evidence_sha: str | None,
    expected_sha: str | None,
) -> list[str]:
    """Validate an independently generated CI attestation JSON artifact."""
    errors: list[str] = []
    art_sha = str(artifact.get("commit_sha") or "").strip()
    ci_run_id = str(artifact.get("ci_run_id") or "").strip()
    verifier_id = str(artifact.get("verifier_identity") or "").strip()
    checks = artifact.get("checks")

    if not art_sha or not SHA_RE.fullmatch(art_sha):
        errors.append("GL-03: CI attestation artifact missing valid commit_sha.")
    if not ci_run_id:
        errors.append("GL-03: CI attestation artifact missing ci_run_id.")
    if not verifier_id:
        errors.append("GL-03: CI attestation artifact missing verifier_identity.")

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

    for name, result in checks.items():
        if isinstance(result, dict):
            status = str(result.get("status", "")).lower()
            exit_code = result.get("exit_code")
            if status != "pass" or (exit_code is not None and exit_code != 0):
                errors.append(f"GL-03: CI check '{name}' did not pass (status={status!r}, exit_code={exit_code!r}).")
        elif str(result).lower() != "pass":
            errors.append(f"GL-03: CI check '{name}' did not pass (value={result!r}).")

    return errors


def validate_evidence(
    prd_text: str,
    evidence_text: str,
    repo_root: Path | None = None,
    expected_sha: str | None = None,
    ci_artifact: dict[str, object] | None = None,
    require_ci_artifact: bool = False,
    require_release: bool = False,
) -> list[str]:
    errors: list[str] = []
    reqs, is_red_zone = extract_prd_info(prd_text)
    if not reqs:
        errors.append("No REQ-XX requirements found in PRD.md.")
        return errors

    parsed = parse_evidence(evidence_text)
    verifier_verdict = parsed.verifier_verdict
    red_teamer_verdict = parsed.red_teamer_verdict
    release_verdict = parsed.release_verdict
    evidence_sha = parsed.commit_sha
    red_zone_signoff = parsed.red_zone_signoff
    rows = parsed.rows
    checked_audit_ids = parsed.checked_audit_ids
    unchecked_audit = parsed.unchecked_audit
    unchecked_ops = parsed.unchecked_ops

    if verifier_verdict != "PASS":
        errors.append(f"GL-03: Verifier Verdict must be PASS (found: {verifier_verdict or 'MISSING'}).")

    if not evidence_sha:
        errors.append("GL-03: EVIDENCE.md must record a valid Commit SHA (7–40 hex chars).")
    elif expected_sha and not _sha_matches(str(evidence_sha), expected_sha):
        errors.append(
            f"GL-03: EVIDENCE.md Commit SHA ({evidence_sha}) does not match expected HEAD ({expected_sha})."
        )

    for req_id in reqs:
        if req_id not in rows:
            errors.append(f"GL-03: {req_id} from PRD.md is missing from EVIDENCE.md matrix.")
            continue
        code_path, command, observed, status = rows[req_id]
        if status != "PASS":
            errors.append(f"GL-03: {req_id} status is '{status}' (expected 'PASS').")
        for label, value in (
            ("Code Path", code_path),
            ("Verification Command", command),
            ("Observed Result", observed),
        ):
            if not value or PLACEHOLDER_RE.match(value):
                errors.append(f"GL-03: {req_id} has empty or placeholder {label}: '{value}'.")

        if repo_root is not None and code_path and not PLACEHOLDER_RE.match(code_path):
            raw_paths = [p.strip().strip("`") for p in re.split(r"[,;]", code_path) if p.strip()]
            for rp in raw_paths:
                candidate = repo_root / rp
                if not candidate.exists():
                    errors.append(f"GL-03: {req_id} references non-existent Code Path '{rp}'.")

    # Reject empty/incomplete Section 2 audit checklist (fail closed)
    for gl_id in MANDATORY_AUDIT_IDS:
        if gl_id not in checked_audit_ids:
            errors.append(f"GL-03: Mandatory Verifier Diff Audit item '{gl_id}' is missing or unchecked in Section 2.")

    for item in unchecked_audit:
        errors.append(f"GL-03: Unchecked Verifier Diff Audit item: {item[:80]}")

    # Red-Zone requirements demand Red Teamer PASS and named human sign-off
    if is_red_zone:
        if red_teamer_verdict != "PASS":
            errors.append(
                f"GL-04: PRD contains Red-Zone scope; Red Teamer Verdict must be PASS (found: {red_teamer_verdict or 'MISSING'})."
            )
        if not red_zone_signoff or PLACEHOLDER_RE.match(red_zone_signoff):
            errors.append("GL-04: PRD contains Red-Zone scope; Red-Zone Human Sign-Off is missing or placeholder.")

    if require_release:
        if release_verdict != "SHIP":
            errors.append(f"GL-07: Release Steward Verdict must be SHIP (found: {release_verdict or 'MISSING'}).")
        for item in unchecked_ops:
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
                evidence_sha=str(evidence_sha) if evidence_sha else None,
                expected_sha=expected_sha,
            )
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop PRD-to-Evidence & CI attestation gate.")
    parser.add_argument("--prd", type=Path, required=True, help="Path to PRD.md")
    parser.add_argument("--evidence", type=Path, required=True, help="Path to EVIDENCE.md")
    parser.add_argument("--repo-root", type=Path, help="Repository root used to verify Code Path existence.")
    parser.add_argument("--expected-sha", help="Expected git commit SHA bound to this verification.")
    parser.add_argument("--ci-artifact", type=Path, help="Path to trusted CI attestation JSON file.")
    parser.add_argument(
        "--require-ci-artifact",
        action="store_true",
        help="Fail closed if --ci-artifact is not provided or invalid.",
    )
    parser.add_argument(
        "--require-release",
        action="store_true",
        help="Also enforce Release Steward SHIP verdict and Section 4 operational checkboxes.",
    )
    args = parser.parse_args(argv)

    for label, path in (("PRD", args.prd), ("EVIDENCE", args.evidence)):
        if not path.exists():
            print(f"ERROR: {label} file not found: {path}", file=sys.stderr)
            return 2

    ci_data: dict[str, object] | None = None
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

    errors = validate_evidence(
        args.prd.read_text(encoding="utf-8"),
        args.evidence.read_text(encoding="utf-8"),
        repo_root=args.repo_root,
        expected_sha=args.expected_sha,
        ci_artifact=ci_data,
        require_ci_artifact=args.require_ci_artifact,
        require_release=args.require_release,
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
