#!/usr/bin/env python3
"""Gritloop PRD-to-Evidence Traceability Gate (GL-03).

Verifies that every REQ-XX declared in PRD.md has a real, non-placeholder PASS
entry in EVIDENCE.md, that the Verifier verdict is PASS, and that all Verifier
Diff Audit checkboxes are checked.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REQ_ID_RE = re.compile(r"\b(REQ-\d+)\b")
PLACEHOLDER_RE = re.compile(r"^\[.*\]$|^TBD$|^N/A$|^TODO$", re.IGNORECASE)


def extract_prd_requirements(prd_text: str) -> list[str]:
    """Return sorted unique REQ-XX IDs declared in PRD.md."""
    found: list[str] = []
    seen: set[str] = set()
    for match in REQ_ID_RE.finditer(prd_text):
        req_id = match.group(1)
        if req_id not in seen:
            seen.add(req_id)
            found.append(req_id)
    return found


def parse_evidence(evidence_text: str) -> tuple[str | None, dict[str, tuple[str, str, str, str]], list[str]]:
    """Parse Verifier verdict, REQ-XX matrix rows, and unchecked audit items."""
    verdict: str | None = None
    verdict_match = re.search(
        r"\*\*Verifier Verdict:\*\*\s*`?([A-Za-z| ]+?)`?\s*$",
        evidence_text,
        re.MULTILINE,
    )
    if verdict_match:
        verdict = verdict_match.group(1).strip().upper()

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

    unchecked_audit: list[str] = []
    in_audit_section = False
    for line in evidence_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            in_audit_section = "diff" in stripped.lower() and "audit" in stripped.lower()
            continue
        if in_audit_section and stripped.startswith("- [ ]"):
            unchecked_audit.append(stripped[5:].strip())

    return verdict, rows, unchecked_audit


def validate_evidence(prd_text: str, evidence_text: str) -> list[str]:
    errors: list[str] = []
    reqs = extract_prd_requirements(prd_text)
    if not reqs:
        errors.append("No REQ-XX requirements found in PRD.md.")
        return errors

    verdict, rows, unchecked = parse_evidence(evidence_text)

    if verdict != "PASS":
        errors.append(f"GL-03: Verifier Verdict must be PASS (found: {verdict or 'MISSING'}).")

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

    for item in unchecked:
        errors.append(f"GL-03: Unchecked Verifier Diff Audit item: {item[:80]}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop PRD-to-Evidence traceability gate.")
    parser.add_argument("--prd", type=Path, required=True, help="Path to PRD.md")
    parser.add_argument("--evidence", type=Path, required=True, help="Path to EVIDENCE.md")
    args = parser.parse_args(argv)

    for label, path in (("PRD", args.prd), ("EVIDENCE", args.evidence)):
        if not path.exists():
            print(f"ERROR: {label} file not found: {path}", file=sys.stderr)
            return 2

    errors = validate_evidence(
        args.prd.read_text(encoding="utf-8"),
        args.evidence.read_text(encoding="utf-8"),
    )

    if not errors:
        print("GRITLOOP EVIDENCE GATE: PASS (all REQ-XX verified)")
        return 0

    print(f"GRITLOOP EVIDENCE GATE: FAIL ({len(errors)} issue(s))")
    for err in errors:
        print(f"  - {err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
