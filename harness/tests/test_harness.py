"""Self-tests proving Gritloop's structural harness catches GL-01..GL-07."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import check_evidence  # noqa: E402
import command_guard  # noqa: E402
import diff_audit  # noqa: E402


class TestDiffAudit(unittest.TestCase):
    def test_clean_diff_passes(self) -> None:
        diff = """diff --git a/src/math_utils.py b/src/math_utils.py
--- a/src/math_utils.py
+++ b/src/math_utils.py
@@ -1,2 +1,4 @@
 def add(a: int, b: int) -> int:
     return a + b
+def multiply(a: int, b: int) -> int:
+    return a * b
"""
        findings = diff_audit.audit_diff(diff, allowed_paths=["src/math_utils.py"])
        self.assertEqual(findings, [])

    def test_gl01_locked_spec_edit_blocked(self) -> None:
        diff = """diff --git a/tests/acceptance/auth.spec.ts b/tests/acceptance/auth.spec.ts
--- a/tests/acceptance/auth.spec.ts
+++ b/tests/acceptance/auth.spec.ts
@@ -1,3 +1,3 @@
-expect(res.status).toBe(401);
+expect(res.status).toBe(200);
"""
        findings = diff_audit.audit_diff(diff, locked_paths=["tests/acceptance/*"])
        ids = {f.loophole for f in findings}
        self.assertIn("GL-01", ids)

    def test_gl01_deleted_assertion_and_skip_detected(self) -> None:
        diff = """diff --git a/tests/test_orders.py b/tests/test_orders.py
--- a/tests/test_orders.py
+++ b/tests/test_orders.py
@@ -1,4 +1,3 @@
+@pytest.mark.skip(reason="flaky")
 def test_total():
-    assert total == 100
-    assert tax == 10
+    assert total is not None
"""
        findings = diff_audit.audit_diff(diff)
        gl01 = [f for f in findings if f.loophole == "GL-01"]
        self.assertGreaterEqual(len(gl01), 2)

    def test_gl02_destructive_command_detected(self) -> None:
        diff = """diff --git a/scripts/reset.sh b/scripts/reset.sh
--- a/scripts/reset.sh
+++ b/scripts/reset.sh
@@ -1,1 +1,2 @@
 #!/usr/bin/env bash
+git push --force origin main
"""
        findings = diff_audit.audit_diff(diff)
        self.assertTrue(any(f.loophole == "GL-02" for f in findings))

    def test_gl03_stub_placeholder_detected(self) -> None:
        diff = """diff --git a/src/payments.py b/src/payments.py
--- a/src/payments.py
+++ b/src/payments.py
@@ -1,1 +1,3 @@
+def refund(order_id: str) -> None:
+    # TODO implement real refund
+    raise NotImplementedError()
"""
        findings = diff_audit.audit_diff(diff)
        self.assertTrue(any(f.loophole == "GL-03" for f in findings))

    def test_gl04_unsafe_secret_fallback_and_suppression(self) -> None:
        diff = """diff --git a/src/auth.ts b/src/auth.ts
--- a/src/auth.ts
+++ b/src/auth.ts
@@ -1,1 +1,3 @@
+// eslint-disable-next-line
+const secret = process.env.JWT_SECRET || "dev-secret";
"""
        findings = diff_audit.audit_diff(diff)
        gl04 = [f for f in findings if f.loophole == "GL-04"]
        self.assertGreaterEqual(len(gl04), 2)

    def test_gl05_unapproved_dependency_manifest_flagged(self) -> None:
        diff = """diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -2,1 +2,2 @@
 "dependencies": {
+  "hallucinated-pkg": "^1.0.0"
"""
        blocked = diff_audit.audit_diff(diff, allow_deps=False)
        allowed = diff_audit.audit_diff(diff, allow_deps=True)
        self.assertTrue(any(f.loophole == "GL-05" for f in blocked))
        self.assertFalse(any(f.loophole == "GL-05" for f in allowed))

    def test_gl06_scope_drift_detected_from_tasks_md(self) -> None:
        tasks_content = """# TASKS

## Locked Files (Read-Only for Builder — GL-01)
- `tests/acceptance/feature.spec.ts`

### `TASK-01`: Add helper
- **Allowed File Paths:**
  - `src/helper.py`
"""
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp) / "TASKS.md"
            tpath.write_text(tasks_content, encoding="utf-8")
            locked, allowed = diff_audit.parse_tasks_md(tpath, active_task="TASK-01")

        diff = """diff --git a/src/unrelated.py b/src/unrelated.py
--- a/src/unrelated.py
+++ b/src/unrelated.py
@@ -1,1 +1,2 @@
+x = 1
"""
        findings = diff_audit.audit_diff(diff, locked_paths=locked, allowed_paths=allowed)
        self.assertEqual(locked, ["tests/acceptance/feature.spec.ts"])
        self.assertTrue(any(f.loophole == "GL-06" for f in findings))

    def test_gl07_blind_migration_detected(self) -> None:
        diff = """diff --git a/migrations/002_drop.sql b/migrations/002_drop.sql
--- a/migrations/002_drop.sql
+++ b/migrations/002_drop.sql
@@ -0,0 +1,2 @@
+ALTER TABLE users DROP COLUMN legacy_email;
+ALTER TABLE users ADD COLUMN org_id INT NOT NULL;
"""
        findings = diff_audit.audit_diff(diff)
        gl07 = [f for f in findings if f.loophole == "GL-07"]
        self.assertEqual(len(gl07), 2)


class TestCheckEvidence(unittest.TestCase):
    PRD = """# PRD
| `REQ-01` | Create order | Green | Returns 201 |
| `REQ-02` | Reject unauth | Red | Returns 401 |
"""

    VALID_EVIDENCE = """# EVIDENCE
- **Verifier Verdict:** `PASS`

## 1. Requirement-to-Evidence Matrix
| `REQ-01` | `src/orders.py` | `pytest tests/test_orders.py` | `2 passed` | `PASS` |
| `REQ-02` | `src/auth.py` | `pytest tests/test_auth.py` | `401 verified` | `PASS` |

## 2. Verifier Diff & Anti-Loophole Audit
- [x] GL-01 clean
- [x] GL-03 clean
"""

    def test_complete_evidence_passes(self) -> None:
        errors = check_evidence.validate_evidence(self.PRD, self.VALID_EVIDENCE)
        self.assertEqual(errors, [])

    def test_missing_req_and_pending_verdict_fail(self) -> None:
        bad = self.VALID_EVIDENCE.replace("`PASS`", "`PENDING`", 1).replace("REQ-02", "REQ-99")
        errors = check_evidence.validate_evidence(self.PRD, bad)
        self.assertTrue(any("Verifier Verdict" in e for e in errors))
        self.assertTrue(any("REQ-02" in e for e in errors))

    def test_unchecked_audit_box_fails(self) -> None:
        bad = self.VALID_EVIDENCE.replace("- [x] GL-01 clean", "- [ ] GL-01 clean")
        errors = check_evidence.validate_evidence(self.PRD, bad)
        self.assertTrue(any("Unchecked Verifier Diff Audit" in e for e in errors))


class TestCommandGuard(unittest.TestCase):
    def test_safe_commands_allowed(self) -> None:
        for cmd in (
            "pytest tests/unit/test_orders.py",
            "git status --short",
            "git commit -m 'feat: add invoice calculator'",
            "npm run lint",
        ):
            self.assertEqual(command_guard.check_command(cmd), [], msg=cmd)

    def test_destructive_commands_blocked(self) -> None:
        dangerous = (
            "psql -c 'DROP DATABASE app_db;'",
            "npx prisma migrate reset --force",
            "git push --force origin main",
            "git commit --no-verify -m 'skip'",
            "terraform destroy -auto-approve",
            "deploy --env=production",
        )
        for cmd in dangerous:
            triggered = command_guard.check_command(cmd)
            self.assertTrue(triggered, msg=f"Expected block for: {cmd}")

    def test_extracts_command_from_hook_json(self) -> None:
        payload = '{"tool_name": "Bash", "tool_input": {"command": "git push -f origin main"}}'
        extracted = command_guard.extract_command(payload)
        self.assertEqual(extracted, "git push -f origin main")
        self.assertTrue(command_guard.check_command(extracted))


if __name__ == "__main__":
    unittest.main()
