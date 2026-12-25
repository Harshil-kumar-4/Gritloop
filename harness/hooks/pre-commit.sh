#!/usr/bin/env sh
# Gritloop Pre-Commit Structural Hook (Fail-Closed)
# Install: cp harness/hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
# Note: Local hooks are a fast developer check, NOT a security boundary.
# Always enforce harness/ci/gritloop-gate.yml as a required server-side CI check.

set -eu

SCRIPT="harness/scripts/diff_audit.py"
if [ ! -f "$SCRIPT" ] || [ ! -r "$SCRIPT" ]; then
  echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: Required auditor '$SCRIPT' is missing or unreadable." >&2
  exit 1
fi

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  if command -v "python" >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: Python 3 is required to run $SCRIPT." >&2
    exit 1
  fi
fi

if [ -f "TASKS.md" ]; then
  if [ -z "${GRITLOOP_TASK:-}" ]; then
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: TASKS.md exists; set GRITLOOP_TASK=TASK-XX (e.g. GRITLOOP_TASK=TASK-01 git commit ...)." >&2
    exit 1
  fi
  "$PYTHON_BIN" "$SCRIPT" --staged --tasks TASKS.md --task "$GRITLOOP_TASK"
else
  "$PYTHON_BIN" "$SCRIPT" --staged
fi
