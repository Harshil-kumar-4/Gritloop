#!/usr/bin/env sh
# Gritloop Pre-Commit Structural Hook
# Install: cp harness/hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

set -eu

SCRIPT="harness/scripts/diff_audit.py"
if [ ! -f "$SCRIPT" ]; then
  echo "Gritloop pre-commit: $SCRIPT not found; skipping."
  exit 0
fi

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

TASKS_ARG=""
if [ -f "TASKS.md" ]; then
  TASKS_ARG="--tasks TASKS.md"
fi

# shellcheck disable=SC2086
"$PYTHON_BIN" "$SCRIPT" --staged $TASKS_ARG
