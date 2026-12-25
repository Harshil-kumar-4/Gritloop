#!/usr/bin/env sh
# Gritloop Pre-Commit Structural Hook (Fail-Closed, Tamper-Resistant)
# Install: cp harness/hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
# Note: Local hooks are fast DX feedback, NOT a standalone security boundary.
# Always enforce harness/ci/gritloop-gate.yml as a required server-side CI check.

set -eu

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  if command -v "python" >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: Python 3 is required to run diff_audit.py." >&2
    exit 1
  fi
fi

# Extract authoritative diff_audit.py from committed HEAD to prevent unstaged working-tree hijacks.
# Falls back to working-tree script only on the repository's initial commit before HEAD exists.
TMP_SCRIPT=""
cleanup() {
  if [ -n "$TMP_SCRIPT" ] && [ -f "$TMP_SCRIPT" ]; then
    rm -f "$TMP_SCRIPT"
  fi
}
trap cleanup EXIT INT TERM

SCRIPT="harness/scripts/diff_audit.py"
if git rev-parse --verify HEAD >/dev/null 2>&1 && git cat-file -e "HEAD:$SCRIPT" 2>/dev/null; then
  TMP_SCRIPT=$(mktemp "${TMPDIR:-/tmp}/gritloop-diff-audit.XXXXXX.py")
  git show "HEAD:$SCRIPT" > "$TMP_SCRIPT"
  AUDIT_BIN="$TMP_SCRIPT"
elif [ -f "$SCRIPT" ] && [ -r "$SCRIPT" ]; then
  AUDIT_BIN="$SCRIPT"
else
  echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: Required auditor '$SCRIPT' is missing or unreadable." >&2
  exit 1
fi

# Tier 0 fast-path for trivial Green-Zone commits (diff_audit fails closed if any Red-Zone path is touched)
if [ "${GRITLOOP_TIER:-}" = "0" ]; then
  "$PYTHON_BIN" "$AUDIT_BIN" --staged --tier 0
  exit $?
fi

# Resolve TASKS.md: explicit GRITLOOP_CHANGE_DIR, single active .gritloop/changes/*, or root TASKS.md
TASKS_FILE=""
if [ -n "${GRITLOOP_CHANGE_DIR:-}" ] && [ -f "${GRITLOOP_CHANGE_DIR}/TASKS.md" ]; then
  TASKS_FILE="${GRITLOOP_CHANGE_DIR}/TASKS.md"
elif [ -f "TASKS.md" ]; then
  TASKS_FILE="TASKS.md"
fi

# Auto-detect TASK-XX from git branch name (e.g. feat/TASK-01-invoice) so IDE Git UIs work smoothly
TASK_ID="${GRITLOOP_TASK:-}"
if [ -z "$TASK_ID" ]; then
  if BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null); then
    TASK_ID=$(printf '%s' "$BRANCH" | sed -n 's/.*\(TASK-[0-9][0-9]*\).*/\1/p')
  fi
fi

EXTRA_FLAGS=""
if [ "${GRITLOOP_PERSONA:-}" = "verifier" ]; then
  EXTRA_FLAGS="--allow-evidence-edit"
fi

if [ -n "$TASKS_FILE" ]; then
  if [ -z "$TASK_ID" ]; then
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: '$TASKS_FILE' is active; set GRITLOOP_TASK=TASK-XX, include TASK-XX in your branch name (e.g. feat/TASK-01-...), or set GRITLOOP_TIER=0 for trivial Green-Zone edits." >&2
    exit 1
  fi
  # shellcheck disable=SC2086
  "$PYTHON_BIN" "$AUDIT_BIN" --staged --tasks "$TASKS_FILE" --task "$TASK_ID" --require-scope $EXTRA_FLAGS
  exit $?
else
  # Fail closed on Red-Zone/protected paths even if TASKS.md is absent
  "$PYTHON_BIN" "$AUDIT_BIN" --staged --tier 0
  exit $?
fi
