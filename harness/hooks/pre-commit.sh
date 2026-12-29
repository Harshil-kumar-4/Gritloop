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
TMP_TASKS=""
cleanup() {
  if [ -n "$TMP_SCRIPT" ] && [ -f "$TMP_SCRIPT" ]; then
    rm -f "$TMP_SCRIPT"
  fi
  if [ -n "$TMP_TASKS" ] && [ -f "$TMP_TASKS" ]; then
    rm -f "$TMP_TASKS"
  fi
}
trap cleanup EXIT INT TERM

TMP_BASE="${TMPDIR:-${TEMP:-${TMP:-/tmp}}}"
SCRIPT="harness/scripts/diff_audit.py"
if git rev-parse --verify HEAD >/dev/null 2>&1 && git cat-file -e "HEAD:$SCRIPT" 2>/dev/null; then
  TMP_SCRIPT=$(mktemp "${TMP_BASE}/gritloop-diff-audit.XXXXXX.py")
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
if [ -n "${GRITLOOP_CHANGE_DIR:-}" ]; then
  if [ -f "${GRITLOOP_CHANGE_DIR}/TASKS.md" ]; then
    TASKS_FILE="${GRITLOOP_CHANGE_DIR}/TASKS.md"
  else
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: GRITLOOP_CHANGE_DIR='${GRITLOOP_CHANGE_DIR}' does not contain TASKS.md." >&2
    exit 1
  fi
elif [ -d ".gritloop/changes" ]; then
  CHANGE_COUNT=0
  SINGLE_CHANGE_TASKS=""
  for candidate in .gritloop/changes/*/TASKS.md; do
    if [ -f "$candidate" ]; then
      CHANGE_COUNT=$((CHANGE_COUNT + 1))
      SINGLE_CHANGE_TASKS="$candidate"
    fi
  done
  if [ "$CHANGE_COUNT" -eq 1 ]; then
    TASKS_FILE="$SINGLE_CHANGE_TASKS"
  elif [ "$CHANGE_COUNT" -gt 1 ]; then
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: Multiple .gritloop/changes/*/TASKS.md files found ($CHANGE_COUNT); set GRITLOOP_CHANGE_DIR." >&2
    exit 1
  fi
fi
if [ -z "$TASKS_FILE" ] && [ -f "TASKS.md" ]; then
  TASKS_FILE="TASKS.md"
fi

# Prefer committed HEAD copy of TASKS.md so unstaged working-tree edits cannot widen scope
EFFECTIVE_TASKS="$TASKS_FILE"
if [ -n "$TASKS_FILE" ] && git rev-parse --verify HEAD >/dev/null 2>&1 && git cat-file -e "HEAD:$TASKS_FILE" 2>/dev/null; then
  TMP_TASKS=$(mktemp "${TMP_BASE}/gritloop-tasks.XXXXXX.md")
  git show "HEAD:$TASKS_FILE" > "$TMP_TASKS"
  EFFECTIVE_TASKS="$TMP_TASKS"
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

if [ -n "$EFFECTIVE_TASKS" ]; then
  if [ -z "$TASK_ID" ]; then
    echo "GRITLOOP PRE-COMMIT FAIL-CLOSED: '$TASKS_FILE' is active; set GRITLOOP_TASK=TASK-XX, include TASK-XX in your branch name (e.g. feat/TASK-01-...), or set GRITLOOP_TIER=0 for trivial Green-Zone edits." >&2
    exit 1
  fi
  # shellcheck disable=SC2086
  "$PYTHON_BIN" "$AUDIT_BIN" --staged --tasks "$EFFECTIVE_TASKS" --task "$TASK_ID" --require-scope $EXTRA_FLAGS
  exit $?
else
  # Fail closed on Red-Zone/protected paths even if TASKS.md is absent
  "$PYTHON_BIN" "$AUDIT_BIN" --staged --tier 0
  exit $?
fi
