# GL-06: Scope Drift & Over-Engineering

- **Severity:** Medium
- **Primary Guard Personas:** `Architect` (explicit file scopes), `Verifier` (diff-scope audit)

## 1. Failure Mode

Asked to implement a focused feature or bugfix, an agent opportunistically refactors adjacent modules, reformats untouched files, introduces premature abstractions, or "helpfully" rewrites working legacy code—inflating diff size, breaking unrelated behavior, and making human review impossible.

## 2. Real-World Symptom

- A 30-line bugfix turns into a 1,500-line PR touching 28 files across unrelated domains.
- Unrequested abstractions (factories, plugin layers, generic frameworks) built for a single use case.
- Whitespace/formatting churn or renamed helpers in files unrelated to the active `TASK-XX`.
- Undocumented behavior changes outside `PRD.md` requirements (violating `Non-Goals`).

## 3. Behavioral Layer

- **Human / PRD (`PRD.md`):** Explicitly lists `Non-Goals` to draw a bright fence around scope.
- **Architect (`TASKS.md`):** Assigns exact `Allowed File Paths` per `TASK-XX`.
- **Builder:** Edits strictly inside `Allowed File Paths`; logs a `Scope Change` request before touching anything else.
- **Verifier:** Compares `git diff --stat` line-by-line against `TASKS.md` and rejects out-of-scope edits.

## 4. Structural Layer

- **Scope-Audit Diff Script:** Automated check comparing `git diff --name-only` against the allowed file/glob list declared in the active `TASKS.md` task.
- **PR Size / Churn Budget:** CI warning or gate when a single task diff exceeds configured file-count or line-count thresholds without an explicit waiver.
- **Formatter Isolation:** Run formatters only on staged/changed lines or files so untouched code never churns.

## 5. Detection Signals

- Files in `git diff --name-only` missing from `TASKS.md` `Allowed File Paths`.
- High ratio of modified files/lines compared to the linked `REQ-XX` complexity.
- New utility/abstraction files imported in only one place.

## 6. Verification Test

Modify one unrelated file outside `TASKS.md` `Allowed File Paths` alongside a valid task commit. Confirm that the scope-audit diff check and Verifier both reject the branch citing `GL-06` and the unauthorized file path.
