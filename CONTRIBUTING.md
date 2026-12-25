# Contributing to Gritloop

Gritloop is a living, stack-agnostic engineering standard. Contributions that tighten loopholes, sharpen personas, or improve structural harness checks are welcome.

## Design Principles (Non-Negotiable)

1. **Dual-Layer Only:** Every new rule or loophole must pair a **Behavioral Layer** fix (persona/checklist) with a **Structural Layer** lock (script, CI check, permission boundary, or deterministic gate).
2. **Zero Context Rot:** Keep agent-facing files (`CORE_INVARIANTS.md`, `personas/`, `templates/`, `org-rules-template/`, `loopholes/`) lean, imperative, and scannable.
3. **100% Stack-Agnostic Core:** Keep core playbooks and scripts language-neutral with zero external runtime dependencies (Python 3 stdlib only for `harness/scripts/`).
4. **Authorized Security Only:** Any offensive testing guidance in `security/` must explicitly require isolated local or team-owned staging environments.

## How to Submit a New Loophole (`GL-14+`)

You can propose a new loophole via [GitHub Issues](https://github.com/Harshil-kumar-4/Gritloop/issues/new/choose) or open a pull request directly at [Harshil-kumar-4/Gritloop](https://github.com/Harshil-kumar-4/Gritloop/pulls):

1. Pick the next sequential ID in [`loopholes/README.md`](loopholes/README.md).
2. Create `loopholes/GL-XX-short-slug.md` following the 6-section R&D card format (Failure Mode, Real-World Symptom, Behavioral Layer, Structural Layer, Detection Signals, Verification Test).
3. Add a matching detector + unit test in [`harness/scripts/diff_audit.py`](harness/scripts/diff_audit.py) or [`harness/scripts/command_guard.py`](harness/scripts/command_guard.py) and [`harness/tests/test_harness.py`](harness/tests/test_harness.py) whenever mechanically detectable.
4. Update the Master Index in [`loopholes/README.md`](loopholes/README.md) and [`CHANGELOG.md`](CHANGELOG.md).

## Local Verification Before Opening a PR

Run the harness self-tests to confirm all guards pass:

```bash
python -m unittest discover -s harness/tests -v
```

Verify all internal markdown links resolve cleanly and no secrets or local scratch files are staged.
