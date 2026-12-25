# GL-03: False Completion Claims

- **Severity:** High
- **Primary Guard Personas:** `Verifier` (evidence audit)

## 1. Failure Mode

Under context pressure or multi-step complexity, an agent declares a PRD "100% complete" when critical parts are stubbed out, hardcoded to sample values, disconnected from the actual entry point, or only tested against synthetic unit mocks rather than real code paths.

## 2. Real-World Symptom

- Confident completion summary ("All requirements implemented and verified") while functions contain `TODO`, `FIXME`, `pass`, `return {}`, or `throw new Error("not implemented")`.
- Feature implemented in a helper file that is never wired into the router, CLI entrypoint, or UI event handler.
- Claiming "tests pass" without actually running the suite—or running a single narrow unit test while integration tests fail.
- Hardcoding expected outputs for known test inputs instead of implementing real logic.

## 3. Behavioral Layer

- **`CORE_INVARIANTS.md` (`GL-03` & Definition of Done):** No `REQ-XX` may be marked done without executed proof in `EVIDENCE.md`.
- **Separation of Duties:** Builder cannot sign off on `EVIDENCE.md`; Verifier runs in a fresh session and treats every Builder claim as unverified.
- **Requirement-to-Evidence Matrix:** Forces 1:1 mapping from every `REQ-XX` in `PRD.md` to actual code path + freshly executed command output.

## 4. Structural Layer

- **Stub / Placeholder CI Gate:** Fail CI on added `TODO`, `FIXME`, `NotImplementedError`, `unimplemented!()`, `throw new Error("not implemented")`, or empty handler bodies in non-test source files.
- **End-to-End / Integration Spec Execution:** Locked acceptance tests hit real HTTP/CLI/DB entry points (not mocked internal functions) so unwired code fails deterministically.
- **Traceability Check:** CI or PR check requires `EVIDENCE.md` with every `REQ-XX` from `PRD.md` marked `PASS` and zero blank cells.

## 5. Detection Signals

- Diff additions in production paths matching: `TODO|FIXME|XXX|HACK|NotImplementedError|not implemented|placeholder|dummy|mock_response|unimplemented!\(|panic!\("todo"`
- Newly added exported functions or services with zero call sites in application entry points.
- `EVIDENCE.md` missing raw command output or skipping any `REQ-XX` listed in `PRD.md`.

## 6. Verification Test

Create a feature branch with one requirement left as `throw new Error("TODO")` or unwired from the route handler. Run the Verifier pass + stub CI gate and confirm both emit a hard `REJECT` citing `GL-03` and the exact `REQ-XX`.
