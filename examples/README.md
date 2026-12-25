# Gritloop Worked Examples

This directory contains runnable, end-to-end reference implementations demonstrating the complete Gritloop lifecycle (`PRD` -> `DESIGN` + Preserved Invariants -> `TASKS` -> `LOCKED SPECS` -> `BUILD` -> `VERIFY` -> `SECURITY` -> `OPS`).

## Available Examples

- **[`invoice-api/`](invoice-api/PRD.md)** — Multi-tenant Invoice Service demonstrating Red-Zone auth/tenant-isolation (`401`/`403` IDOR prevention + opaque non-enumerable IDs), locked acceptance specs, and a `Code Tree SHA` + CI-attested `EVIDENCE.md` verified by `check_evidence.py`.

## Run & Verify the Worked Example

```bash
# 1. Execute the locked acceptance specs (including 401/403 negative auth & IDOR tests)
python -m unittest discover -s examples/invoice-api/tests -v

# 2. Compute deterministic Code-Tree SHA (excluding EVIDENCE.md & ci-attestation.json)
TREE_SHA=$(python harness/scripts/ci_attest.py code-tree-sha --repo-root examples/invoice-api)

# 3. Verify PRD -> EVIDENCE traceability, strict GL-01..GL-13 audit, Code-Tree SHA, and CI attestation
python harness/scripts/check_evidence.py \
  --prd examples/invoice-api/PRD.md \
  --evidence examples/invoice-api/EVIDENCE.md \
  --repo-root examples/invoice-api \
  --expected-code-tree-sha "$TREE_SHA" \
  --ci-artifact examples/invoice-api/ci-attestation.json \
  --require-ci-artifact \
  --require-release \
  --require-human-review \
  --strict-audit \
  --strict-ci
```
