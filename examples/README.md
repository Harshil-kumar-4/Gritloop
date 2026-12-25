# Gritloop Worked Examples

This directory contains runnable, end-to-end reference implementations demonstrating the complete Gritloop lifecycle (`PRD` -> `DESIGN` -> `TASKS` -> `LOCKED SPECS` -> `BUILD` -> `VERIFY` -> `SECURITY` -> `OPS`).

## Available Examples

- **[`invoice-api/`](invoice-api/PRD.md)** — Multi-tenant Invoice Service demonstrating Red-Zone auth/tenant-isolation (`401`/`403` IDOR prevention), locked acceptance specs, and a CI-attested `EVIDENCE.md` verified by `check_evidence.py`.

## Run & Verify the Worked Example

```bash
# 1. Execute the locked acceptance specs (including 401/403 negative auth & IDOR tests)
python -m unittest discover -s examples/invoice-api/tests -v

# 2. Verify PRD -> EVIDENCE traceability, real file existence, Red-Zone sign-off, and CI attestation
python harness/scripts/check_evidence.py \
  --prd examples/invoice-api/PRD.md \
  --evidence examples/invoice-api/EVIDENCE.md \
  --repo-root examples/invoice-api \
  --expected-sha a1b2c3d4e5f6789 \
  --ci-artifact examples/invoice-api/ci-attestation.json \
  --require-ci-artifact \
  --require-release
```
