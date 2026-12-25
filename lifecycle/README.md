# Gritloop Lifecycle — Hardened End-to-End SDLC (Phases 01–07)

Every feature, service, or fix moves through seven explicit, gated phases. No phase advances without its exit artifact and gate check.

## Phase Map

| Phase | Playbook | Lead Persona | Required Artifact | Key Loopholes Blocked |
| :--- | :--- | :--- | :--- | :--- |
| **01** | [Problem & PRD Lock](01-prd.md) | Human (+ Architect review) | Locked `PRD.md` | `GL-03`, `GL-06` |
| **02** | [Architecture & Threat Modeling](02-design.md) | [Architect](../personas/architect.md) | Approved `DESIGN.md`, `TASKS.md` | `GL-04`, `GL-05`, `GL-06`, `GL-07` |
| **03** | [Test-First Specification](03-specs.md) | [Architect](../personas/architect.md) | Locked acceptance specs | `GL-01`, `GL-03`, `GL-04` |
| **04** | [Scoped Build](04-build.md) | [Builder](../personas/builder.md) | Scoped code per `TASK-XX` | `GL-01`, `GL-02`, `GL-05`, `GL-06` |
| **05** | [Adversarial Verification](05-verify.md) | [Verifier](../personas/verifier.md) | Signed `EVIDENCE.md` | `GL-01`, `GL-03`, `GL-05`, `GL-06` |
| **06** | [Self-Hacking & Security Audit](06-security.md) | [Red Teamer](../personas/red-teamer.md) | Black/grey-box & SCA report | `GL-02`, `GL-04`, `GL-05` |
| **07** | [Deploy, Observe & Maintain](07-ops.md) | [Release Steward](../personas/release-steward.md) | `SHIP` verdict + rollback check | `GL-02`, `GL-07` |

## Green-Zone vs. Red-Zone Pacing

- **Green-Zone changes** (pure logic, docs, internal UI, zero auth/PII/schema/infra impact): Run Phases `01 -> 02 -> 03 -> 04 -> 05 -> 07` rapidly; Phase `06` may be reduced to automated static/secret/SCA checks.
- **Red-Zone changes** (auth/RBAC, PII, payments, destructive ops, schema migrations, public APIs, infra): **All 7 phases are mandatory**, including live isolated black/grey-box self-hacking in Phase `06` and explicit human sign-off before Phase `04` and Phase `07`.
