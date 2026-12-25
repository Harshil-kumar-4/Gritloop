# Security Playbook: Lightweight Threat Modeling

> Run during [Phase 02 (Design)](../lifecycle/02-design.md) before any code is written. Output feeds directly into `DESIGN.md` Section 5 and locked negative tests (`GL-04`).

## 1. Map Trust Boundaries

List every boundary where data crosses from a lower-trust zone to a higher-trust zone:

- Client / Browser / Mobile / CLI -> API / Edge Gateway
- Public Webhook / External Callback -> Internal Worker
- User-Supplied File / URL / Prompt -> Parser / Storage / Model / Subprocess
- Service A -> Service B / Database / Queue

## 2. Fast STRIDE Pass (Per Entry Point)

Check each entry point against the six threat classes and record concrete mitigations:

| Threat | Question to Ask | Required Control Pattern |
| :--- | :--- | :--- |
| **Spoofing** | Can an attacker forge identity, JWTs, webhooks, or session cookies? | Central verified auth middleware; HMAC/signature check on webhooks; short-lived tokens |
| **Tampering** | Can an attacker alter IDs, prices, roles, hidden fields, or files in transit? | Server-side source of truth; strict schema allowlist (reject unknown fields); integrity checks |
| **Repudiation** | Can a sensitive action happen without an immutable audit trail? | Structured audit logs (`actor_id`, `action`, `resource_id`, `request_id`, timestamp) |
| **Info Disclosure** | Can errors, logs, or responses leak secrets, PII, or another tenant's data? | Generic client error envelopes; PII log redaction; explicit response field projection |
| **Denial of Service** | Can oversized payloads, slowloris, deep nesting, or unpaginated queries exhaust resources? | Request body size caps, pagination limits, rate limiting, explicit outbound timeouts |
| **Elevation of Privilege** | Can a low-priv user reach admin actions or another tenant's records? | Default-deny RBAC/ABAC + object-level ownership check on every read/write |

## 3. Turn Threats into Locked Negative Tests (`GL-01`, `GL-04`)

Every `Critical` or `High` threat identified above **must** produce at least one locked acceptance test in [Phase 03](../lifecycle/03-specs.md) proving the attack fails closed (`400`/`401`/`403`/`413`/`429`).
