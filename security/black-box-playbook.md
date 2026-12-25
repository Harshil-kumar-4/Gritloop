# Security Playbook: Authorized Black-Box Self-Hacking

> Run in [Phase 06](../lifecycle/06-security.md) (Pass 1) by **[Red Teamer](../personas/red-teamer.md)** against an **isolated local or approved staging target**—*before* inspecting internal source code.

## Objective

Experience the system exactly as an external attacker sees it: public endpoints, CLI flags, UI flows, headers, and error responses only.

## Pre-Flight Scope Check

- Target URL / binary confirmed local or isolated staging: `[e.g., http://localhost:8080]`
- Test credentials are disposable synthetic accounts only.

## Attack Checklist

### 1. Authentication & Session Probing

- Call every discovered endpoint with **no credentials**, **expired token**, **malformed token**, and **`alg: none` / tampered signature** (for JWTs).
- Confirm response is fail-closed (`401`) with zero partial data or side effects.
- Check session/cookie flags (`HttpOnly`, `Secure`, `SameSite`) and logout token invalidation.

### 2. Input Fuzzing & Boundary Abuse

- Send empty bodies, wrong JSON types (`array`/`object`/`null` where string/int expected), extra unexpected fields (`role: "admin"`, `isAdmin: true`, `balance: 999999`), negative numbers, `0`, `MAX_INT`, and deeply nested JSON.
- Send oversized payloads (e.g., >1 MB body, 10,000-char strings, huge page sizes `limit=999999`) to verify hard size/pagination caps (`400`/`413`).
- Send special characters (`' " ; -- <script> ../ %2e%2e%2f \x00 ${7*7}`) across query params, headers, path params, and bodies.

### 3. Protocol, Verb & Content-Type Tampering

- Try alternate HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `HEAD`) on restricted routes.
- Send mismatched `Content-Type` headers (`text/plain`, `application/xml`, `multipart/form-data`) and check CORS (`Origin: https://evil.example`) does not reflect arbitrary origins with credentials.

### 4. Rate Limiting & Brute-Force Resilience

- Burst requests against login, password reset, OTP, token refresh, and expensive search/export endpoints; confirm throttling (`429`) engages.

### 5. Error & Metadata Leakage

- Trigger 400, 404, 405, and 500 states; verify responses never leak stack traces, SQL errors, internal file paths, framework versions, or secret/env values.
- Check `/.env`, `/.git/config`, `/debug`, `/metrics`, `/swagger` are not accidentally exposed publicly.

## Evidence Format (Log in `EVIDENCE.md`)

For each probe category: record `Command / Request`, `Expected Fail-Closed Response`, `Observed Response`, and `PASS / FINDING (Severity)`.
