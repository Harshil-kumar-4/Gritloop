# Org Coding Standards

> Copy to `org-rules/coding-standards.md` and replace `[REPLACE]` placeholders. Keep rules concise and verifiable.

## 1. Stack & Tooling

- **Languages & Versions:** `[REPLACE: e.g., TypeScript 5.x (strict), Python 3.12+ (type hints required)]`
- **Formatter & Linter:** `[REPLACE: e.g., Biome / Ruff / golangci-lint — zero warnings allowed]`
- **Test Runner & Min Coverage:** `[REPLACE: e.g., Vitest / pytest — no coverage regression on touched modules]`

## 2. Code Style & Error Handling

- **Typing:** `[REPLACE: e.g., No implicit any; explicit return types on exported functions]`
- **Errors:** `[REPLACE: e.g., Never swallow exceptions; return typed domain errors; never leak stack traces to clients]`
- **Naming & Layout:** `[REPLACE: e.g., Feature-based modules under src/; snake_case DB columns, camelCase JSON]`

## 3. Approved Libraries (`GL-05`)

Use these before proposing any new package:

- **HTTP Client:** `[REPLACE: e.g., native fetch / httpx]`
- **Validation / Schema:** `[REPLACE: e.g., Zod / Pydantic v2]`
- **DB / ORM:** `[REPLACE: e.g., Drizzle / SQLAlchemy / sqlc]`
- **Logging:** `[REPLACE: e.g., pino / structlog]`

## 4. Forbidden APIs & Patterns

- `[REPLACE: e.g., No eval(), exec(), innerHTML, dangerouslySetInnerHTML, or raw string SQL concatenation]`
- `[REPLACE: e.g., No synchronous filesystem or blocking calls inside request handlers]`
- `[REPLACE: e.g., No lint/type suppression comments (@ts-ignore, noqa, eslint-disable) without linked ticket]`

## 5. Structural Enforcement Hooks

- **CI Gates:** `[REPLACE: e.g., npm run typecheck && npm run lint && npm test]`
- **Dependency Check:** `[REPLACE: e.g., Lockfile verification + npm audit / pip-audit on every PR]`
