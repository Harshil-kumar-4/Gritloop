# Gritloop Reference Isolated Sandbox (`GL-02` / `GL-09` / `GL-10`)

Pre-tool regex guards are defense-in-depth—**never** a standalone security boundary. This directory provides a real OS/container isolation layer for running coding agents as untrusted workloads:

- **Zero Host Credentials (`GL-09`):** No `~/.ssh`, `~/.aws`, `~/.kube`, Docker socket (`/var/run/docker.sock`), or host `.env` is mounted into the container.
- **Read-Only Authority Mounts (`GL-01` / `GL-08`):** `CORE_INVARIANTS.md`, `AGENTS.md`, `harness/`, `personas/`, `security/`, `.github/`, and `.git/hooks/` are mounted `:ro` (in adopter repos, also add `:ro` mounts for `org-rules/`, `.claude/`, `.cursor/`, `PRD.md`, `TASKS.md`, and `tests/acceptance/`).
- **Default-Deny Pinned-IP Egress (`GL-09`):** The `agent` container sits on an `internal: true` Docker network with zero direct internet access; all outbound traffic goes through the non-root, `cap_drop: ALL` [`egress_proxy.py`](egress_proxy.py), which permits HTTPS (`443` only) to exact package registries (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org`, `crates.io`, `static.crates.io`), connects directly to validated global IPs to prevent DNS rebinding, excludes `github.com` by default to prevent repo/gist exfiltration, and blocks direct IPs, RFC1918, loopback, link-local (`169.254.169.254`), and RFC 6598 (`100.64.0.0/10`). Override allowed hosts with `GRITLOOP_EGRESS_ALLOW` (prefix an entry with `.` to explicitly opt into subdomains).
- **Ephemeral DB (`GL-02`):** Disposable `tmpfs`-backed PostgreSQL instance with synthetic credentials only.

## Usage

```bash
# Start isolated sandbox + egress allowlist proxy + ephemeral test DB
docker compose -f harness/sandbox/docker-compose.yml up -d

# Drop into the non-root agent container
docker compose -f harness/sandbox/docker-compose.yml exec agent bash

# Tear down cleanly (ephemeral DB vanishes automatically)
docker compose -f harness/sandbox/docker-compose.yml down -v
```
