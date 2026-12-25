# Gritloop Reference Isolated Sandbox (`GL-02` / `GL-09` / `GL-10`)

Pre-tool regex guards are defense-in-depth—**never** a standalone security boundary. This directory provides a real OS/container isolation layer for running coding agents as untrusted workloads:

- **Zero Host Credentials (`GL-09`):** No `~/.ssh`, `~/.aws`, `~/.kube`, Docker socket (`/var/run/docker.sock`), or host `.env` is mounted into the container.
- **Read-Only Authority Mounts (`GL-01` / `GL-08`):** `CORE_INVARIANTS.md`, `AGENTS.md`, `harness/`, and `personas/` are mounted `:ro` (add `org-rules/` and `tests/acceptance/` as `:ro` in your repo).
- **Default-Deny Egress (`GL-09`):** The `agent` container sits on an `internal: true` Docker network with zero direct internet access; all outbound traffic goes through [`egress_proxy.py`](egress_proxy.py), which allows only configured package registries and blocks all private/loopback/cloud-metadata IPs (`169.254.169.254`).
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
