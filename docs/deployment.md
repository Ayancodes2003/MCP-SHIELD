# Deployment

## pip / uv

```powershell
pip install .              # from a checkout; PyPI publication is planned
mcp-shield init config
mcp-shield serve -c config/gateway.yaml --host 127.0.0.1 --port 8080
```

Run a single process (state is in memory). Put a TLS-terminating reverse proxy in front for anything but localhost.

## Docker

`Dockerfile` builds a wheel and installs it into a slim image that runs as UID 10001 with a health check on `/healthz`.

```powershell
docker build -t mcp-shield .
docker run --rm -p 127.0.0.1:8080:8080 -v ${PWD}/config:/app/config:ro -v shield-data:/app/data mcp-shield
```

Set `database_url: sqlite:////app/data/mcp_shield.db` in the mounted config so the audit log and pins persist.

## docker compose (gateway + OPA sidecar)

[docker-compose.yml](../docker-compose.yml) starts OPA with the Rego policies and the gateway with
[deploy/config](../deploy/config) (`policy.backend: opa`). Add your servers and tokens to `deploy/config/gateway.yaml`,
then `docker compose up --build`. Containers run non-root with a read-only root filesystem and all capabilities dropped.
The gateway retries pushing policy data while OPA starts and refuses to serve if OPA never becomes reachable.

Ambient `HTTP(S)_PROXY` variables are deliberately **not** used for OPA or upstream calls (set
`servers.<alias>.use_env_proxy: true` for an upstream that must go through a proxy).

## Upstream credentials

Never put upstream credentials in agent-visible config. Map HTTP headers to environment variable names:

```yaml
servers:
  crm:
    url: https://crm.internal/mcp
    header_env: {Authorization: CRM_UPSTREAM_AUTH}   # value is read from the gateway's environment
```

## Postgres for the audit log

The audit and registry tables are plain SQLAlchemy and should work on Postgres by setting `database_url`, but no driver
is bundled in 0.1 and it is untested. Give the gateway's role `INSERT` and `SELECT` on `audit_log` only; `mcp-shield
audit verify` needs `SELECT`.
