# unified-mcp

Unified MCP is a single-codebase dispatcher for lab tooling. The same codebase is published
as persona-specific container images so each chat or agent system gets only the tools it needs.

## Personas

| Persona | Purpose | Tools |
| --- | --- | --- |
| `architect` | Lab status, persona manifest, ephemeral worker dispatch | `lab_status`, `persona_manifest`, `run_worker` |
| `recon` | Concise wrappers around network scanners and IP intelligence | `ip_info`, `port_scan`, `nmap_scan`, `masscan_scan`, `naabu_scan` |
| `hashtopolis` | Hashtopolis cluster visibility and operator actions | `hashtopolis_status`, `hashtopolis_agents`, `hashtopolis_tasks`, `hashtopolis_hashlists`, `hashtopolis_assign_agent` |
| `fuzzer` | v3 block corpus generation and local payload rendering | `generate_v3_blocks`, `mutate_v3_blocks`, `render_v3_payload` |

Published images live at `ghcr.io/sparksbenjamin/unified-mcp` with persona tags:
`architect`, `recon`, `fuzzer`, and `hashtopolis`.

## Quick Start

<details>
<summary>docker-compose.yml</summary>

```yaml
services:
  architect:
    image: ghcr.io/sparksbenjamin/unified-mcp:architect
    ports:
      - "9101:8000"

  recon:
    image: ghcr.io/sparksbenjamin/unified-mcp:recon
    ports:
      - "9102:8000"

  fuzzer:
    image: ghcr.io/sparksbenjamin/unified-mcp:fuzzer
    ports:
      - "9103:8000"

  hashtopolis:
    image: ghcr.io/sparksbenjamin/unified-mcp:hashtopolis
    ports:
      - "9104:8000"
```

</details>

```bash
docker compose pull
docker compose up -d
```

Compose publishes persona-scoped SSE endpoints:

```text
architect    http://localhost:9101/sse
recon        http://localhost:9102/sse
fuzzer       http://localhost:9103/sse
hashtopolis  http://localhost:9104/sse
```

The default deployment is intentionally minimal. If you want durable logs, Docker worker
dispatch, or raw-socket scanner privileges, use `docker-compose.dev.yml` as a starting point.

## Recon

`ip_info` is the high-signal IP enrichment entrypoint for a single IPv4 or IPv6 address.
It returns core IP traits, reverse DNS, RDAP network/contact data, and official cloud
range matches for AWS, Azure, Google, OCI, Cloudflare, and DigitalOcean. Cloud matching
is driven from provider-published feeds, including AWS `ip-ranges.json`, Azure weekly
service tags, Google `cloud.json` plus `goog.json`, OCI `public_ip_ranges.json`,
Cloudflare's IP API, and DigitalOcean's published CSV ranges.

`port_scan` is the high-signal recon entrypoint for a single host. It runs full TCP
discovery with Masscan and Naabu, merges the discovered ports, fingerprints the combined
set with Nmap, and probes likely HTTP/HTTPS services for response headers. In the minimal
GHCR deployment, raw-socket scanners may be constrained by container privileges; the tool
still returns partial results and warnings when a discovery backend is unavailable.

## Hashtopolis

`hashtopolis_status` checks API reachability, OpenAPI discovery, and auth viability.
`hashtopolis_agents`, `hashtopolis_tasks`, and `hashtopolis_hashlists` can either list
objects or fetch one by ID, with optional `filters`, `expand`, and `ordering` values that
map to the official APIv2 `/ui/*` endpoints. `hashtopolis_assign_agent` uses the official
helper routes to assign an agent to a task or unassign it when `task_id` is omitted.

The persona expects either:

- `HASHTOPOLIS_API_TOKEN` or `HASHTOPOLIS_API_KEY` for direct bearer-token auth
- `HASHTOPOLIS_USERNAME` and `HASHTOPOLIS_PASSWORD` so it can mint a bearer token from
  `POST /api/v2/auth/token`

Set either `HASHTOPOLIS_API_URL` directly or `HASHTOPOLIS_SERVER_URL` and the runtime will
normalize it to `/api/v2`. `HASHTOPOLIS_VERIFY_TLS=false` is available for self-signed lab
instances.

## Testing

GitHub Actions builds and publishes the persona images to GHCR on every push to `main`.
For local verification, use the dev compose file or build targets directly.

Run the containerized unit tests:

```bash
docker compose -f docker-compose.dev.yml --profile test run --rm test
```

Build a local persona image:

```bash
docker build --build-arg DEFAULT_PERSONA=recon -t unified-mcp:recon .
```

Run a local persona image without Compose:

```bash
docker run --rm -p 9102:8000 unified-mcp:recon
```

## Clients

For stdio clients, pull the persona image you need and use the example in
`examples/stdio.docker.example.json`.

LibreChat can point at the local SSE endpoints using
`examples/librechat.mcp.example.yaml`.

## Runtime Model

- `LAB_PERSONA` selects one registration module at startup. Published GHCR tags set this
  by default for their persona.
- `MCP_TRANSPORT` supports `stdio`, `sse`, `http`, and `streamable-http`. Published GHCR
  tags default to `sse` on port `8000` with path `/sse`.
- `LAB_DATA_DIR` defaults to `/data/research` inside the container. Mount a host volume if
  you want durable logs and artifacts.
- The architect persona needs a Docker socket mount for `run_worker`.
- Recon gets the richest results with `NET_RAW` and `NET_ADMIN`.
- Fuzzer can run fully unprivileged.

## Add a Persona

1. Add metadata to `src/unified_mcp/personas/catalog.py`.
2. Create `src/unified_mcp/personas/<persona>.py` with a `register(mcp, settings)` function.
3. Wire the registrar in `src/unified_mcp/personas/__init__.py`.
4. Add the persona to the matrix in `.github/workflows/container.yml`.
5. Add a deployment image tag or client mapping for the new persona.
