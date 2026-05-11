# unified-mcp

Unified MCP is a single-codebase dispatcher for lab tooling. The same Docker image can run
as multiple isolated MCP servers by changing `LAB_PERSONA`, so each chat or agent system gets
only the tools it needs.

## Personas

| Persona | Purpose | Tools |
| --- | --- | --- |
| `architect` | Lab status, persona manifest, ephemeral worker dispatch | `lab_status`, `persona_manifest`, `run_worker` |
| `recon` | Concise wrappers around network scanners and IP intelligence | `ip_info`, `port_scan`, `nmap_scan`, `masscan_scan`, `naabu_scan` |
| `hashtopolis` | Hashtopolis cluster visibility and operator actions | `hashtopolis_status`, `hashtopolis_agents`, `hashtopolis_tasks`, `hashtopolis_hashlists`, `hashtopolis_assign_agent` |
| `fuzzer` | v3 block corpus generation and local payload rendering | `generate_v3_blocks`, `mutate_v3_blocks`, `render_v3_payload` |

Raw command output is written under `LAB_DATA_DIR/logs`. MCP clients receive compact JSON
summaries with artifact paths instead of long scanner logs.

## Recon Port Scan

`port_scan` is the high-signal recon entrypoint for a single host. It runs full TCP
discovery with Masscan and Naabu, merges the discovered ports, fingerprints the combined
set with Nmap, and probes likely HTTP/HTTPS services for response headers. The MCP response
is a compact per-port JSON summary; full scanner output is saved to the research log volume.

## Recon IP Info

`ip_info` is the high-signal IP enrichment entrypoint for a single IPv4 or IPv6 address.
It returns core IP traits, reverse DNS, RDAP network/contact data, and official cloud
range matches for AWS, Azure, Google, OCI, Cloudflare, and DigitalOcean. Cloud matching
is driven from provider-published feeds, including AWS `ip-ranges.json`, Azure weekly
service tags, Google `cloud.json` plus `goog.json`, OCI `public_ip_ranges.json`,
Cloudflare's IP API, and DigitalOcean's published CSV ranges.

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

## Quick Start

```bash
docker compose up --build
```

Compose publishes persona-scoped SSE endpoints:

```text
architect  http://localhost:9101/sse
recon      http://localhost:9102/sse
fuzzer     http://localhost:9103/sse
hashtopolis http://localhost:9104/sse
```

For stdio clients, build the image and use the example in
`examples/stdio.docker.example.json`.

For portable local deployment, Compose now defaults research data to
`./.data/research` and can be redirected with `LAB_RESEARCH_DIR`. The architect
service uses `DOCKER_SOCKET_PATH` for the Docker socket mount and defaults to
`/var/run/docker.sock`.

## Testing

Build the runtime image:

```bash
docker build -t unified-mcp:dev .
```

Run the containerized unit tests:

```bash
docker compose --profile test run --rm mcp-test
```

Start one or more MCP personas:

```bash
docker compose up -d mcp-architect mcp-recon mcp-hashtopolis
```

## Runtime Model

- `LAB_PERSONA` selects one registration module at startup.
- `MCP_TRANSPORT` supports `stdio`, `sse`, `http`, and `streamable-http`.
- `/mnt/truenas/research` is mounted to `/data/research` for durable logs and artifacts.
- The architect container mounts `/var/run/docker.sock` and can spawn ephemeral workers.
- Recon runs with `NET_RAW` and `NET_ADMIN` for scanners that need raw sockets.
- Fuzzer drops Linux capabilities, uses a read-only app mount, and writes only to the
  research volume.

## Add a Persona

1. Add metadata to `src/unified_mcp/personas/catalog.py`.
2. Create `src/unified_mcp/personas/<persona>.py` with a `register(mcp, settings)` function.
3. Wire the registrar in `src/unified_mcp/personas/__init__.py`.
4. Add a Compose service with the same image and a new `LAB_PERSONA`.

The GPU persona should only need a new service block with GPU device settings and
`LAB_PERSONA=gpu` after its registrar exists.
