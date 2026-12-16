# watchTowr Platform MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server that connects AI assistants to the [watchTowr Platform](https://watchtowr.com), providing real-time access to your external attack surface data, findings, hunts, and threat intelligence.

## Features

- **116 tools** covering the full watchTowr Platform API — assets, findings, hunts, certificates, suspicious domains, and more
- **Read and write** — query your attack surface and take action (update statuses, trigger retests, submit seed assets)
- **Composite intelligence** — built-in tools for attack surface summaries, change detection, executive scorecards, and compliance reporting
- **Data handling** — the server sends your watchTowr API key only to the watchTowr Platform, but tool results go to your MCP client and the LLM it uses. Those results can include compromised-endpoint usernames and login URLs, host names and full finding evidence.

## Prerequisites

- **watchTowr Platform account** with API access enabled
- **API Key** — obtained from your watchTowr Platform dashboard under Settings → API Management
- **Platform Host** — your watchTowr instance URL (e.g. `https://your-tenant.your-region.client.watchtowr.io`)
- **Python 3.10+** and [uv](https://docs.astral.sh/uv/) (for local installation), or **Docker**

## Quick Start

### Local Installation

The `watchtowr-api-sdk` is included as a git submodule. Choose the path that matches your situation:

#### New installation

If you are setting up for the first time (or doing a fresh clone), use `--recurse-submodules` so Git fetches the SDK in one step. **You do not need the migration steps below.**

```bash
git clone --recurse-submodules https://github.com/watchtowr/watchtowr-mcp.git
cd watchtowr-mcp

# Install everything in one step (uv resolves the SDK from the submodule)
uv sync

cp .env.example .env
chmod 600 .env
```

Set `WATCHTOWR_API_KEY` and `WATCHTOWR_PLATFORM_HOST` in `.env` (see [API key handling](#api-key-handling)), then run the server:

```bash
uv run --env-file .env watchtowr-mcp
```

If you already cloned without submodules, run `git submodule update --init --recursive` once, then `uv sync`.

#### Existing clone (old submodule URL only)

**Skip this section** if you used a fresh clone as shown above.

If your checkout predates the submodule move to [`watchtowr-api-sdk-python`](https://github.com/watchtowr/watchtowr-api-sdk-python), Git still points at the old URL. Reset the submodule once:

```bash
cd watchtowr-mcp
git pull

git submodule sync
git submodule deinit -f watchtowr-api-sdk
rm -rf .git/modules/watchtowr-api-sdk
git submodule update --init --recursive

uv sync
```

This is a one-time migration. The SDK then stays pinned to the commit recorded in this repo; `git submodule update --init --recursive` always checks out that pinned commit.

### Docker

The Docker image installs the SDK from the `watchtowr-api-sdk` submodule in your checkout (copied in at build time), so it uses the same pinned SDK commit as a local install. Make sure the submodule is checked out before building.

#### New installation

```bash
git clone --recurse-submodules https://github.com/watchtowr/watchtowr-mcp.git
cd watchtowr-mcp
docker build -t watchtowr-mcp .
```

If you cloned without `--recurse-submodules`, run `git submodule update --init --recursive` first.

#### Existing clone (old submodule URL only)

If your checkout predates the SDK move to [`watchtowr-api-sdk-python`](https://github.com/watchtowr/watchtowr-api-sdk-python), run the [submodule migration](#existing-clone-old-submodule-url-only) under Local Installation first, then build:

```bash
docker build -t watchtowr-mcp .
```

Then create `.env` in the checkout as for a local install: `cp .env.example .env`, `chmod 600 .env`, and set your API key and Platform host. `docker run --env-file` reads each line literally, so keep every line as `KEY=value`, with no `export`, no quotes and no trailing `# comment`.

#### stdio — for MCP clients

```bash
docker run -it --rm --env-file .env watchtowr-mcp
```

#### HTTP — standalone service

```bash
docker run -d --rm \
  --env-file .env \
  -e MCP_TRANSPORT=streamable-http \
  -p 127.0.0.1:8080:8080 \
  watchtowr-mcp
```

In HTTP mode there is no server-wide API key: every request must send the caller's own watchTowr API key as `Authorization: Bearer <api-key>`, and requests with a Host or Origin outside the allowlists are rejected. The container binds `0.0.0.0` only so Docker can forward the port; `-p 127.0.0.1:8080:8080` keeps it reachable from this machine only. Exposing it further needs TLS in front and matching `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS`.

The Host and Origin checks do not limit who can connect. The watchTowr Platform sees every call from this service as coming from the address of the machine that runs it. If that address is on the tenant's [Client API allowlist or Dashboard IP allowlist](#http-401-ip-address-not-on-an-allowlist), anyone who can reach the service can use an API key through it, even when the lists would refuse that caller's own address. Before you expose the service, limit network access to it with a firewall or a reverse proxy, so that only the callers you would add to those lists can reach it.

## MCP Client Configuration

### Claude Desktop / Cursor (local)

```json
{
  "mcpServers": {
    "watchtowr": {
      "command": "uv",
      "args": [
        "--directory", "/path/to/watchtowr-mcp",
        "run", "--env-file", ".env", "watchtowr-mcp"
      ]
    }
  }
}
```

`.env` is read from `/path/to/watchtowr-mcp`, so the key stays out of this config file.

### Claude Code (local)

```bash
claude mcp add watchtowr -- uv --directory /path/to/watchtowr-mcp run --env-file .env watchtowr-mcp
```

### Claude Desktop / Cursor (Docker)

> Build the `watchtowr-mcp` image first — see the [Docker](#docker) section above.

```json
{
  "mcpServers": {
    "watchtowr": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "--env-file", "/path/to/watchtowr-mcp/.env",
        "watchtowr-mcp"
      ]
    }
  }
}
```

### HTTP (streamable-http)

> Start the server first — see [HTTP — standalone service](#http--standalone-service).

In HTTP mode the MCP client sends the API key with each request, so the key has to be available to the client. Export `WATCHTOWR_API_KEY` in the shell that starts the client and reference it, so the key stays out of the config file.

Claude Code (`.mcp.json`):

```json
{
  "mcpServers": {
    "watchtowr": {
      "type": "http",
      "url": "http://localhost:8080/mcp",
      "headers": {
        "Authorization": "Bearer ${WATCHTOWR_API_KEY}"
      }
    }
  }
}
```

Cursor (`.cursor/mcp.json`) uses the same config, with `${env:WATCHTOWR_API_KEY}` in place of `${WATCHTOWR_API_KEY}`.

For Claude Desktop, use the stdio setup in [Claude Desktop / Cursor (local)](#claude-desktop--cursor-local) or [Claude Desktop / Cursor (Docker)](#claude-desktop--cursor-docker) unless you need to connect to an HTTP service that is already running.

Claude Desktop only launches local commands, so bridge to the HTTP server with [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) (requires Node.js). Claude Desktop cannot read the key from your shell, so in this setup the key has to live in its config file. It goes through `env` because some platforms split an argument containing a space:

```json
{
  "mcpServers": {
    "watchtowr": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.16.5", "http://localhost:8080/mcp", "--header", "Authorization:${WATCHTOWR_AUTH}"],
      "env": {
        "WATCHTOWR_AUTH": "Bearer your-api-key"
      }
    }
  }
}
```

The example pins `mcp-remote` to an exact version, so `npx` runs the same release on every launch and never picks up a new one by itself. Change the version only after you check the release you move to. The pin does not fix the versions of the packages that `mcp-remote` depends on.

## Configuration

Set these in `.env`, starting from `.env.example`. Every setup above passes the file to the server with `--env-file`.

| Variable | Required | Description |
|----------|----------|-------------|
| `WATCHTOWR_API_KEY` | stdio only | Your watchTowr Platform API key. Ignored in `streamable-http` mode, where each request sends its own key as `Authorization: Bearer <api-key>` |
| `WATCHTOWR_PLATFORM_HOST` | Yes | Your watchTowr Platform instance URL, starting with `https://`. The server sends your API key to it, so it refuses plain `http://` unless the host is `localhost`, a `*.localhost` name, a Kubernetes service name or another name without a dot, such as a Docker Compose service. The portal is served from the same host, so tools also use it to print links that open findings, assets, hunts, vulnerabilities, adversaries, compromised endpoints and business units in the portal |
| `MCP_TRANSPORT` | No | Transport mode: `stdio` (default) or `streamable-http` |
| `MCP_HOST` | No | HTTP bind address (default: `127.0.0.1`; `0.0.0.0` in the Docker image). A non-loopback value logs a warning at startup |
| `PORT` | No | HTTP port when using `streamable-http` transport (default: `8080`) |
| `MCP_ALLOWED_HOSTS` | No | Comma-separated allowed `Host` header values; `name:*` matches any port (default: `127.0.0.1`, `localhost`, `[::1]`, any port) |
| `MCP_ALLOWED_ORIGINS` | No | Comma-separated allowed `Origin` header values; `scheme://name:*` matches any port (default: `http://127.0.0.1:*`, `http://localhost:*`, `http://[::1]:*`). Requests without an `Origin` are allowed |
| `WATCHTOWR_MCP_READ_ONLY` | No | Set to `true`, `1` or `yes` (case-insensitive) to run in [read-only mode](#read-only-mode). Off when unset, empty, `false`, `0` or `no`; any other value turns it on |
| `WATCHTOWR_MCP_REQUEST_TIMEOUT` | No | Seconds the watchTowr Platform may stay silent during a request before the tool returns a timeout error (default: `30`, at most `600`). It limits each wait for data, not the whole request: a response that keeps arriving slowly can take longer. Once a request in a tool call times out, can't connect or is rate limited, the rest of that call's requests are skipped and reported as incomplete |

### API key handling

- In stdio mode, keep the API key in `.env` only. Don't put it in your MCP client's config file, a chat or a screenshot. With `--env-file`, the key is not written into the client config and not shown in the process list. In HTTP mode the client sends the key instead, see [HTTP (streamable-http)](#http-streamable-http).
- Configs that set `WATCHTOWR_API_KEY` and `WATCHTOWR_PLATFORM_HOST` in the client's `env` block, on the command line or with `docker run -e` still work. The server reads the same variables however they are set; moving them to `.env` only keeps the key out of those places.
- Git ignores `.env`. `chmod 600 .env` stops other users on the machine from reading it.
- To rotate the key, change it in `.env` and restart your MCP client.
- Leave `MCP_TRANSPORT` and `PORT` out of `.env` when an MCP client starts the server: clients talk to it over stdio. Set them only when you run the [HTTP service](#http--standalone-service) yourself.

### Read-only mode

With `WATCHTOWR_MCP_READ_ONLY` set to `true`, `1` or `yes`, the server never changes anything on the watchTowr Platform. Unset, empty, `false`, `0` or `no` leaves every tool available. Any other value also turns read-only mode on, so a mistyped value never leaves write tools enabled, and is logged as a warning at startup.

Set `WATCHTOWR_MCP_READ_ONLY=true` for any agent that reads scanned or third-party data, such as findings, banners, WHOIS records or stealer logs. Whoever runs a scanned host or registers a look-alike domain can put instructions in that text. The server marks that text as data and tells the model not to act on it. A model can still follow it, and the server runs a write as soon as the model calls the tool.

- **Every non-GET request is refused.** The API client rejects any POST, PUT, PATCH or DELETE before it is sent, so no tool can write, whatever the model calls.
- **Write-only tools are hidden** from the tool list: `update_finding_status`, `retest_finding`, `update_finding_state`, `bulk_retest_findings`, `bulk_update_finding_status`, `set_asset_criticality`, `manage_asset_business_units`, `update_asset_status`, `add_seed_asset`.
- **Read/write tools are listed with only their read action** and marked read-only: `manage_engine_settings` (`get`), `manage_asset_custom_property` (`list`) and `manage_asset_notes` (`list`). A client that sends another action anyway gets an error naming `WATCHTOWR_MCP_READ_ONLY`.

## Request Headers

Every request the server makes to the watchTowr Platform API identifies the MCP server, the tool and the MCP client:

- `User-Agent: watchtowr-mcp/<version>` — the installed package version.
- `X-Watchtowr-MCP-Tool: <tool name>` — the tool that made the request. Omitted outside a tool call.
- `X-Watchtowr-MCP-Client: <name>/<version>` — the `clientInfo` your MCP client sent when it connected, over stdio only. Always omitted over `streamable-http`, because this server runs that transport stateless and keeps no client info after `initialize`. Also omitted when the client sent none, when its name or version is not printable ASCII, or when `<name>/<version>` is longer than 256 characters.

These headers carry no API key, tool arguments or other secrets; the API key is only ever sent in the `Authorization` header.

## Available Tools

### Findings (11 tools)

| Tool | Description |
|------|-------------|
| `list_cisa_kev_findings` | List findings tagged as CISA Known Exploited Vulnerabilities |
| `list_findings_by_severity` | List findings filtered by severity (Critical, High, Medium, Low) |
| `get_finding_details` | Get full finding detail — description, evidence, CVSS, CVE, EPSS |
| `search_findings` | Search with filters: title, severity, status, asset, assignee, tags, date range, CVE (with an exposure verdict) |
| `update_finding_status` | Change the status of a finding |
| `update_finding_state` | Update the handling state of a finding (Uninvestigated, In Progress, Completed) |
| `retest_finding` | Trigger a retest to verify remediation |
| `get_finding_statuses` | List available finding status values |
| `get_findings_summary_by_severity` | Count breakdown of findings by severity level |
| `get_unresolved_findings_by_business_unit` | List unresolved findings for a specific business unit |
| `export_finding_pdf` | Link to the finding in the Platform, where its PDF report can be exported |

### Assets (38 tools)

| Tool | Description |
|------|-------------|
| `list_asset_ips` | List discovered IP addresses |
| `get_asset_ip_details` | Full detail for a specific IP address |
| `list_ports_for_ip` | List all ports discovered on a specific IP |
| `get_ip_port_details` | Full detail for a port scoped to an IP address |
| `list_asset_domains` | List discovered root domains |
| `get_asset_domain_details` | Full detail for a specific domain |
| `list_asset_subdomains` | List discovered subdomains |
| `get_asset_subdomain_details` | Full detail for a specific subdomain |
| `list_asset_ports` | List open ports with service and banner info |
| `get_asset_port_details` | Full detail for a specific port |
| `list_asset_ip_ranges` | List discovered IP ranges with ASN and country |
| `get_asset_iprange_details` | Full detail for a specific IP range |
| `list_cloud_storage_assets` | List cloud storage buckets (S3, GCS, Azure) |
| `get_asset_cloud_storage_details` | Full detail for a specific cloud storage asset |
| `list_source_code_repositories` | List discovered code repositories |
| `get_asset_repository_details` | Full detail for a specific repository |
| `list_container_assets` | List discovered container registry images |
| `get_asset_container_details` | Full detail for a specific container image |
| `list_saas_platforms` | List discovered SaaS platform instances |
| `get_asset_saas_details` | Full detail for a specific SaaS platform |
| `list_mobile_app_assets` | List discovered mobile applications |
| `get_asset_mobile_app_details` | Full detail for a specific mobile application |
| `update_asset_status` | Update the status of any asset type |
| `add_seed_asset` | Submit a new seed asset for discovery |
| `manage_engine_settings` | Get or update scan engine settings for domains, subdomains, and IPs |
| `set_asset_criticality` | Set criticality for any supported asset type |
| `manage_asset_business_units` | Assign or unassign business units for any supported asset type |
| `manage_asset_custom_property` | List, create, update, or delete custom properties on an asset |
| `manage_asset_notes` | List, create, update, or delete notes on an asset |
| `list_api_documentations` | List discovered API documentation assets |
| `get_api_documentation_details` | Full detail for a specific API documentation asset |
| `list_cloud_assets` | List discovered cloud assets (AWS, GCP, Azure, etc.) |
| `get_cloud_asset_details` | Full detail for a specific cloud asset |
| `list_package_managers` | List discovered package manager registry assets |
| `get_package_manager_details` | Full detail for a specific package manager asset |
| `get_asset_changelog` | Get change history for a specific asset |
| `get_asset_dns_records` | Get DNS records associated with a specific asset by name |
| `search_dns_records` | Search DNS records across discovered assets |

### Hunts (6 tools)

| Tool | Description |
|------|-------------|
| `list_recent_hunts` | List recent hunts with finding and affected-asset counts |
| `get_hunt_details` | Full hunt detail — description, hypothesis, references |
| `list_findings_by_hunt` | List findings discovered by a specific hunt |
| `list_assets_by_hunt` | List affected assets watchTowr linked to a specific hunt |
| `search_hunts` | Search hunts by keyword, status, type, priority, date |
| `get_hunt_impact_summary` | Combined summary: detail, severity breakdown, affected assets |

### Threat Intelligence (7 tools)

| Tool | Description |
|------|-------------|
| `list_suspicious_domains` | List domains flagged for typosquatting or brand impersonation |
| `get_suspicious_domain_details` | Full detail including WHOIS data |
| `list_points_of_interest` | List leaked credentials, exposed configs, interesting endpoints |
| `list_certificates` | List SSL/TLS certificates with subject, issuer, and expiry |
| `get_certificate_details` | Full certificate detail including SANs and key info |
| `get_expiring_certificates` | List certificates expiring within N days |
| `search_pending_domains` | Search pending domains awaiting verification or discovery processing |

### Intelligence (11 tools)

| Tool | Description |
|------|-------------|
| `list_vulnerability_intelligence` | List vulnerability intelligence entries (CVEs) |
| `get_vulnerability_intelligence_details` | Get full details for a CVE/vulnerability |
| `list_adversary_intelligence` | List adversary/threat actor profiles |
| `get_adversary_intelligence_details` | Get full details for a threat actor |
| `list_compromised_endpoints` | List compromised endpoints from stealer logs |
| `get_compromised_endpoint_credentials` | List harvested credentials for an endpoint |
| `list_credential_attempt_logs` | List credential stuffing attempt logs |
| `list_finding_retest_history` | List retest history across all findings |
| `get_finding_retest_history_details` | Get retest history for a specific finding |
| `search_active_defense_library` | Search active defense library rules by name, capability, or technique |
| `search_capabilities` | Search hunts and TTP Library tactics by hunt title, CVE ID, or tactic name |

### Services (2 tools)

| Tool | Description |
|------|-------------|
| `list_services` | List exposed services with technology stack and country |
| `list_technology_statistics` | List technology statistics for discovered services, ordered by count |

### Organisation (5 tools)

| Tool | Description |
|------|-------------|
| `get_watchtowr_source_ips` | Get source IPs to allowlist for watchTowr scanning |
| `get_activity_logs` | Get recent platform activity logs |
| `search_activity_logs` | Search logs by type, user, keyword, and date range |
| `list_business_units` | List business units (useful for filtering other tools) |
| `get_business_unit_details` | Full detail for a specific business unit |

### Composite & Triage (13 tools)

| Tool | Description |
|------|-------------|
| `get_attack_surface_summary` | Asset counts by type and finding counts by severity |
| `get_new_assets_since` | All newly discovered assets across every type within N days |
| `get_attack_surface_delta` | Combined new assets + new findings within a time window |
| `get_business_unit_posture` | Full security posture for a BU: findings, assets, services, certs |
| `get_finding_with_asset_context` | Finding details enriched with the related asset's full details |
| `get_expiring_certificates_with_services` | Expiring certs cross-referenced with exposed services |
| `get_hunt_remediation_list` | Hunt findings expanded with details for remediation handoff |
| `get_critical_exposure_report` | Executive headlines: critical/high counts, CISA-KEV, expiring certs, top findings |
| `get_findings_by_asset` | Search findings associated with a specific asset |
| `get_stale_findings` | Findings open longer than N days |
| `get_unassigned_critical_findings` | Critical/high findings with no assignee |
| `get_asset_findings_count_by_type` | Unresolved findings heatmap by asset type |
| `get_shadow_it_candidates` | New assets not assigned to any business unit |

### Reporting & Compliance (12 tools)

| Tool | Description |
|------|-------------|
| `get_asset_inventory_by_business_unit` | Full asset inventory for a business unit |
| `get_out_of_scope_assets` | All assets marked as out of scope or excluded |
| `get_verified_vs_unverified_assets` | Asset verification status breakdown across all types |
| `get_finding_age_distribution` | Findings bucketed by age (0-7d, 7-30d, 30-90d, 90d+) and severity |
| `get_finding_status_timeline` | Opened vs remediated findings per week (remediations placed by last update) |
| `get_open_ports_summary` | Most common open ports with service counts |
| `get_assets_without_findings` | Asset types with assets but zero findings — coverage gaps |
| `get_certificate_health_report` | Certificates grouped by health: expired, expiring, valid |
| `get_executive_risk_scorecard` | Single-call executive dashboard: assets, findings, KEV, cert health |
| `get_week_over_week_delta` | Weekly trend report: new assets and findings per week |
| `get_top_findings_by_occurrence` | Most frequently recurring finding titles — systemic issues |
| `get_security_posture` | Security posture dashboard summary with executive risk metrics |

### Incident Response (5 tools)

| Tool | Description |
|------|-------------|
| `search_assets_by_country` | Find all services in a specific country |
| `get_internet_facing_services_summary` | Exposed services grouped by type with counts |
| `get_assets_by_technology` | Find all services running a specific technology |
| `get_cisa_kev_remediation_status` | CISA-KEV findings grouped by remediation status |
| `find_related_assets` | Blast radius mapping: subdomains, ports, services for an asset |

### Workflow & Automation (6 tools)

| Tool | Description |
|------|-------------|
| `get_recent_remediations` | Remediated findings last updated within the last N days (no remediation-date filter) |
| `get_daily_digest` | 24-hour digest: new assets, new findings, activity log |
| `bulk_retest_findings` | Trigger retests for multiple findings at once (max 25 IDs per call) |
| `bulk_update_finding_status` | Update the status of multiple findings at once (max 25 IDs per call) |
| `get_actionable_findings_queue` | Prioritized queue of open findings by severity and age |
| `get_findings_needing_assignment` | Unassigned open findings grouped by severity — triage inbox |

## Example Prompts

```
"Give me an attack surface summary"
"Show all critical findings"
"What new assets were discovered this week?"
"List certificates expiring in the next 30 days"
"Show me suspicious domains flagged for typosquatting"
"Get the details for finding 1234 and trigger a retest"
"List all findings for business unit 5"
"What hunts have been completed recently?"
"Give me the executive risk scorecard"
"Show me stale findings older than 30 days"
"What critical findings are unassigned?"
"Run a daily digest"
"Bulk retest findings 101,102,103"
"Show me all assets in country CN"
"What services are running Apache?"
"Give me the CISA-KEV remediation status"
"Compare week-over-week changes for the last 4 weeks"
```

## Troubleshooting

### HTTP 401: IP address not on an allowlist

The watchTowr Platform can limit API access to listed IP addresses or ranges, in two places. A request has to pass both:

- **Client API allowlist**: the allowlist on the Client API page (Integrations → Client API). It applies to API calls only.
- **Dashboard IP allowlist**: the Dashboard IP Allowlist page (Configure on the Dashboard IP Allowlist card of the Users page). It applies to the portal and to API calls.

A request from an address that is not listed gets `HTTP 401`, and the tool error names the list to update.

Add the public IP address of the **machine running the MCP server**, since that machine sends every request to the Platform:

- **stdio**: the machine where your MCP client starts the server. With Docker, that is the Docker host.
- **streamable-http**: the machine running the HTTP service, not the machines of the MCP clients that connect to it. The Platform sees only that machine's address, so every client that can reach the service passes the lists. Limit network access to the service to the callers you would add to the lists, as [HTTP — standalone service](#http--standalone-service) describes.

Behind NAT, a VPN or a proxy, the Platform sees the address traffic leaves from, so add that address. To find it, open a "what is my IP" service from the machine running the MCP server, or ask whoever runs its network.

This is not always the address the portal shows. "You are currently logged in from …" on the Dashboard IP Allowlist page is the address of your browser, and it only matches when your browser and the MCP server reach the internet through the same address.

## Development

### Project Structure

```
watchtowr-mcp/
├── watchtowr_mcp_server/
│   ├── __init__.py
│   ├── mcp.py                 # Entry point
│   ├── client.py              # API client and shared helpers
│   ├── middleware.py          # Sets the tool and MCP client request headers
│   ├── http_security.py       # streamable-http Host/Origin checks + bearer auth
│   └── tools/
│       ├── __init__.py        # Tool registration
│       ├── findings.py        # Finding tools
│       ├── assets.py          # Asset tools
│       ├── hunts.py           # Hunt tools
│       ├── threat_intel.py    # Suspicious domains, POI, certificates
│       ├── services.py        # Service listing tools
│       ├── organization.py    # Business units, activity logs, source IPs
│       ├── composite.py       # Cross-cutting intelligence, triage, and posture tools
│       ├── reporting.py       # Compliance, audit, executive reporting tools
│       ├── incident.py        # Incident response and threat hunting tools
│       └── workflow.py        # Bulk operations, queues, and automation tools
├── pyproject.toml
├── Dockerfile
└── README.md
```

### Tests

A two-layer test suite lives under `test/` — see `test/README.md` for details.

- **Unit tests** (offline, no credentials): verify every SDK method the server imports actually exists, that `README.md` stays in sync with the `@mcp.tool()` registry, and that `sdk_compat` patches apply cleanly.
- **Integration tests** (live tenant): one test per tool across all 116 tools. Auto-skipped when `WATCHTOWR_API_KEY` / `WATCHTOWR_PLATFORM_HOST` are absent. Mutating tools are gated behind a separate `--run-writes` flag.

```bash
# Offline checks
uv run pytest test/unit

# Full read-only sweep against a tenant
uv run --env-file .env pytest test/integration -m live

# Include status flips, retests, seed asset submission
uv run --env-file .env pytest test/integration -m live --run-writes
```

## Support

- **API Reference**: [watchTowr Platform API Documentation](https://apidocs.watchtowr.io)
- **Technical Support**: Contact the watchTowr support team

---

*Requires a valid watchTowr Platform subscription. For more information, visit [watchtowr.com](https://watchtowr.com).*
