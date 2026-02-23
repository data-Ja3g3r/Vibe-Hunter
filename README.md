# Vibe Hunter - Enterprise Internal Hunting MCP Server

## Project Overview
- **Name**: Vibe Hunter - Enterprise Internal Hunting MCP
- **Goal**: Multi-framework security investigation engine that orchestrates across multiple data sources, performs cross-source correlation, risk assessment, and kill chain analysis using 6 security frameworks
- **Status**: Active Development (v2.1)

## URLs
- **Dashboard**: http://localhost:3000
- **Health**: http://localhost:3000/api/health

## Features (Completed)

### Core Investigation Engine
- **hunt_plan** - NL query to deterministic investigation plan (intent parse, entity extraction, source selection, step generation)
- **hunt_execute** - Orchestrated execution across Falcon, Okta, KQL, Databricks, NGSIEM, REST APIs with auto kill chain analysis
- **hunt_explain** - Full explainable narrative with reasoning steps, evidence chain, data gaps, recommendations
- **mcp_discover** - Dynamic source discovery with health monitoring, circuit breakers, capability matrix
- **source_select** - Intelligent source selection by entity type, latency, health
- **entity_context** - Cross-source entity enrichment
- **ngsiem_hunt** - CQL query builder for Falcon NGSIEM third-party log search

### Falcon NGSIEM Integration (NEW)
The MCP now integrates with CrowdStrike Falcon Next-Gen SIEM (LogScale) to search third-party logs ingested into NGSIEM. This is critical because many organizations ingest all their third-party security data into Falcon NGSIEM.

#### Third-Party Log Sources Searchable via NGSIEM
- **Firewall**: Palo Alto Networks, Fortinet FortiGate, Checkpoint
- **DNS**: Infoblox, Cisco Umbrella, AWS Route53
- **Proxy/WAF**: Zscaler, Cloudflare, Akamai
- **Cloud Audit**: AWS CloudTrail, Azure Activity Log, GCP Audit Logs
- **Identity**: Okta System Log, Microsoft Entra ID, PingIdentity
- **Network Flow**: VPC Flow Logs, NetFlow
- **Custom Applications**: Any logs ingested into LogScale

#### NGSIEM Operations
| Operation | Description | CQL Focus |
|-----------|-------------|-----------|
| `ngsiem_ioc_sweep` | Sweep IPs/domains/hashes across ALL logs | Multi-repo IOC search |
| `ngsiem_auth_anomalies` | Failed logins, impossible travel, brute force | Identity event correlation |
| `ngsiem_lateral_movement` | RDP/SMB/WinRM/SSH/PsExec detection | Network + endpoint telemetry |
| `ngsiem_data_exfil` | Large outbound transfers, DNS tunneling | Firewall + DNS logs |
| `ngsiem_dns_hunt` | DGA detection, domain resolution | DNS-specific logs |
| `ngsiem_cloud_audit` | AWS/Azure/GCP privilege changes | Cloud audit trail |
| `ngsiem_firewall` | Blocked connections, C2 port activity | Firewall/proxy logs |
| `ngsiem_process_hunt` | LOLBins, encoded commands | Endpoint telemetry |
| `ngsiem_threat_intel` | IOC correlation with threat levels | Cross-source threat analysis |
| `ngsiem_full_hunt` | All of the above in parallel | Comprehensive hunt |

#### How It Works
1. **Investigation Planner** generates NGSIEM steps alongside Falcon FQL, Okta, KQL, and Databricks steps for all 8 investigation types
2. **CQL Query Builder** translates investigation parameters into CrowdStrike Query Language (CQL) queries
3. **In production**: Each CQL query is sent to `falcon-mcp`'s `search_ngsiem` tool via MCP protocol
4. **NGSIEMConnector** normalizes results into canonical SecurityEntity format
5. **CorrelationEngine** correlates NGSIEM data with data from all other connectors

#### Query Language Distinction
| Language | Syntax | Used By |
|----------|--------|---------|
| **FQL** (Falcon Query Language) | `device.hostname:'SRV-01'+severity:>=5` | Falcon detection/host APIs (via `falcon-mcp`) |
| **CQL** (CrowdStrike Query Language) | `ComputerName="SRV-01" \| severity > 5` | NGSIEM LogScale search (via `falcon-mcp search_ngsiem`) |
| **KQL** (Kusto Query Language) | `SecurityEvent \| where Computer == "SRV-01"` | Azure Sentinel / ADX (via `kql-mcp`) |

### Multi-Framework Kill Chain Analysis (6 Frameworks)
1. **MITRE ATT&CK v15.1** - 45+ enterprise techniques with cross-framework mappings
2. **MITRE ATLAS v4.5** - 16 AI/ML adversarial techniques (LLM prompt injection, data poisoning, model theft)
3. **MITRE D3FEND v1.0** - 32 defensive countermeasure techniques with gap analysis
4. **Lockheed Martin Cyber Kill Chain** - 7-phase intrusion model with overlay visualization
5. **CAPEC v3.9** - 25 common attack patterns with mitigation mapping
6. **NIST CSF v2.0** - 5 cybersecurity functions (Identify/Protect/Detect/Respond/Recover)

### Kill Chain Engine Capabilities
- Kill chain overlay visualization (observed techniques on 7 phases)
- Defensive gap analysis (ATT&CK → D3FEND coverage mapping)
- AI threat surface assessment (ATLAS integration)
- NIST CSF compliance mapping
- CAPEC attack pattern attribution with complexity scoring
- Attack progression scoring (velocity, furthest phase, predicted next stages)
- Prioritized countermeasure recommendations from all 6 frameworks
- Risk amplifier calculation based on chain progression

### Interactive Dashboard (8 Tabs)
1. **Hunt** - NL investigation query with Plan/Execute/Explain pipeline
2. **Kill Chain** - Multi-framework kill chain overlay with toggleable framework layers
3. **ATT&CK Matrix** - Navigator-style interactive matrix (color by severity/defense/AI/platform)
4. **Technique Explorer** - Search & browse techniques with cross-framework drill-down modal
5. **Sources** - Real-time connector health, capabilities, and metrics
6. **Tool Schema** - MCP tool interface definitions (JSON Schema)
7. **Architecture** - System architecture diagram and design principles
8. **Audit** - Immutable audit trail of all tool invocations

### Investigation Pipeline
- NL intent parsing with entity extraction (IP, hostname, email, username, hash, MITRE technique, CVE, domain)
- 8 investigation types: alert triage, threat hunt, incident investigation, entity enrichment, attack chain analysis, blast radius, baseline comparison, IOC sweep
- **NGSIEM steps auto-generated for all 8 investigation types**
- Parallel execution groups with dependency DAG
- Cross-source entity correlation (dedup, fingerprint, link by hostname/FQDN/IP/UPN)
- Temporal chain analysis with 1-hour sliding windows
- Anomaly detection (geographic, temporal velocity, behavioral)
- 7-factor weighted risk scoring
- Blast radius estimation (isolated → organization-wide)

### Data Connectors (6 Sources)
- **CrowdStrike Falcon MCP** (FQL) - Host detections, identity enrichment, threat intel
- **CrowdStrike Falcon NGSIEM** (CQL) - Third-party log search across firewall, DNS, proxy, cloud, identity, network
- **Okta MCP** - Identity sessions, authentication logs, MFA status
- **Azure KQL MCP** - KQL query execution, schema discovery
- **Databricks MCP** - SQL analytics, data lake queries
- **REST API (Threat Intel)** - IOC lookup, bulk sweep

### Canonical Entity Model (7 Types)
- HostEntity, IdentityEntity, DetectionEntity, SessionEntity, NetworkIndicator, ApplicationEntity, DataAssetEntity

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | Health check with source status |
| POST | `/api/tools/hunt_plan` | Create investigation plan |
| POST | `/api/tools/hunt_execute` | Execute plan (includes kill chain) |
| POST | `/api/tools/hunt_explain` | Generate narrative explanation |
| GET | `/api/tools/mcp_discover` | Source discovery |
| POST | `/api/tools/source_select` | Intelligent source selection |
| POST | `/api/tools/entity_context` | Entity enrichment |
| GET | `/api/tools` | MCP tool schemas |
| GET | `/api/frameworks` | All framework metadata |
| POST | `/api/killchain/analyze` | Kill chain analysis (by execution, query, or techniques) |
| GET | `/api/frameworks/technique/:id` | Cross-framework technique mapping |
| GET | `/api/frameworks/tactic/:shortName` | Techniques by tactic |
| GET | `/api/frameworks/search` | Search/browse techniques (q, tactic, min_severity) |
| GET | `/api/frameworks/matrix` | ATT&CK matrix data (Navigator view) |
| POST | `/api/ngsiem/query` | Generate CQL queries for NGSIEM operations |
| GET | `/api/ngsiem/operations` | List available NGSIEM operations and searchable sources |
| GET | `/api/atlas/matrix` | Full ATLAS matrix |
| POST | `/api/atlas/investigate` | ATLAS AI/ML investigation |
| GET | `/api/atlas/case-studies` | ATLAS case studies |
| GET | `/api/atlas/technique/:id` | ATLAS technique detail |
| GET | `/api/audit` | Audit trail entries |

## Architecture

```
NL Query → Intent Parse → Plan → Parallel Exec → Correlate
         → Risk Score → Kill Chain Analysis → Explain → Report

6 Frameworks: ATT&CK + ATLAS + D3FEND + Kill Chain + CAPEC + NIST CSF
6 Connectors: Falcon FQL + Falcon NGSIEM + Okta + KQL + Databricks + REST APIs
3 Engines: Correlation + Risk + Explanation
1 Kill Chain Engine with multi-framework overlay
1 CQL Query Builder for NGSIEM translation

Data Flow:
  ┌──────────────┐    ┌──────────────────┐    ┌──────────────┐
  │ Falcon MCP   │    │ Falcon NGSIEM    │    │ Okta MCP     │
  │ (FQL API)    │    │ (CQL LogScale)   │    │ (REST/stdio) │
  └──────┬───────┘    └────────┬─────────┘    └──────┬───────┘
         │                     │                      │
         └──────────┬──────────┴──────────────┬───────┘
                    │                         │
              ┌─────▼─────┐            ┌──────▼──────┐
              │ KQL MCP   │            │ Databricks  │
              │ (Sentinel) │            │ MCP         │
              └─────┬─────┘            └──────┬──────┘
                    │                         │
                    └────────────┬─────────────┘
                                │
                    ┌───────────▼───────────┐
                    │  Enterprise Hunting   │
                    │  MCP Orchestrator     │
                    │  (Plan → Execute →    │
                    │   Correlate → Risk)   │
                    └───────────────────────┘
```

## Credential Setup

### Required Environment Variables
```bash
# Falcon (CrowdStrike) — for both FQL API and NGSIEM
FALCON_CLIENT_ID=your-crowdstrike-client-id
FALCON_CLIENT_SECRET=your-crowdstrike-client-secret
FALCON_BASE_URL=https://api.us-2.crowdstrike.com  # US-1, US-2, EU-1

# Okta
OKTA_ORG_URL=https://your-org.okta.com
OKTA_CLIENT_ID=your-okta-client-id
OKTA_PRIVATE_KEY=your-private-key-pem
OKTA_KEY_ID=your-key-id
OKTA_SCOPES=okta.users.read okta.logs.read

# Azure KQL (Sentinel)
AZURE_CLIENT_ID=your-azure-client-id
AZURE_CLIENT_SECRET=your-azure-client-secret
AZURE_TENANT_ID=your-azure-tenant-id

# Databricks
DATABRICKS_TOKEN=your-databricks-pat
DATABRICKS_WORKSPACE_URL=https://workspace.cloud.databricks.com

# Threat Intel (custom)
THREAT_INTEL_TOKEN=your-ti-api-token
```

### MCP Server Prerequisites
| Source | Install | Command |
|--------|---------|---------|
| Falcon MCP | `pip install falcon-mcp` or `uv tool install falcon-mcp` | `falcon-mcp --modules detections,incidents,hosts,intel,ngsiem` |
| Okta MCP | `git clone https://github.com/okta/okta-mcp-server && cd okta-mcp-server && uv sync` | `python -m okta_mcp_server` |
| KQL MCP | Built-in TypeScript connector | Uses Azure SDK |
| Databricks | Direct REST API calls | `https://workspace.cloud.databricks.com/api/2.0` |

## Tech Stack
- **Backend**: Hono + TypeScript (Cloudflare Workers compatible)
- **Frontend**: Vanilla JS + Tailwind CSS + FontAwesome + Axios
- **Dev**: Wrangler Pages Dev + PM2
- **Frameworks**: 6 security frameworks with cross-mapping registry

## MCP Server Usage

### stdio Transport (Claude Desktop, Cursor, etc.)
```json
{
  "mcpServers": {
    "enterprise-hunting": {
      "command": "npx",
      "args": ["tsx", "/path/to/webapp/src/mcp-server.ts"]
    }
  }
}
```

### Available MCP Tools (8 tools)
1. `hunt_plan` — NL query → investigation plan
2. `hunt_execute` — Execute plan across all connectors
3. `hunt_explain` — Generate explainable narrative
4. `killchain_analyze` — Multi-framework kill chain analysis
5. `atlas_investigate` — AI/ML threat investigation (MITRE ATLAS)
6. `technique_lookup` — Cross-framework technique mapping
7. `mcp_discover` — Source discovery and health
8. `ngsiem_hunt` — Direct NGSIEM CQL query builder

## Pending / Not Yet Started
- Production MCP-to-MCP stdio integration (stub connectors → real calls)
- Databricks connector full implementation (stub ready)
- Additional REST API connectors
- Separate reasoning layer for converting NL to deterministic investigation plans
- Cross-source entity reconciliation rules
- SOC-ready hardening (rate limiting, auth)
- Integration and unit tests
- Deployment automation (Cloudflare Pages)
- Documentation site

## Development

```bash
# Build
npm run build

# Start development server
pm2 start ecosystem.config.cjs

# Test
curl http://localhost:3000/api/health

# Test NGSIEM query generation
curl -s http://localhost:3000/api/ngsiem/query -X POST \
  -H 'Content-Type: application/json' \
  -d '{"operation":"ngsiem_lateral_movement","entities":[{"value":"10.0.1.50","type":"ip"}]}'

# List NGSIEM operations
curl http://localhost:3000/api/ngsiem/operations
```

## Last Updated
2026-02-23
