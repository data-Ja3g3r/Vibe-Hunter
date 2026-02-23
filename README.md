# Vibe Hunter - Enterprise Internal Hunting MCP Server

## Project Overview
- **Name**: Vibe Hunter - Enterprise Internal Hunting MCP
- **Goal**: Multi-framework security investigation engine that orchestrates across multiple data sources, performs cross-source correlation, risk assessment, and kill chain analysis using 6 security frameworks
- **Status**: Active Development (v2.0)

## URLs
- **Dashboard**: http://localhost:3000
- **Health**: http://localhost:3000/api/health

## Features (Completed)

### Core Investigation Engine
- **hunt_plan** - NL query to deterministic investigation plan (intent parse, entity extraction, source selection, step generation)
- **hunt_execute** - Orchestrated execution across Falcon, Okta, KQL, Databricks, REST APIs with auto kill chain analysis
- **hunt_explain** - Full explainable narrative with reasoning steps, evidence chain, data gaps, recommendations
- **mcp_discover** - Dynamic source discovery with health monitoring, circuit breakers, capability matrix
- **source_select** - Intelligent source selection by entity type, latency, health
- **entity_context** - Cross-source entity enrichment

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
- Parallel execution groups with dependency DAG
- Cross-source entity correlation (dedup, fingerprint, link by hostname/FQDN/IP/UPN)
- Temporal chain analysis with 1-hour sliding windows
- Anomaly detection (geographic, temporal velocity, behavioral)
- 7-factor weighted risk scoring
- Blast radius estimation (isolated → organization-wide)

### Data Connectors (5 Sources)
- **CrowdStrike Falcon MCP** - Host detections, identity enrichment, threat intel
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
| GET | `/api/audit` | Audit trail entries |

## Architecture

```
NL Query → Intent Parse → Plan → Parallel Exec → Correlate
         → Risk Score → Kill Chain Analysis → Explain → Report

6 Frameworks: ATT&CK + ATLAS + D3FEND + Kill Chain + CAPEC + NIST CSF
5 Connectors: Falcon + Okta + KQL + Databricks + REST APIs
3 Engines: Correlation + Risk + Explanation
1 Kill Chain Engine with multi-framework overlay
```

## Tech Stack
- **Backend**: Hono + TypeScript (Cloudflare Workers compatible)
- **Frontend**: Vanilla JS + Tailwind CSS + FontAwesome + Axios
- **Dev**: Wrangler Pages Dev + PM2
- **Frameworks**: 6 security frameworks with cross-mapping registry

## Pending / Not Yet Started
- Databricks connector full implementation (stub ready)
- Additional REST API connectors
- Separate reasoning layer for converting NL to deterministic investigation plans (hypothesis generation, attack-chain inference, temporal reasoning)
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
```

## Last Updated
2026-02-23
