# Vibe Hunter - Enterprise Internal Hunting MCP Server

## Project Overview
- **Name**: Vibe Hunter - Enterprise Internal Hunting MCP
- **Goal**: Multi-framework security investigation engine that orchestrates across multiple data sources, performs cross-source correlation, risk assessment, and kill chain analysis using 6 security frameworks
- **Status**: Active Development (v3.1)

## URLs
- **Dashboard**: http://localhost:3000
- **Health**: http://localhost:3000/api/health

## Features (Completed)

### Core Investigation Engine
- **hunt_plan** - NL query to deterministic investigation plan (intent parse, entity extraction, source selection, step generation)
- **hunt_execute** - Orchestrated execution across Falcon, Charlotte AI, Palo Alto, Okta, KQL, Databricks, NGSIEM, REST APIs with auto kill chain analysis
- **hunt_explain** - Full explainable narrative with reasoning steps, evidence chain, data gaps, recommendations
- **mcp_discover** - Dynamic source discovery with health monitoring, circuit breakers, capability matrix
- **source_select** - Intelligent source selection by entity type, latency, health
- **entity_context** - Cross-source entity enrichment
- **ngsiem_hunt** - CQL query builder for Falcon NGSIEM third-party log search

### CrowdStrike Charlotte AI Integration (NEW v3.1)
Charlotte AI is CrowdStrike's generative AI-powered SOC analyst, modeled as a separate logical source due to distinct latency/cost characteristics (LLM inference) and independently controllable cost governance.

#### Charlotte AI Operations (7)
| Operation | Description | Use Case |
|-----------|-------------|----------|
| `triage_alert` | AI-powered alert triage with contextual analysis | Alert triage, threat hunt |
| `investigate_summary` | NL investigation summary from collected evidence | Incident investigation, threat hunt |
| `threat_assess` | Threat actor TTP analysis and campaign attribution | Attack chain, IOC sweep |
| `remediation_guide` | Context-aware step-by-step remediation guidance | Incident response |
| `identity_risk_assess` | Identity compromise likelihood assessment | Entity enrichment, blast radius |
| `exposure_analysis` | External exposure and attack surface assessment | Blast radius, baseline comparison |
| `ask_charlotte` | Freeform AI-powered security Q&A | General investigation |

#### Charlotte AI Characteristics
- **Transport**: stdio://falcon-mcp (same MCP server, AI layer on top)
- **Auth**: OAuth2 (FALCON_CLIENT_ID/SECRET)
- **Rate Limit**: 30 req/min (lower than raw FQL due to LLM cost)
- **Timeout**: 60000ms (higher latency for AI inference)
- **Cost**: $0.008/call + $0.003/1k tokens, 2000 free calls/month
- **Cache TTL**: 600s (longer caching for AI-generated responses)

### Palo Alto Networks Integration (NEW v3.1)
Dual-mode connector supporting both Cortex XSIAM MCP Server and PAN-OS REST API for comprehensive network security coverage.

#### Cortex XSIAM MCP Operations (9)
| Operation | Description | Data Source |
|-----------|-------------|-------------|
| `get_cases` | Retrieve/filter XSIAM cases | Cortex XDL |
| `update_case` | Update case status/assignment | Cortex XDL |
| `get_incidents` | Get XSIAM incidents with details | Cortex XDL |
| `execute_xql` | Run XQL queries on Extended Data Lake | Cortex XDL |
| `get_assets` | Query XSIAM asset inventory | Cortex XDL |
| `get_endpoints` | Get endpoint details and security posture | Cortex XDL |
| `get_alerts` | Retrieve XSIAM alerts | Cortex XDL |
| `get_compliance` | Check compliance posture of assets | Cortex XDL |
| `sweep_indicators` | Sweep IOCs across Extended Data Lake | Cortex XDL |

#### PAN-OS REST API Operations (6)
| Operation | Description | Data Source |
|-----------|-------------|-------------|
| `search_firewall_rules` | Search security policies by name/zone | PAN-OS API |
| `get_threat_logs` | IPS/AV/anti-spyware threat logs | PAN-OS API |
| `get_traffic_logs` | Network traffic logs with session info | PAN-OS API |
| `get_url_logs` | URL filtering/categorization logs | PAN-OS API |
| `wildfire_verdict` | WildFire malware analysis verdicts | PAN-OS API |
| `get_globalprotect_sessions` | VPN session data for remote users | PAN-OS API |

#### Palo Alto Characteristics
- **Cortex Transport**: stdio://cortex-mcp-server
- **PAN-OS API**: https://api-{fqdn}.xdr.us.paloaltonetworks.com
- **Auth**: API Key (PAN_API_KEY) + Cortex Advanced Security Key (CORTEX_API_KEY + CORTEX_KEY_ID)
- **Rate Limit**: 60 req/min
- **Cost**: $0.002/call, 15000 free calls/month
- **Cache TTL**: 120s

### Falcon NGSIEM Integration
The MCP integrates with CrowdStrike Falcon Next-Gen SIEM (LogScale) to search third-party logs ingested into NGSIEM. This is critical because many organizations ingest all their third-party security data into Falcon NGSIEM.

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
1. **Investigation Planner** generates NGSIEM, Charlotte AI, and Palo Alto steps alongside Falcon FQL, Okta, KQL, and Databricks steps for all 8 investigation types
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

### Detection Engineering Module (NEW v3.0)
Full detection rule lifecycle management with auto-generation capabilities.

#### Detection Engineering Engine
- **Rule Creation**: Create detection rules from MITRE ATT&CK technique IDs with auto-generated CQL/KQL queries
- **Tactic Bulk Generation**: Generate all detection rules for an entire tactic (8 tactics supported)
- **Rule Lifecycle State Machine**: `draft → testing → validated → deployed → tuning → deprecated/disabled`
- **Validation Framework**: Syntax checks, required field verification, severity appropriateness, confidence scoring
- **Testing Framework**: Define test cases (TP/TN/edge cases), simulate rule execution, pass/fail reporting
- **Deployment Readiness Check**: Blockers analysis, recommendations before production deployment
- **Supported Languages**: CQL, KQL, Sigma, Splunk SPL, EQL, YARA, custom
- **Auto-Generated CQL Queries**: Tactic-specific templates for credential_access, lateral_movement, execution, defense_evasion, exfiltration, impact, persistence, privilege_escalation

#### Detection Tuning Engine
- **False Positive Analysis**: Categorize FPs, identify patterns (time-based, source-based), generate tuning recommendations
- **Exclusion Management**: Scoped exclusions (global, per_host, per_user, per_source, time_based) with TTL auto-expiration
- **Tuning History & Rollback**: Full version history of tuning actions with one-click rollback
- **Severity Adjustment Recommendations**: Auto-suggest severity changes based on FP/TP rates
- **Threshold Adjustment**: Recommend threshold changes based on detection patterns
- **Expired Exclusion Cleanup**: Automatic and manual cleanup of time-boxed exclusions

#### Detection Recommendation Engine
- **MITRE ATT&CK Coverage Assessment**: Assess coverage across all 46+ techniques in the framework registry
- **Coverage Gap Analysis**: Identify uncovered techniques ranked by threat relevance and actor usage
- **Priority Scoring**: Weighted scoring based on threat actors, recent incidents, data source availability
- **Detection Suggestions**: Auto-generated detection approaches with CQL/KQL query templates per gap
- **Tactic Drill-Down**: View recommendations filtered by specific MITRE tactic
- **Cross-Framework Mapping**: Gaps include D3FEND defensive countermeasures, CAPEC patterns, NIST CSF functions
- **Maturity Scoring**: Detection maturity levels (initial → managed → defined → measured → optimizing)

### Cost/Token Governance Layer (NEW v3.0)
Enterprise cost management for multi-source security operations.

- **Usage Tracking**: Per-source, per-operation, per-user, per-investigation token/API call/cost tracking
- **Budget Management**: Create budgets with soft (warn) or hard (block) enforcement, daily/weekly/monthly periods
- **Default Source Cost Configs**: Pre-configured pricing for falcon-mcp, okta-mcp, azure-kql-mcp, ngsiem-connector, databricks-mcp, rest-api-generic, charlotte-ai, paloalto-cortex
- **Anomaly Detection**: Daily cost spikes (2+ std deviations), excessive retry detection, per-source anomalies
- **Optimization Suggestions**: Caching recommendations, deduplication opportunities, source switching, rate limiting
- **Cost Reporting**: 30-day trend reports with daily breakdown, by-source/by-user/by-operation views
- **Cache Hit Rate Tracking**: Monitor and optimize caching effectiveness

### Interactive Dashboard (11 Tabs)
1. **Hunt** - NL investigation query with Plan/Execute/Explain pipeline
2. **Kill Chain** - Multi-framework kill chain overlay with toggleable framework layers
3. **ATT&CK Matrix** - Navigator-style interactive matrix (color by severity/defense/AI/platform)
4. **ATLAS Matrix** - AI/ML adversarial threat landscape visualization
5. **Technique Explorer** - Search & browse techniques with cross-framework drill-down modal
6. **Sources** - Real-time connector health, capabilities, and metrics
7. **Tool Schema** - MCP tool interface definitions (JSON Schema)
8. **Architecture** - System architecture diagram and design principles
9. **Detection Eng** - Rule Engineering (create/validate/test/deploy), Tuning (FP analysis/exclusions/rollback), Recommendations (coverage gaps/suggestions)
10. **Governance** - Cost/Token dashboard with stats, reports, budgets, source cost configs, anomalies, optimization suggestions
11. **Audit** - Immutable audit trail of all tool invocations

### Investigation Pipeline
- NL intent parsing with entity extraction (IP, hostname, email, username, hash, MITRE technique, CVE, domain)
- 8 investigation types: alert triage, threat hunt, incident investigation, entity enrichment, attack chain analysis, blast radius, baseline comparison, IOC sweep
- **NGSIEM, Charlotte AI, and Palo Alto steps auto-generated for all 8 investigation types**
- Parallel execution groups with dependency DAG
- Cross-source entity correlation (dedup, fingerprint, link by hostname/FQDN/IP/UPN)
- Temporal chain analysis with 1-hour sliding windows
- Anomaly detection (geographic, temporal velocity, behavioral)
- 7-factor weighted risk scoring
- Blast radius estimation (isolated → organization-wide)

### Data Connectors (8 Sources)
- **CrowdStrike Falcon MCP** (FQL) - Host detections, identity enrichment, threat intel
- **CrowdStrike Charlotte AI** (LLM) - AI-powered triage, investigation summaries, threat assessment, remediation, identity risk, exposure analysis
- **Palo Alto Networks** (Cortex XSIAM + PAN-OS) - Cases, incidents, XQL, assets, alerts, compliance, firewall rules, threat/traffic/URL logs, WildFire, GlobalProtect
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
| **Detection Engineering** | | |
| POST | `/api/detection/rules` | Create detection rule |
| POST | `/api/detection/rules/from-technique` | Auto-generate rule from MITRE technique ID |
| GET | `/api/detection/rules` | List all detection rules |
| GET | `/api/detection/rules/:ruleId` | Get rule detail |
| POST | `/api/detection/rules/:ruleId/status` | Update rule status (lifecycle transition) |
| POST | `/api/detection/rules/:ruleId/validate` | Validate rule (syntax, fields, severity) |
| POST | `/api/detection/rules/:ruleId/deploy-check` | Check deployment readiness |
| POST | `/api/detection/rules/:ruleId/tests` | Add test case to rule |
| POST | `/api/detection/rules/:ruleId/run-tests` | Execute all test cases |
| POST | `/api/detection/generate-tactic` | Generate all rules for a tactic |
| GET | `/api/detection/engineering/stats` | Engineering module statistics |
| **Detection Tuning** | | |
| POST | `/api/detection/tuning/analyze` | Analyze false positives for a rule |
| POST | `/api/detection/tuning/apply` | Apply tuning action |
| POST | `/api/detection/tuning/rollback` | Rollback last tuning action |
| GET | `/api/detection/tuning/report/:ruleId` | Get tuning report for a rule |
| POST | `/api/detection/tuning/exclusion` | Add scoped exclusion |
| GET | `/api/detection/tuning/expired-exclusions` | List expired exclusions |
| POST | `/api/detection/tuning/clean-expired` | Clean up expired exclusions |
| GET | `/api/detection/tuning/stats` | Tuning module statistics |
| POST | `/api/detection/tuning/severity-check/:ruleId` | Check severity adjustment recommendation |
| **Detection Recommendations** | | |
| GET | `/api/detection/recommendations/coverage` | Full ATT&CK coverage report |
| GET | `/api/detection/recommendations/gaps?limit=N` | Top priority coverage gaps |
| GET | `/api/detection/recommendations/tactic/:tactic` | Recommendations for specific tactic |
| GET | `/api/detection/recommendations/stats` | Recommendation module statistics |
| **Cost Governance** | | |
| GET | `/api/governance/stats` | Governance overview (costs, budgets, cache rates) |
| GET | `/api/governance/report` | Full 30-day cost report with trends |
| POST | `/api/governance/budgets` | Create budget (soft/hard enforcement) |
| GET | `/api/governance/budgets` | List all budgets with utilization |
| GET | `/api/governance/usage` | Raw usage records |
| GET | `/api/governance/source-costs` | Source cost configurations |
| POST | `/api/governance/source-costs` | Update source cost config |
| POST | `/api/governance/check-budget` | Check if request is within budget |

## Architecture

```
NL Query → Intent Parse → Plan → Parallel Exec → Correlate
         → Risk Score → Kill Chain Analysis → Explain → Report

6 Frameworks: ATT&CK + ATLAS + D3FEND + Kill Chain + CAPEC + NIST CSF
8 Connectors: Falcon FQL + Charlotte AI + Palo Alto (Cortex+PAN-OS) + NGSIEM + Okta + KQL + Databricks + REST APIs
3 Engines: Correlation + Risk + Explanation
3 Detection Engines: Engineering + Tuning + Recommendation
1 Kill Chain Engine with multi-framework overlay
1 CQL Query Builder for NGSIEM translation
1 Cost/Token Governance Layer

Data Flow:
  ┌──────────────┐  ┌──────────────────┐  ┌──────────────┐  ┌──────────────────┐
  │ Falcon MCP   │  │ Charlotte AI     │  │ Falcon NGSIEM│  │ Palo Alto        │
  │ (FQL API)    │  │ (LLM Analyst)    │  │ (CQL/LogScale│  │ (Cortex+PAN-OS)  │
  └──────┬───────┘  └────────┬─────────┘  └──────┬───────┘  └────────┬─────────┘
         │                   │                    │                   │
         └────────┬──────────┴────────────┬───────┴───────────┬───────┘
                  │                       │                   │
            ┌─────▼─────┐          ┌──────▼──────┐     ┌──────▼──────┐
            │ Okta MCP  │          │ KQL MCP     │     │ Databricks  │
            │ (Identity)│          │ (Sentinel)  │     │ MCP         │
            └─────┬─────┘          └──────┬──────┘     └──────┬──────┘
                  │                       │                   │
                  └───────────────┬───────┴───────────────────┘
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
# Falcon (CrowdStrike) — for FQL API, NGSIEM, and Charlotte AI
FALCON_CLIENT_ID=your-crowdstrike-client-id
FALCON_CLIENT_SECRET=your-crowdstrike-client-secret
FALCON_BASE_URL=https://api.us-2.crowdstrike.com  # US-1, US-2, EU-1

# Palo Alto Networks
PAN_API_KEY=your-pan-os-api-key
PAN_FIREWALL_URL=https://firewall.company.com
CORTEX_API_KEY=your-cortex-xsiam-api-key
CORTEX_KEY_ID=your-cortex-key-id
CORTEX_FQDN=your-tenant.xdr.us.paloaltonetworks.com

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
| Cortex XSIAM MCP | `npx @paloaltonetworks/cortex-xsiam-mcp-server` | Requires CORTEX_API_KEY, CORTEX_KEY_ID, CORTEX_FQDN |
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

### Available MCP Tools (14 tools)
1. `hunt_plan` — NL query → investigation plan
2. `hunt_execute` — Execute plan across all connectors
3. `hunt_explain` — Generate explainable narrative
4. `killchain_analyze` — Multi-framework kill chain analysis
5. `atlas_investigate` — AI/ML threat investigation (MITRE ATLAS)
6. `technique_lookup` — Cross-framework technique mapping
7. `mcp_discover` — Source discovery and health
8. `ngsiem_hunt` — Direct NGSIEM CQL query builder
9. `detection_engineering` — Rule lifecycle: create_from_technique, validate, run_tests, list, stats, generate_tactic
10. `detection_tuning` — FP management: analyze_fps, apply, rollback, report, stats, severity_check
11. `detection_recommendations` — Coverage analysis: coverage_report, top_gaps, tactic_recommendations, stats
12. `cost_governance` — Cost management: stats, report, budgets, check_budget, usage
13. `charlotte_ai` — CrowdStrike Charlotte AI: triage_alert, investigate_summary, threat_assess, remediation_guide, identity_risk_assess, exposure_analysis, ask_charlotte
14. `paloalto_cortex` — Palo Alto Networks: get_cases, update_case, get_incidents, execute_xql, get_assets, get_endpoints, get_alerts, get_compliance, sweep_indicators, search_firewall_rules, get_threat_logs, get_traffic_logs, get_url_logs, wildfire_verdict, get_globalprotect_sessions

## Pending / Not Yet Started
- Production MCP-to-MCP stdio integration (stub connectors → real calls)
- Databricks connector full implementation (stub ready)
- Charlotte AI AgentWorks integration (agentic workflows)
- Palo Alto Cortex XSOAR playbook integration
- Separate reasoning layer for converting NL to deterministic investigation plans
- Cross-source entity reconciliation rules
- SOC-ready hardening (rate limiting, auth)
- Integration and unit tests
- Deployment automation (Cloudflare Pages)
- Documentation site
- Persistent storage for detection rules (currently in-memory)
- Detection rule import/export (Sigma, YARA)
- Cost governance alerting (email/webhook on budget thresholds)
- Detection rule sharing/marketplace
- Historical cost trend analysis and forecasting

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
2026-05-12
