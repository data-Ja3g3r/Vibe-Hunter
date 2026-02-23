# Enterprise Internal Hunting MCP Server

## Reference Architecture - Reasoning-First Security Investigation Engine

> **Live Dashboard**: [https://3000-istkkeqags5x82mm42cue-82b888ba.sandbox.novita.ai](https://3000-istkkeqags5x82mm42cue-82b888ba.sandbox.novita.ai)

## Project Overview

- **Name**: Enterprise Internal Hunting MCP
- **Goal**: Central reasoning, context, and orchestration layer for security investigations
- **Architecture**: Reasoning-first MCP that treats downstream MCPs and APIs as interchangeable data-plane connectors
- **Tech Stack**: Hono + TypeScript + Cloudflare Workers

This is NOT a data platform. It is the **intelligence layer** that:
- Plans investigations from natural language
- Selects data sources dynamically
- Correlates entities across vendors
- Performs temporal reasoning and anomaly detection
- Calculates risk and infers attack progression
- Generates explainable, auditable narratives

---

## System Architecture

```
+──────────────────────────────────────────────────────────────────+
|                ENTERPRISE INTERNAL HUNTING MCP                    |
|                (Reasoning & Orchestration Layer)                  |
+──────────────────────────────────────────────────────────────────+
|                                                                   |
|  +────────────────────────────────────────────────────────────+  |
|  |                   MCP TOOL INTERFACE                        |  |
|  |  hunt_plan | hunt_execute | hunt_explain                   |  |
|  |  mcp_discover | source_select | entity_context              |  |
|  +────────────────────────────────────────────────────────────+  |
|                            |                                      |
|  +───────────+  +──────────────+  +────────────────────────+    |
|  | INVESTIG. |  | ORCHESTRATION|  |  EXPLANATION ENGINE     |    |
|  | PLANNER   |  |   ENGINE     |  |                         |    |
|  | Intent    |  | Step exec    |  | Reasoning steps         |    |
|  | Entity    |  | Parallel     |  | Evidence provenance     |    |
|  | Classify  |  | Retry/fail   |  | Narrative generation    |    |
|  +───────────+  +──────────────+  +────────────────────────+    |
|                            |                                      |
|  +───────────+  +──────────────+  +────────────────────────+    |
|  | CORRELAT. |  | RISK ENGINE  |  |  SOURCE REGISTRY        |    |
|  | ENGINE    |  |              |  |                         |    |
|  | Dedup     |  | Signal fusion|  | Dynamic discovery       |    |
|  | Cross-src |  | MITRE map    |  | Health monitoring       |    |
|  | Temporal  |  | Attack stage |  | Circuit breakers        |    |
|  | Anomaly   |  | Blast radius |  | Selection scoring       |    |
|  +───────────+  +──────────────+  +────────────────────────+    |
|                            |                                      |
|  +────────────────────────────────────────────────────────────+  |
|  |              ENTITY NORMALIZATION LAYER                     |  |
|  |  Host | Identity | Detection | Session | Indicator | App   |  |
|  +────────────────────────────────────────────────────────────+  |
|                            |                                      |
|  +────────────────────────────────────────────────────────────+  |
|  |              CONNECTOR ABSTRACTION LAYER                    |  |
|  |  IConnector: execute() + normalize() + healthCheck()        |  |
|  +────────────────────────────────────────────────────────────+  |
|                            |                                      |
|  +────────────────────────────────────────────────────────────+  |
|  |                    AUDIT & GOVERNANCE                       |  |
|  |  Immutable audit trail | RBAC | Data lineage               |  |
|  +────────────────────────────────────────────────────────────+  |
+──────────────────────────────────────────────────────────────────+
                             |
      +──────────────────────+──────────────────────+
      |                      |                      |
+──────────+  +──────────+  +──────────+  +──────────+
| FALCON   |  | OKTA MCP |  | KQL MCP  |  | REST API |
| MCP      |  | (IdP)    |  | (SIEM)   |  | (custom) |
+──────────+  +──────────+  +──────────+  +──────────+
+──────────+  +──────────+  +──────────+
| DATABRICK|  | CLOUD    |  | EMAIL    |
| MCP      |  | MCP      |  | MCP      |
+──────────+  +──────────+  +──────────+
```

---

## Layer Separation

### Layer 1: MCP Tool Interface
The external-facing API. 6 tools that LLM clients call:

| Tool | Purpose | Input | Output |
|------|---------|-------|--------|
| `hunt_plan` | Convert NL question to investigation plan | `{ query: string }` | Plan with steps, deps, sources |
| `hunt_execute` | Execute plan across all sources | `{ plan_id \| query }` | Correlated results + risk |
| `hunt_explain` | Generate explainable narrative | `{ execution_id \| query }` | Full evidence chain |
| `mcp_discover` | List all registered connectors | `{}` | Source catalog + health |
| `source_select` | Select best sources for intent | `{ entity_types[] }` | Ranked source selection |
| `entity_context` | Enrich any security entity | `{ type, value }` | Multi-source entity context |

### Layer 2: Investigation Planner
Converts intent to deterministic plans. AI-assisted for:
- Entity extraction (IP, hostname, hash, MITRE technique, email)
- Investigation type classification (8 types)
- Urgency assessment
- Scope determination

### Layer 3: Orchestration Engine
Executes plans with:
- Parallel step execution (dependency DAG)
- Per-source timeouts and retries
- Circuit breaker failure handling
- Fallback step support

### Layer 4: Correlation Engine
Cross-source intelligence:
- Entity deduplication and merging
- Cross-source link detection (same host/identity across vendors)
- Temporal chain analysis (sliding window pattern detection)
- Anomaly detection (geographic, behavioral, volumetric)

### Layer 5: Risk Engine
Signal fusion:
- Detection severity scoring
- MITRE ATT&CK stage inference (50+ technique mappings)
- Asset criticality weighting
- User privilege assessment
- Attack progression scoring
- Blast radius calculation
- Recommended action generation

### Layer 6: Explanation Engine
Mandatory explainability:
- Reasoning step trace
- Evidence provenance (which source, which query)
- Data gap identification
- Confidence scoring with justification
- Narrative generation (summary + detailed)

### Layer 7: Audit & Governance
Every action logged:
- Immutable audit trail
- Parameter sanitization (redacts tokens)
- RBAC model (defined, ready for implementation)
- Data classification tracking

---

## Entity Normalization Model

7 canonical entity types that ALL vendor data normalizes into:

| Entity | Key Fields | Falcon Source | Okta Source | KQL Source |
|--------|-----------|---------------|-------------|------------|
| **Host** | hostname, ip, agent_id, os_type | device_id, hostname, platform | - | Computer, IPAddress |
| **Identity** | username, email, upn, account_type | - | profile.login, status | UserPrincipalName |
| **Detection** | title, severity, tactic, technique | detect_name, max_severity | - | AlertName, Severity |
| **Session** | identity_id, source_ip, status, type | - | outcome.result, client.ip | ResultType, IPAddress |
| **Network Indicator** | type, value, reputation | - | - | SourceIP, DestinationIP |
| **Application** | name, category, risk_level | - | target.displayName | AppDisplayName |
| **Data Asset** | name, classification, location | - | - | (Databricks) |

Each entity carries:
- `source`: Which connector provided it
- `raw_ids`: Vendor-specific IDs for traceability
- Timestamps with observed/ingested/source_generated

---

## Data Flow: End-to-End Investigation

```
Analyst: "Is this credential access part of a larger attack?"
    |
[1] INTENT PARSING
    Extract: entities, type=attack_chain_analysis, urgency=high
    |
[2] SOURCE SELECTION
    Score sources -> Select: Falcon(P1), Okta(P1), KQL(P1), Databricks(P2)
    |
[3] PLAN GENERATION
    6 steps with dependency DAG:
    Parallel: [falcon_detections, okta_auth, kql_baseline, ioc_check]
    Then: [correlate] -> [risk_assess]
    |
[4] PARALLEL EXECUTION
    Falcon: 3 detections, 2 hosts
    Okta: 1 identity, 5 sessions
    KQL: 12 auth events, 2 alerts
    ThreatIntel: 1 malicious IP
    |
[5] ENTITY NORMALIZATION
    26 raw records -> 26 canonical entities
    |
[6] CORRELATION
    Dedup -> 3 cross-source links, 2 temporal chains
    Anomaly: geographic (3 countries), behavioral (fail->success)
    |
[7] RISK ASSESSMENT
    Score: 78/100 (HIGH), Attack stage: lateral_movement
    Blast radius: 4 hosts, 2 identities, limited scope
    |
[8] EXPLANATION
    Full narrative with evidence chain, provenance, gaps, actions
```

---

## MCP Discovery & Capability Registry

### Dynamic Source Registration

```typescript
// Register any MCP or REST API connector
registry.register({
  source_id: 'falcon-mcp',
  source_name: 'CrowdStrike Falcon',
  connector_type: 'mcp',              // or 'rest_api'
  capabilities: {
    entity_types: ['host', 'detection', 'network_indicator'],
    operations: [
      { operation_id: 'get_detections', ... },
      { operation_id: 'search_hosts', ... },
    ],
    real_time: true,
    data_retention_days: 90,
  },
  connection: {
    mcp_server_url: 'stdio://falcon-mcp',
    mcp_transport: 'stdio',
    timeout_ms: 30000,
    circuit_breaker_threshold: 5,
  },
});
```

### Source Selection Scoring

Sources are scored (0-100) based on:
- **Entity type coverage** (40 pts) - Does it provide what we need?
- **Health status** (20 pts) - Is it healthy/degraded/down?
- **Latency** (15 pts) - Can it respond in time?
- **Real-time data** (10 pts) - Freshness bonus
- **Preferred source** (15 pts) - Analyst preference
- **Error rate penalty** (-20 pts max)

### Circuit Breaker Pattern

```
CLOSED -> (failures > threshold) -> OPEN -> (30s cooldown) -> HALF_OPEN -> (success) -> CLOSED
                                                             -> (failure) -> OPEN
```

---

## Failure Handling & Resilience

| Pattern | Implementation |
|---------|---------------|
| **Circuit Breaker** | Per-source, opens after N consecutive failures, auto-recovers |
| **Timeout** | Per-step configurable timeouts with plan-level max |
| **Retry** | Per-step retry count with exponential backoff (connector level) |
| **Fallback Steps** | Plan supports fallback_step_id for critical steps |
| **Graceful Degradation** | Failed steps don't block investigation; marked in data gaps |
| **Parallel Execution** | Independent steps run in parallel via dependency DAG |
| **Health Monitoring** | Continuous latency tracking with p50/p99 stats |
| **Error Rate Tracking** | Moving average error rate per source |

---

## Security, Audit & Governance

### Audit Trail
Every tool invocation logged with:
- Actor (user_id, IP, client_id)
- Action (tool, operation, sanitized parameters)
- Result (status, entities accessed, sources queried, duration)
- Data classification
- Correlation ID for tracing

### Access Control (RBAC Model)
```typescript
interface AccessPolicy {
  role: string;                  // "soc_analyst_l1", "hunt_lead", "admin"
  allowed_tools: string[];
  allowed_sources: string[];
  max_time_range_days: number;
  max_results_per_query: number;
  can_access_raw_data: boolean;
  data_classification_ceiling: string;
  rate_limit_per_hour: number;
}
```

### AI Usage Constraints
AI is used ONLY for:
- Investigation planning
- Hypothesis generation
- Source selection reasoning
- Risk interpretation
- Narrative explanation

AI is NEVER used for:
- Direct data retrieval
- Executing vendor actions
- Making destructive changes

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Server health + source status |
| `POST` | `/api/tools/hunt_plan` | Create investigation plan |
| `POST` | `/api/tools/hunt_execute` | Execute investigation |
| `POST` | `/api/tools/hunt_explain` | Generate explanation |
| `GET` | `/api/tools/mcp_discover` | Discover all sources |
| `POST` | `/api/tools/source_select` | Select sources for intent |
| `POST` | `/api/tools/entity_context` | Enrich entity |
| `GET` | `/api/tools` | MCP tool schema definitions |
| `GET` | `/api/audit` | Audit trail |

---

## Project Structure

```
src/
  index.tsx                     # Main Hono app + all tool routes
  core/
    source-registry.ts          # Dynamic MCP/API discovery + selection
    investigation-planner.ts    # Intent -> Plan conversion
  engines/
    correlation-engine.ts       # Cross-source entity correlation
    risk-engine.ts              # Risk scoring + MITRE mapping
    explanation-engine.ts       # Narrative generation
  connectors/
    base-connector.ts           # IConnector interface
    falcon-connector.ts         # CrowdStrike Falcon normalization
    okta-connector.ts           # Okta identity normalization
    kql-connector.ts            # Azure KQL normalization (based on mcp-kql-server)
    other-connectors.ts         # Databricks + generic REST API
  models/
    entities.ts                 # 7 canonical security entity types
    investigation.ts            # Plan, execution, correlation, risk, explanation
    connectors.ts               # Source registration, capabilities, health
    audit.ts                    # Audit trail, RBAC, governance
  audit/
    audit-logger.ts             # Immutable audit logging
public/
  static/
    app.js                      # Interactive dashboard
    styles.css                  # Dashboard styles
```

---

## Registered Data Sources

| Source | Type | Entity Types | Operations | Real-time |
|--------|------|-------------|------------|-----------|
| CrowdStrike Falcon | MCP | host, detection, indicator | 5 | Yes |
| Okta Identity | MCP | identity, session, application | 4 | Yes |
| Azure KQL (Sentinel/ADX) | MCP | detection, session, indicator, host, identity | 7 | No (5min) |
| Databricks Analytics | MCP | detection, session, indicator, host, identity, data_asset | 4 | No (15min) |
| Internal Threat Intel | REST API | network_indicator | 2 | Yes |

---

## Scalability Considerations

- **Stateless core**: All investigation state is per-request (stores are in-memory for reference; production uses D1/KV)
- **Edge deployment**: Runs on Cloudflare Workers for global low-latency
- **Parallel execution**: Dependency DAG enables parallel source queries
- **Circuit breakers**: Prevent cascade failures across sources
- **Bounded results**: All queries have configurable result limits
- **Audit ring buffer**: Capped at 100K entries in-memory (production: persistent store)

---

## Next Steps for Production

1. **Connect real MCP servers**: Replace placeholder `callFalconMCP()` etc. with actual MCP protocol calls
2. **Add MCP transport layer**: Implement stdio/SSE/streamable-http MCP client
3. **Persistent storage**: Move plan/execution/audit stores to D1 or KV
4. **Real RBAC**: Integrate with identity provider for access control
5. **Webhook/streaming**: Add real-time alert ingestion for proactive hunting
6. **ML baseline models**: Train per-entity behavioral baselines for anomaly detection
7. **Custom connector SDK**: Publish SDK for teams to register their own MCP/API connectors

---

## Deployment

- **Platform**: Cloudflare Pages (Edge)
- **Status**: Running (reference architecture)
- **Last Updated**: 2026-02-23
