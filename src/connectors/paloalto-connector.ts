/**
 * Palo Alto Networks Cortex XSIAM + PAN-OS Connector
 * 
 * Dual-mode connector supporting:
 *   1. Cortex MCP Server — AI-native security operations via MCP protocol
 *      - Case management, investigation, XQL queries, assets, compliance
 *      - Real-time intelligence from Cortex Extended Data Lake (XDL)
 *      - Ref: https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-3.x-Documentation/Cortex-MCP-server-overview
 *
 *   2. PAN-OS REST API — Firewall management, policy, threat logs
 *      - Next-gen firewall rules, security policies, traffic logs
 *      - Threat Prevention logs, URL filtering, WildFire verdicts
 *      - Ref: https://docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api
 *
 *   3. Cortex XSIAM REST API — Programmatic access to XSIAM platform
 *      - Incidents, alerts, endpoints, XQL queries
 *      - Ref: https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM-REST-API
 *
 * Key capabilities:
 *   - Case/incident management (create, update, triage, close)
 *   - XQL query execution against Cortex XDL
 *   - Asset/endpoint inventory and exposure management
 *   - Firewall rule search and policy analysis
 *   - Threat log search (PAN-OS)
 *   - WildFire malware verdict lookup
 *   - Compliance posture and CSPM checks
 *   - IOC sweep across Cortex data lake
 * 
 * Transport:
 *   - Cortex MCP: stdio or streamable-http (official Cortex MCP Server binary)
 *   - PAN-OS: REST API (HTTPS + API key)
 *   - XSIAM API: REST API (HTTPS + API key with FQDN)
 */

import { BaseConnector } from './base-connector.js';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors.js';
import { SecurityEntity, HostEntity, DetectionEntity, IdentityEntity, NetworkIndicator, ApplicationEntity } from '../models/entities.js';

export class PaloAltoConnector extends BaseConnector {
  readonly sourceId = 'paloalto-cortex';
  readonly registration: DataSourceRegistration = {
    source_id: 'paloalto-cortex',
    source_name: 'Palo Alto Networks (Cortex XSIAM + PAN-OS)',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['host', 'detection', 'identity', 'network_indicator', 'application', 'session'],
      operations: [
        // ── Cortex MCP Server Operations ────────────────────
        {
          operation_id: 'get_cases',
          description: 'Retrieve security cases from Cortex XSIAM with severity/status filtering',
          input_schema: {
            type: 'object',
            properties: {
              severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'informational'] },
              status: { type: 'string', enum: ['new', 'under_investigation', 'resolved', 'closed'] },
              limit: { type: 'number', default: 50 },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['detection'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2000,
        },
        {
          operation_id: 'update_case',
          description: 'Update case severity, status, assignee, or add notes in Cortex XSIAM',
          input_schema: {
            type: 'object',
            properties: {
              case_id: { type: 'string' },
              severity: { type: 'string' },
              status: { type: 'string' },
              assignee: { type: 'string' },
              notes: { type: 'string' },
            },
            required: ['case_id'],
          },
          output_entity_types: ['detection'],
          supports_time_range: false,
          supports_pagination: false,
          estimated_latency_ms: 1500,
        },
        {
          operation_id: 'get_incidents',
          description: 'Retrieve incidents from Cortex XSIAM with full alert details and timeline',
          input_schema: {
            type: 'object',
            properties: {
              incident_id: { type: 'string' },
              severity: { type: 'string' },
              time_range: { type: 'object' },
              limit: { type: 'number', default: 50 },
            },
          },
          output_entity_types: ['detection', 'host', 'identity'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2500,
        },
        {
          operation_id: 'execute_xql',
          description: 'Execute XQL query against Cortex Extended Data Lake (XDL) — cross-source security analytics',
          input_schema: {
            type: 'object',
            properties: {
              query: { type: 'string', description: 'XQL query string' },
              time_range: { type: 'object' },
              max_results: { type: 'number', default: 1000 },
              tenants: { type: 'array', items: { type: 'string' }, description: 'Multi-tenant scope' },
            },
            required: ['query'],
          },
          output_entity_types: ['detection', 'host', 'identity', 'network_indicator', 'session'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 5000,
        },
        {
          operation_id: 'get_assets',
          description: 'Retrieve asset/endpoint inventory from Cortex XSIAM with exposure and risk data',
          input_schema: {
            type: 'object',
            properties: {
              hostname: { type: 'string' },
              ip_address: { type: 'string' },
              asset_type: { type: 'string', enum: ['endpoint', 'server', 'cloud_vm', 'container', 'network_device'] },
              risk_level: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
            },
          },
          output_entity_types: ['host', 'application'],
          supports_time_range: false,
          supports_pagination: true,
          estimated_latency_ms: 1500,
        },
        {
          operation_id: 'get_endpoints',
          description: 'Get endpoint details from Cortex XDR agent — status, isolation, last seen, OS info',
          input_schema: {
            type: 'object',
            properties: {
              endpoint_id: { type: 'string' },
              hostname: { type: 'string' },
              ip_address: { type: 'string' },
              status: { type: 'string', enum: ['connected', 'disconnected', 'lost', 'uninstalled'] },
            },
          },
          output_entity_types: ['host'],
          supports_time_range: false,
          supports_pagination: true,
          estimated_latency_ms: 1200,
        },
        {
          operation_id: 'get_alerts',
          description: 'Retrieve alerts from Cortex XSIAM with full enrichment (MITRE, severity, source)',
          input_schema: {
            type: 'object',
            properties: {
              alert_id: { type: 'string' },
              severity: { type: 'string' },
              time_range: { type: 'object' },
              source: { type: 'string', description: 'Alert source (XDR, Firewall, IAM, etc.)' },
            },
          },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2000,
        },
        {
          operation_id: 'get_compliance',
          description: 'Retrieve CSPM compliance results and posture checks from Cortex',
          input_schema: {
            type: 'object',
            properties: {
              framework: { type: 'string', description: 'Compliance framework (CIS, SOC2, PCI, NIST)' },
              status: { type: 'string', enum: ['pass', 'fail', 'warning', 'error'] },
            },
          },
          output_entity_types: ['application', 'host'],
          supports_time_range: false,
          supports_pagination: true,
          estimated_latency_ms: 3000,
        },
        {
          operation_id: 'sweep_indicators',
          description: 'Sweep IOCs across Cortex XDL — IPs, domains, hashes, URLs across all data sources',
          input_schema: {
            type: 'object',
            properties: {
              indicators: { type: 'array', items: { type: 'object' } },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['network_indicator', 'detection', 'host'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 4000,
        },

        // ── PAN-OS REST API Operations ──────────────────────
        {
          operation_id: 'search_firewall_rules',
          description: 'Search PAN-OS firewall security rules and policies (NGFW)',
          input_schema: {
            type: 'object',
            properties: {
              rule_name: { type: 'string' },
              source_zone: { type: 'string' },
              dest_zone: { type: 'string' },
              action: { type: 'string', enum: ['allow', 'deny', 'drop', 'reset'] },
              application: { type: 'string' },
            },
          },
          output_entity_types: ['network_indicator'],
          supports_time_range: false,
          supports_pagination: true,
          estimated_latency_ms: 1000,
        },
        {
          operation_id: 'get_threat_logs',
          description: 'Retrieve PAN-OS threat prevention logs (IPS, anti-spyware, vulnerability)',
          input_schema: {
            type: 'object',
            properties: {
              source_ip: { type: 'string' },
              dest_ip: { type: 'string' },
              threat_name: { type: 'string' },
              severity: { type: 'string' },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['network_indicator', 'detection'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2000,
        },
        {
          operation_id: 'get_traffic_logs',
          description: 'Retrieve PAN-OS traffic/session logs for network forensics',
          input_schema: {
            type: 'object',
            properties: {
              source_ip: { type: 'string' },
              dest_ip: { type: 'string' },
              dest_port: { type: 'number' },
              application: { type: 'string' },
              action: { type: 'string' },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['network_indicator', 'session'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2500,
        },
        {
          operation_id: 'get_url_logs',
          description: 'Retrieve PAN-OS URL filtering logs for web activity forensics',
          input_schema: {
            type: 'object',
            properties: {
              url: { type: 'string' },
              category: { type: 'string' },
              user: { type: 'string' },
              action: { type: 'string', enum: ['allow', 'block', 'alert', 'continue'] },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['network_indicator', 'identity'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2000,
        },
        {
          operation_id: 'wildfire_verdict',
          description: 'Lookup WildFire malware analysis verdict for a file hash or URL',
          input_schema: {
            type: 'object',
            properties: {
              hash: { type: 'string', description: 'SHA-256 or MD5 file hash' },
              url: { type: 'string', description: 'URL to check' },
            },
          },
          output_entity_types: ['network_indicator'],
          supports_time_range: false,
          supports_pagination: false,
          estimated_latency_ms: 1500,
        },
        {
          operation_id: 'get_globalprotect_sessions',
          description: 'Retrieve GlobalProtect VPN sessions for remote access forensics',
          input_schema: {
            type: 'object',
            properties: {
              username: { type: 'string' },
              source_ip: { type: 'string' },
              status: { type: 'string', enum: ['active', 'disconnected'] },
            },
          },
          output_entity_types: ['session', 'identity'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 1500,
        },
      ],
      query_patterns: [
        { pattern_id: 'by-case', description: 'Lookup by Cortex case ID', entity_input_type: 'case_id', entity_output_types: ['detection', 'host', 'identity'], example: '{ "case_id": "CASE-12345" }' },
        { pattern_id: 'by-incident', description: 'Lookup by XSIAM incident ID', entity_input_type: 'incident_id', entity_output_types: ['detection', 'host'], example: '{ "incident_id": "INC-67890" }' },
        { pattern_id: 'by-xql', description: 'Custom XQL query', entity_input_type: 'string', entity_output_types: ['detection', 'host', 'identity', 'network_indicator'], example: '{ "query": "dataset = xdr_data | filter action_process_image_name = \\"mimikatz.exe\\"" }' },
        { pattern_id: 'by-hostname', description: 'Asset/endpoint lookup', entity_input_type: 'hostname', entity_output_types: ['host'], example: '{ "hostname": "SRV-WEB-01" }' },
        { pattern_id: 'by-ip', description: 'Traffic/threat log by IP', entity_input_type: 'ip', entity_output_types: ['network_indicator', 'session'], example: '{ "source_ip": "10.0.1.50" }' },
        { pattern_id: 'by-hash', description: 'WildFire verdict by hash', entity_input_type: 'hash', entity_output_types: ['network_indicator'], example: '{ "hash": "abc123def456..." }' },
      ],
      data_retention_days: 180,
      real_time: true,
      rate_limit_per_minute: 60,
      max_result_size: 10000,
    },
    connection: {
      mcp_server_url: 'stdio://cortex-mcp-server',
      mcp_transport: 'stdio',
      mcp_auth: {
        type: 'api_key',
        token_env_var: 'CORTEX_API_KEY',
      },
      api_base_url: 'https://api-{fqdn}.xdr.us.paloaltonetworks.com',
      api_auth: {
        type: 'custom_header',
        header_name: 'x-xdr-auth-id',
        token_env_var: 'CORTEX_API_KEY_ID',
        oauth2_config: {
          token_url: '',
          client_id_env_var: 'CORTEX_API_KEY_ID',
          client_secret_env_var: 'CORTEX_API_KEY',
          scope: '',
          grant_type: 'api_key',
        },
      },
      api_headers: {
        'x-xdr-auth-id': '${CORTEX_API_KEY_ID}',
        'Authorization': '${CORTEX_API_KEY}',
        'Content-Type': 'application/json',
      },
      timeout_ms: 30000,
      retry_count: 3,
      circuit_breaker_threshold: 5,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 1500,
      latency_p99_ms: 5000,
      error_rate_percent: 0.8,
      circuit_breaker_state: 'closed',
      available_operations: [
        'get_cases', 'update_case', 'get_incidents', 'execute_xql', 'get_assets',
        'get_endpoints', 'get_alerts', 'get_compliance', 'sweep_indicators',
        'search_firewall_rules', 'get_threat_logs', 'get_traffic_logs',
        'get_url_logs', 'wildfire_verdict', 'get_globalprotect_sessions',
      ],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'network-security',
    sla_response_ms: 10000,
    registered_at: new Date().toISOString(),
    version: 'cortex-xsiam-3.x + pan-os-11.1',
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();

    try {
      // Route to appropriate backend based on operation
      const rawData = this.isPanOSOperation(request.operation_id)
        ? await this.callPanOSAPI(request)
        : await this.callCortexMCP(request);

      const entities = this.normalize(rawData, request.operation_id);
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(
        request,
        `Palo Alto call failed: ${err instanceof Error ? err.message : String(err)}`,
        true
      );
    }
  }

  private isPanOSOperation(operationId: string): boolean {
    return [
      'search_firewall_rules', 'get_threat_logs', 'get_traffic_logs',
      'get_url_logs', 'wildfire_verdict', 'get_globalprotect_sessions',
    ].includes(operationId);
  }

  private async callCortexMCP(request: ConnectorRequest): Promise<Record<string, unknown>> {
    // In production: Call Cortex MCP Server via MCP protocol (stdio or streamable-http)
    //
    // Cortex MCP Server provides prebuilt tools:
    //   - get_cases / update_case — Case management
    //   - get_incidents — Incident retrieval
    //   - execute_xql — XQL query execution against XDL
    //   - get_assets — Asset inventory
    //   - get_endpoints — Endpoint details
    //   - get_alerts — Alert retrieval
    //   - get_compliance — CSPM compliance
    //
    // Installation:
    //   Download from Cortex XSIAM → Settings → Configurations → Cortex MCP Server
    //   ./cortex-mcp-server --config /path/to/config.yaml
    //
    // MCP config for Claude Desktop:
    //   {
    //     "mcpServers": {
    //       "cortex": {
    //         "command": "/path/to/cortex-mcp-server",
    //         "args": ["--config", "/path/to/config.yaml"],
    //         "env": {
    //           "CORTEX_API_KEY": "your-api-key",
    //           "CORTEX_API_KEY_ID": "your-key-id",
    //           "CORTEX_FQDN": "your-tenant.xdr.us.paloaltonetworks.com"
    //         }
    //       }
    //     }
    //   }

    return {
      cases: [], incidents: [], alerts: [], assets: [], endpoints: [],
      xql_results: [], compliance_results: [], indicators: [],
    };
  }

  private async callPanOSAPI(request: ConnectorRequest): Promise<Record<string, unknown>> {
    // In production: Call PAN-OS REST API
    //
    // PAN-OS API uses API key authentication:
    //   const apiUrl = `https://${PANOS_HOST}/restapi/v11.1`;
    //   const headers = { 'X-PAN-KEY': process.env.PANOS_API_KEY };
    //
    // For firewall rules:
    //   GET /restapi/v11.1/Policies/SecurityRules?location=vsys&vsys=vsys1
    //
    // For threat logs (use XML API for log queries):
    //   GET /api/?type=log&log-type=threat&query=(severity eq critical)
    //
    // For traffic logs:
    //   GET /api/?type=log&log-type=traffic&query=(addr.src in 10.0.0.0/8)
    //
    // For WildFire:
    //   POST https://wildfire.paloaltonetworks.com/publicapi/get/verdict
    //   body: { apikey: WILDFIRE_API_KEY, hash: sha256 }
    //
    // For GlobalProtect:
    //   GET /restapi/v11.1/Network/GlobalProtectGateways

    return {
      rules: [], threat_logs: [], traffic_logs: [], url_logs: [],
      wildfire_verdicts: [], gp_sessions: [],
    };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];

    // Cortex MCP operations
    if (operationId === 'get_cases' || operationId === 'get_incidents' || operationId === 'get_alerts') {
      const items = (rawData.cases || rawData.incidents || rawData.alerts || []) as any[];
      for (const item of items) {
        entities.push(this.normalizeCaseOrIncident(item, operationId));
        if (item.hosts) {
          for (const h of item.hosts) entities.push(this.normalizeHost(h));
        }
      }
    }

    if (operationId === 'get_assets' || operationId === 'get_endpoints') {
      const items = (rawData.assets || rawData.endpoints || []) as any[];
      for (const item of items) {
        entities.push(this.normalizeHost(item));
      }
    }

    if (operationId === 'execute_xql') {
      const results = (rawData.xql_results || []) as any[];
      for (const row of results) {
        // XQL can return varied data; normalize based on fields present
        if (row.hostname || row.endpoint_name || row.agent_id) {
          entities.push(this.normalizeHost(row));
        }
        if (row.alert_id || row.detection_id || row.action_name) {
          entities.push(this.normalizeCaseOrIncident(row, 'xql'));
        }
        if (row.dest_ip || row.source_ip || row.domain) {
          entities.push(this.normalizeNetworkIndicator(row));
        }
      }
    }

    // PAN-OS operations
    if (operationId === 'get_threat_logs' || operationId === 'get_traffic_logs' || operationId === 'get_url_logs') {
      const logs = (rawData.threat_logs || rawData.traffic_logs || rawData.url_logs || []) as any[];
      for (const log of logs) {
        entities.push(this.normalizeNetworkIndicator(log));
      }
    }

    if (operationId === 'search_firewall_rules') {
      const rules = (rawData.rules || []) as any[];
      for (const rule of rules) {
        entities.push(this.normalizeFirewallRule(rule));
      }
    }

    if (operationId === 'wildfire_verdict') {
      const verdicts = (rawData.wildfire_verdicts || []) as any[];
      for (const v of verdicts) {
        entities.push(this.normalizeWildFireVerdict(v));
      }
    }

    if (operationId === 'sweep_indicators') {
      const indicators = (rawData.indicators || []) as any[];
      for (const ind of indicators) {
        entities.push(this.normalizeNetworkIndicator(ind));
      }
    }

    if (operationId === 'get_globalprotect_sessions') {
      const sessions = (rawData.gp_sessions || []) as any[];
      for (const s of sessions) {
        entities.push(this.normalizeGPSession(s));
      }
    }

    return entities;
  }

  private normalizeCaseOrIncident(raw: any, context: string): DetectionEntity {
    return {
      entity_type: 'detection',
      id: `paloalto:${raw.case_id || raw.incident_id || raw.alert_id || raw.id}`,
      title: raw.name || raw.description || raw.alert_name || `Cortex ${context} Detection`,
      description: raw.description || raw.alert_description,
      severity: this.mapSeverity(raw.severity || raw.manual_severity),
      confidence: raw.score || raw.confidence,
      tactic: raw.mitre_tactic_id_and_name,
      technique: raw.mitre_technique_id_and_name,
      technique_name: raw.mitre_technique_name,
      status: this.mapCortexStatus(raw.status || raw.resolution_status),
      related_host_ids: raw.hosts ? raw.hosts.map((h: any) => `paloalto:${h.host_name || h.endpoint_id}`) : [],
      related_identity_ids: raw.users ? raw.users.map((u: any) => `paloalto:user:${u}`) : [],
      timestamp: {
        observed: raw.creation_time || raw.alert_timestamp || new Date().toISOString(),
        ingested: raw.modification_time,
      },
      source: 'paloalto-cortex',
      raw_ids: {
        cortex_case_id: raw.case_id,
        cortex_incident_id: raw.incident_id,
        cortex_alert_id: raw.alert_id,
      },
    };
  }

  private normalizeHost(raw: any): HostEntity {
    return {
      entity_type: 'host',
      id: `paloalto:${raw.endpoint_id || raw.agent_id || raw.hostname || raw.endpoint_name}`,
      hostname: raw.hostname || raw.endpoint_name || raw.host_name,
      fqdn: raw.fqdn || raw.domain_name,
      ip_addresses: [raw.ip, raw.local_ip, raw.external_ip, raw.last_seen_ip].filter(Boolean),
      mac_addresses: raw.mac_address ? [raw.mac_address] : undefined,
      os_type: this.mapOSType(raw.os_type || raw.platform),
      os_version: raw.os_version,
      agent_id: raw.endpoint_id || raw.agent_id,
      domain: raw.domain || raw.active_directory_domain,
      asset_criticality: raw.risk_level || raw.asset_criticality || 'unknown',
      tags: raw.tags || raw.groups || [],
      first_seen: raw.first_seen,
      last_seen: raw.last_seen || raw.last_seen_time,
      source: 'paloalto-cortex',
      raw_ids: {
        cortex_endpoint_id: raw.endpoint_id,
        cortex_agent_id: raw.agent_id,
        panos_device_name: raw.device_name,
      },
    };
  }

  private normalizeNetworkIndicator(raw: any): NetworkIndicator {
    return {
      entity_type: 'network_indicator',
      id: `paloalto:net:${raw.id || raw.log_id || Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      indicator_type: this.inferIndicatorType(raw),
      value: raw.dest_ip || raw.source_ip || raw.domain || raw.url || raw.hash || '',
      threat_level: this.mapThreatLevel(raw.severity || raw.threat_level || raw.verdict),
      first_seen: raw.timestamp || raw.receive_time,
      last_seen: raw.timestamp || raw.receive_time,
      source_feeds: ['paloalto-cortex'],
      tags: [raw.category, raw.subcategory, raw.action, raw.rule_name].filter(Boolean),
      context: {
        source_ip: raw.source_ip || raw.src,
        dest_ip: raw.dest_ip || raw.dst,
        dest_port: raw.dest_port || raw.dport,
        protocol: raw.protocol || raw.proto,
        application: raw.application || raw.app,
        action: raw.action,
        rule_name: raw.rule_name || raw.rule,
        zone_from: raw.from_zone || raw.source_zone,
        zone_to: raw.to_zone || raw.dest_zone,
        threat_name: raw.threat_name || raw.threat_id,
        url_category: raw.category,
        bytes_sent: raw.bytes_sent,
        bytes_received: raw.bytes_received,
        session_duration: raw.elapsed,
      },
      source: 'paloalto-cortex',
      raw_ids: {
        panos_log_id: raw.log_id || raw.id,
        panos_serial: raw.serial_number,
      },
    };
  }

  private normalizeFirewallRule(raw: any): NetworkIndicator {
    return {
      entity_type: 'network_indicator',
      id: `paloalto:rule:${raw.name || raw.rule_name}`,
      indicator_type: 'other',
      value: raw.name || raw.rule_name,
      threat_level: raw.action === 'deny' || raw.action === 'drop' ? 'informational' : 'benign',
      first_seen: raw.created_at,
      last_seen: raw.modified_at,
      source_feeds: ['paloalto-panos'],
      tags: ['firewall-rule', raw.action, raw.from_zone, raw.to_zone].filter(Boolean),
      context: {
        rule_name: raw.name || raw.rule_name,
        action: raw.action,
        from_zone: raw.from_zone || raw.source_zone,
        to_zone: raw.to_zone || raw.dest_zone,
        source_addresses: raw.source_addresses || raw.source,
        dest_addresses: raw.dest_addresses || raw.destination,
        applications: raw.applications || raw.application,
        services: raw.services || raw.service,
        disabled: raw.disabled,
      },
      source: 'paloalto-cortex',
      raw_ids: { panos_rule_uuid: raw.uuid },
    };
  }

  private normalizeWildFireVerdict(raw: any): NetworkIndicator {
    const verdictMap: Record<string, string> = {
      '0': 'benign', '1': 'malware', '2': 'grayware',
      '4': 'phishing', '5': 'c2', '-100': 'pending',
      '-101': 'error', '-102': 'unknown', '-103': 'invalid',
    };
    return {
      entity_type: 'network_indicator',
      id: `paloalto:wf:${raw.hash || raw.sha256}`,
      indicator_type: 'hash',
      value: raw.hash || raw.sha256 || raw.md5,
      threat_level: this.mapWFVerdict(raw.verdict),
      first_seen: raw.create_date,
      last_seen: raw.create_date,
      source_feeds: ['paloalto-wildfire'],
      tags: ['wildfire', verdictMap[String(raw.verdict)] || 'unknown'],
      context: {
        wildfire_verdict: raw.verdict,
        wildfire_verdict_name: verdictMap[String(raw.verdict)] || 'unknown',
        file_type: raw.filetype,
        file_size: raw.size,
        sha256: raw.sha256,
        md5: raw.md5,
      },
      source: 'paloalto-cortex',
      raw_ids: { wildfire_report_id: raw.report_id },
    };
  }

  private normalizeGPSession(raw: any): SecurityEntity {
    return {
      entity_type: 'session',
      id: `paloalto:gp:${raw.username || raw.user}-${raw.source_ip || raw.public_ip}`,
      session_id: raw.session_id || `gp-${Date.now()}`,
      identity_id: `paloalto:user:${raw.username || raw.user}`,
      source_ip: raw.source_ip || raw.public_ip,
      device_info: {
        hostname: raw.computer_name || raw.hostname,
        os: raw.os || raw.host_os,
      },
      auth_method: 'globalprotect_vpn',
      status: raw.status === 'active' ? 'active' : 'closed',
      started_at: raw.login_time || raw.start_time,
      ended_at: raw.logout_time,
      source: 'paloalto-cortex',
      raw_ids: {
        gp_session_id: raw.session_id,
      },
    } as any;
  }

  private inferIndicatorType(raw: any): NetworkIndicator['indicator_type'] {
    if (raw.hash || raw.sha256 || raw.md5) return 'hash';
    if (raw.domain) return 'domain';
    if (raw.url) return 'url';
    if (raw.dest_ip || raw.source_ip || raw.src || raw.dst) return 'ip';
    return 'other';
  }

  private mapOSType(osType: string): HostEntity['os_type'] {
    const o = (osType || '').toLowerCase();
    if (o.includes('windows')) return 'windows';
    if (o.includes('linux')) return 'linux';
    if (o.includes('mac') || o.includes('darwin')) return 'macos';
    return 'other';
  }

  private mapSeverity(severity: string | number): DetectionEntity['severity'] {
    if (typeof severity === 'number') {
      if (severity >= 80) return 'critical';
      if (severity >= 60) return 'high';
      if (severity >= 40) return 'medium';
      if (severity >= 20) return 'low';
      return 'informational';
    }
    const s = String(severity).toLowerCase();
    if (['critical', 'high', 'medium', 'low', 'informational'].includes(s)) return s as DetectionEntity['severity'];
    return 'medium';
  }

  private mapCortexStatus(status: string): DetectionEntity['status'] {
    const s = (status || '').toLowerCase();
    if (s.includes('new') || s.includes('pending')) return 'new';
    if (s.includes('investigation') || s.includes('progress')) return 'in_progress';
    if (s.includes('resolved') || s.includes('closed')) return 'resolved';
    if (s.includes('false')) return 'false_positive';
    if (s.includes('true')) return 'true_positive';
    return 'new';
  }

  private mapThreatLevel(level: string | number): NetworkIndicator['threat_level'] {
    if (typeof level === 'number') {
      if (level >= 80) return 'critical';
      if (level >= 60) return 'high';
      if (level >= 40) return 'medium';
      if (level >= 20) return 'low';
      return 'informational';
    }
    const l = String(level).toLowerCase();
    if (['critical', 'high', 'medium', 'low', 'informational', 'benign'].includes(l)) return l as NetworkIndicator['threat_level'];
    return 'medium';
  }

  private mapWFVerdict(verdict: number | string): NetworkIndicator['threat_level'] {
    const v = Number(verdict);
    if (v === 0) return 'benign';
    if (v === 1) return 'critical';  // malware
    if (v === 2) return 'medium';    // grayware
    if (v === 4) return 'high';      // phishing
    if (v === 5) return 'critical';  // C2
    return 'informational';
  }
}
