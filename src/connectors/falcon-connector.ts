/**
 * Falcon MCP Connector - Entity Normalization for CrowdStrike Falcon
 * 
 * Transforms Falcon detection/host data into canonical security entities.
 * In production, this would call the Falcon MCP server via MCP protocol.
 * Here we define the normalization logic and interface contract.
 */

import { BaseConnector } from './base-connector';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity, HostEntity, DetectionEntity, NetworkIndicator } from '../models/entities';

export class FalconConnector extends BaseConnector {
  readonly sourceId = 'falcon-mcp';
  readonly registration: DataSourceRegistration = {
    source_id: 'falcon-mcp',
    source_name: 'CrowdStrike Falcon',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['host', 'detection', 'network_indicator'],
      operations: [
        {
          operation_id: 'get_detections',
          description: 'Retrieve detections by host, time range, or severity',
          input_schema: { type: 'object', properties: { hostname: { type: 'string' }, severity: { type: 'string' }, time_range: { type: 'object' } } },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 1500,
        },
        {
          operation_id: 'search_hosts',
          description: 'Search for hosts by hostname, IP, or agent ID',
          input_schema: { type: 'object', properties: { query: { type: 'string' } } },
          output_entity_types: ['host'],
          supports_time_range: false,
          supports_pagination: true,
          estimated_latency_ms: 800,
        },
        {
          operation_id: 'get_incidents',
          description: 'Retrieve incident details and related detections',
          input_schema: { type: 'object', properties: { incident_id: { type: 'string' } } },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 2000,
        },
        {
          operation_id: 'search_detections',
          description: 'Broad detection search across all hosts',
          input_schema: { type: 'object', properties: { query: { type: 'string' }, time_range: { type: 'object' } } },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 2500,
        },
        {
          operation_id: 'sweep_indicators',
          description: 'Search for IOCs across Falcon telemetry',
          input_schema: { type: 'object', properties: { indicators: { type: 'array' } } },
          output_entity_types: ['network_indicator', 'detection', 'host'],
          supports_time_range: true,
          supports_pagination: true,
          estimated_latency_ms: 3000,
        },
      ],
      query_patterns: [
        { pattern_id: 'by-hostname', description: 'Lookup by hostname', entity_input_type: 'hostname', entity_output_types: ['host', 'detection'], example: '{ "hostname": "WORKSTATION-01" }' },
        { pattern_id: 'by-severity', description: 'Filter by severity', entity_input_type: 'string', entity_output_types: ['detection'], example: '{ "severity": "critical", "time_range": { "hours": 24 } }' },
      ],
      data_retention_days: 90,
      real_time: true,
      rate_limit_per_minute: 120,
      max_result_size: 10000,
    },
    connection: {
      mcp_server_url: 'stdio://falcon-mcp',
      mcp_transport: 'stdio',
      mcp_auth: { type: 'api_key', token_env_var: 'FALCON_API_TOKEN' },
      timeout_ms: 30000,
      retry_count: 3,
      circuit_breaker_threshold: 5,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 800,
      latency_p99_ms: 3000,
      error_rate_percent: 0.5,
      circuit_breaker_state: 'closed',
      available_operations: ['get_detections', 'search_hosts', 'get_incidents', 'search_detections', 'sweep_indicators'],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'security-engineering',
    sla_response_ms: 5000,
    registered_at: new Date().toISOString(),
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();
    
    try {
      // In production: Call Falcon MCP server via MCP protocol
      // For reference architecture: return simulated response showing normalization
      
      const rawData = await this.callFalconMCP(request);
      const entities = this.normalize(rawData, request.operation_id);
      
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(
        request,
        `Falcon MCP call failed: ${err instanceof Error ? err.message : String(err)}`,
        true
      );
    }
  }

  private async callFalconMCP(request: ConnectorRequest): Promise<Record<string, unknown>> {
    // Placeholder: In production, this calls the actual Falcon MCP server
    // via MCP protocol (stdio or SSE transport)
    //
    // Example MCP call:
    //   const mcpClient = new MCPClient(this.registration.connection.mcp_server_url);
    //   const result = await mcpClient.callTool(request.operation_id, request.parameters);
    //   return result;
    
    return { resources: [], detections: [], hosts: [] };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];

    // Normalize Falcon host data
    const hosts = (rawData.hosts || []) as any[];
    for (const host of hosts) {
      entities.push(this.normalizeHost(host));
    }

    // Normalize Falcon detection data
    const detections = (rawData.detections || []) as any[];
    for (const detection of detections) {
      entities.push(this.normalizeDetection(detection));
    }

    return entities;
  }

  private normalizeHost(raw: any): HostEntity {
    return {
      entity_type: 'host',
      id: `falcon:${raw.device_id || raw.aid}`,
      hostname: raw.hostname,
      fqdn: raw.hostname && raw.machine_domain ? `${raw.hostname}.${raw.machine_domain}` : undefined,
      ip_addresses: [raw.local_ip, raw.external_ip].filter(Boolean),
      mac_addresses: raw.mac_address ? [raw.mac_address] : undefined,
      os_type: this.mapOSType(raw.platform_name),
      os_version: raw.os_version,
      agent_id: raw.device_id || raw.aid,
      domain: raw.machine_domain,
      asset_criticality: 'unknown',
      tags: raw.tags || [],
      first_seen: raw.first_seen,
      last_seen: raw.last_seen,
      source: 'falcon-mcp',
      raw_ids: {
        falcon_aid: raw.device_id || raw.aid,
        falcon_cid: raw.cid,
      },
    };
  }

  private normalizeDetection(raw: any): DetectionEntity {
    return {
      entity_type: 'detection',
      id: `falcon:${raw.detection_id || raw.composite_id}`,
      title: raw.detect_name || raw.display_name || 'Falcon Detection',
      description: raw.detect_description,
      severity: this.mapSeverity(raw.max_severity || raw.severity),
      confidence: raw.max_confidence || raw.confidence,
      tactic: raw.tactic,
      technique: raw.technique_id || raw.technique,
      technique_name: raw.technique,
      status: this.mapStatus(raw.status),
      related_host_ids: raw.device_id ? [`falcon:${raw.device_id}`] : [],
      related_identity_ids: raw.user_name ? [`falcon:user:${raw.user_name}`] : [],
      timestamp: {
        observed: raw.created_timestamp || raw.first_behavior || new Date().toISOString(),
        ingested: raw.updated_timestamp,
      },
      source: 'falcon-mcp',
      raw_ids: {
        falcon_detection_id: raw.detection_id || raw.composite_id,
        falcon_incident_id: raw.incident_id,
      },
    };
  }

  private mapOSType(platform: string): HostEntity['os_type'] {
    const p = (platform || '').toLowerCase();
    if (p.includes('windows')) return 'windows';
    if (p.includes('linux')) return 'linux';
    if (p.includes('mac')) return 'macos';
    return 'other';
  }

  private mapSeverity(severity: number | string): DetectionEntity['severity'] {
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

  private mapStatus(status: string): DetectionEntity['status'] {
    const s = (status || '').toLowerCase();
    if (s.includes('new')) return 'new';
    if (s.includes('progress') || s.includes('open')) return 'in_progress';
    if (s.includes('resolved') || s.includes('closed')) return 'resolved';
    if (s.includes('false')) return 'false_positive';
    if (s.includes('true')) return 'true_positive';
    return 'new';
  }
}
