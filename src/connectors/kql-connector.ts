/**
 * KQL MCP Connector - Azure Security Telemetry Analytics
 * 
 * Based on the 4R9UN/mcp-kql-server pattern.
 * Executes KQL queries against Azure Data Explorer / Sentinel.
 */

import { BaseConnector } from './base-connector';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity, DetectionEntity, SessionEntity, NetworkIndicator } from '../models/entities';

export class KQLConnector extends BaseConnector {
  readonly sourceId = 'kql-mcp';
  readonly registration: DataSourceRegistration = {
    source_id: 'kql-mcp',
    source_name: 'Azure KQL Analytics (Sentinel / ADX)',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['detection', 'session', 'network_indicator', 'host', 'identity'],
      operations: [
        { operation_id: 'execute_kql', description: 'Execute raw KQL query', input_schema: {}, output_entity_types: ['detection', 'session', 'host', 'identity', 'network_indicator'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 3000 },
        { operation_id: 'query_historical', description: 'Historical baseline query', input_schema: {}, output_entity_types: ['session', 'detection'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 5000 },
        { operation_id: 'query_network_telemetry', description: 'Query network flow and DNS telemetry', input_schema: {}, output_entity_types: ['network_indicator', 'session'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 4000 },
        { operation_id: 'detect_lateral_movement', description: 'KQL hunt for lateral movement patterns', input_schema: {}, output_entity_types: ['session', 'host', 'identity'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 6000 },
        { operation_id: 'execute_hunt_query', description: 'Execute a broad hunting KQL query', input_schema: {}, output_entity_types: ['detection', 'session', 'network_indicator'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 8000 },
        { operation_id: 'get_baseline', description: 'Get historical baseline for entity', input_schema: {}, output_entity_types: ['session'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 5000 },
        { operation_id: 'sweep_indicators', description: 'Sweep IOCs across KQL data', input_schema: {}, output_entity_types: ['network_indicator', 'detection', 'host'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 5000 },
      ],
      query_patterns: [
        { pattern_id: 'raw-kql', description: 'Execute raw KQL query', entity_input_type: 'string', entity_output_types: ['detection', 'session'], example: '{ "query": "SecurityEvent | where TimeGenerated > ago(24h)" }' },
      ],
      data_retention_days: 365,
      real_time: false,
      batch_delay_seconds: 300,
      rate_limit_per_minute: 60,
    },
    connection: {
      mcp_server_url: 'stdio://mcp-kql-server',
      mcp_transport: 'stdio',
      mcp_auth: { type: 'oauth2', oauth2_config: { token_url: 'https://login.microsoftonline.com/common/oauth2/v2.0/token', client_id_env_var: 'AZURE_CLIENT_ID', client_secret_env_var: 'AZURE_CLIENT_SECRET', scope: 'https://kusto.kusto.windows.net/.default' } },
      timeout_ms: 60000,
      retry_count: 2,
      circuit_breaker_threshold: 3,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 3000,
      latency_p99_ms: 10000,
      error_rate_percent: 1.0,
      circuit_breaker_state: 'closed',
      available_operations: ['execute_kql', 'query_historical', 'query_network_telemetry', 'detect_lateral_movement', 'execute_hunt_query', 'get_baseline', 'sweep_indicators'],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'security-engineering',
    sla_response_ms: 15000,
    registered_at: new Date().toISOString(),
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();
    try {
      const rawData = await this.callKQLMCP(request);
      const entities = this.normalize(rawData, request.operation_id);
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(request, `KQL MCP call failed: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }

  private async callKQLMCP(request: ConnectorRequest): Promise<Record<string, unknown>> {
    // In production: Calls the mcp-kql-server via MCP protocol
    // Reference: https://github.com/4R9UN/mcp-kql-server
    //
    // Example MCP call using execute_kql_query tool:
    //   const mcpClient = new MCPClient('stdio://mcp-kql-server');
    //   const result = await mcpClient.callTool('execute_kql_query', {
    //     query: request.parameters.kql_query,
    //     cluster_url: 'https://cluster.region.kusto.windows.net',
    //     database: 'SecurityLogs',
    //   });
    return { results: [] };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];
    const results = (rawData.results || rawData.data || []) as any[];

    for (const row of results) {
      // KQL results are tabular - normalize based on available columns
      if (row.AlertName || row.SecurityAlert) {
        entities.push(this.normalizeAlert(row));
      }
      if (row.SourceIP || row.DestinationIP || row.RemoteIP) {
        entities.push(this.normalizeNetworkEvent(row));
      }
      if (row.Account || row.UserPrincipalName || row.TargetUserName) {
        entities.push(this.normalizeAuthEvent(row));
      }
    }

    return entities;
  }

  private normalizeAlert(row: any): DetectionEntity {
    return {
      entity_type: 'detection',
      id: `kql:alert:${row.SystemAlertId || row.AlertName}:${row.TimeGenerated}`,
      title: row.AlertName || row.DisplayName || 'KQL Security Alert',
      description: row.Description,
      severity: this.mapSeverity(row.AlertSeverity || row.Severity),
      confidence: row.ConfidenceLevel ? parseInt(row.ConfidenceLevel) : undefined,
      tactic: row.Tactics,
      technique: row.Techniques,
      status: 'new',
      timestamp: { observed: row.TimeGenerated || new Date().toISOString() },
      source: 'kql-mcp',
      raw_ids: { kql_alert_id: row.SystemAlertId },
    };
  }

  private normalizeNetworkEvent(row: any): NetworkIndicator {
    return {
      entity_type: 'network_indicator',
      id: `kql:network:${row.SourceIP || row.DestinationIP}:${row.TimeGenerated}`,
      indicator_type: 'ip',
      value: row.DestinationIP || row.RemoteIP || row.SourceIP,
      reputation: 'unknown',
      first_seen: row.TimeGenerated,
      source: 'kql-mcp',
      raw_ids: {},
    };
  }

  private normalizeAuthEvent(row: any): SessionEntity {
    return {
      entity_type: 'session',
      id: `kql:auth:${row.CorrelationId || row.TimeGenerated}`,
      identity_id: row.UserPrincipalName || row.Account || row.TargetUserName,
      session_type: 'authentication',
      source_ip: row.IPAddress || row.SourceIP || row.IpAddress,
      status: (row.ResultType === '0' || row.Status === 'Success') ? 'success' : 'failure',
      application: row.AppDisplayName || row.Application,
      timestamp: { observed: row.TimeGenerated || new Date().toISOString() },
      source: 'kql-mcp',
      raw_ids: { kql_correlation_id: row.CorrelationId },
    };
  }

  private mapSeverity(severity: string): DetectionEntity['severity'] {
    const s = (severity || '').toLowerCase();
    if (s === 'high' || s === '3') return 'high';
    if (s === 'medium' || s === '2') return 'medium';
    if (s === 'low' || s === '1') return 'low';
    if (s === 'informational' || s === '0') return 'informational';
    return 'medium';
  }
}
