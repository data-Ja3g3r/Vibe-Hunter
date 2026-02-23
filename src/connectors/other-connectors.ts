/**
 * Databricks Connector - Large-Scale Security Analytics 
 */

import { BaseConnector } from './base-connector';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity } from '../models/entities';

export class DatabricksConnector extends BaseConnector {
  readonly sourceId = 'databricks-mcp';
  readonly registration: DataSourceRegistration = {
    source_id: 'databricks-mcp',
    source_name: 'Databricks Security Analytics',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['detection', 'session', 'network_indicator', 'host', 'identity', 'data_asset'],
      operations: [
        { operation_id: 'execute_hunt_query', description: 'Execute SQL/Python hunt query on security data lake', input_schema: {}, output_entity_types: ['detection', 'session', 'network_indicator'], supports_time_range: true, supports_pagination: true, estimated_latency_ms: 10000 },
        { operation_id: 'get_baseline', description: 'Get historical behavioral baseline', input_schema: {}, output_entity_types: ['session'], supports_time_range: true, supports_pagination: false, estimated_latency_ms: 15000 },
        { operation_id: 'audit_data_access', description: 'Audit data access patterns', input_schema: {}, output_entity_types: ['data_asset', 'identity'], supports_time_range: true, supports_pagination: true, estimated_latency_ms: 8000 },
        { operation_id: 'sweep_indicators', description: 'Large-scale IOC sweep across all data', input_schema: {}, output_entity_types: ['network_indicator', 'host'], supports_time_range: true, supports_pagination: true, estimated_latency_ms: 20000 },
      ],
      query_patterns: [],
      data_retention_days: 365,
      real_time: false,
      batch_delay_seconds: 900,
      rate_limit_per_minute: 30,
    },
    connection: {
      api_base_url: 'https://workspace.cloud.databricks.com/api/2.0',
      api_auth: { type: 'bearer', token_env_var: 'DATABRICKS_TOKEN' },
      timeout_ms: 120000,
      retry_count: 2,
      circuit_breaker_threshold: 3,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 8000,
      latency_p99_ms: 30000,
      error_rate_percent: 2.0,
      circuit_breaker_state: 'closed',
      available_operations: ['execute_hunt_query', 'get_baseline', 'audit_data_access', 'sweep_indicators'],
      degraded_operations: [],
    },
    data_classification: 'restricted',
    owner_team: 'data-engineering',
    sla_response_ms: 30000,
    registered_at: new Date().toISOString(),
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();
    try {
      const rawData = await this.callDatabricksMCP(request);
      const entities = this.normalize(rawData, request.operation_id);
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(request, `Databricks call failed: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }

  private async callDatabricksMCP(request: ConnectorRequest): Promise<Record<string, unknown>> {
    return { results: [] };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    // Databricks returns tabular results - normalize based on schema
    return [];
  }
}

/**
 * Generic REST API Connector - For direct API calls when no MCP exists
 * 
 * This is the fallback connector for any REST API integration.
 */
export class RestAPIConnector extends BaseConnector {
  readonly sourceId: string;
  readonly registration: DataSourceRegistration;

  constructor(config: {
    source_id: string;
    source_name: string;
    api_base_url: string;
    auth_type: 'bearer' | 'api_key' | 'basic';
    token_env_var: string;
    entity_types: SecurityEntity['entity_type'][];
    operations: DataSourceRegistration['capabilities']['operations'];
  }) {
    super();
    this.sourceId = config.source_id;
    this.registration = {
      source_id: config.source_id,
      source_name: config.source_name,
      connector_type: 'rest_api',
      capabilities: {
        entity_types: config.entity_types,
        operations: config.operations,
        query_patterns: [],
        data_retention_days: 30,
        real_time: true,
      },
      connection: {
        api_base_url: config.api_base_url,
        api_auth: { type: config.auth_type, token_env_var: config.token_env_var },
        timeout_ms: 30000,
        retry_count: 3,
        circuit_breaker_threshold: 5,
      },
      health: {
        status: 'unknown',
        last_check: new Date().toISOString(),
        latency_p50_ms: 0,
        latency_p99_ms: 0,
        error_rate_percent: 0,
        circuit_breaker_state: 'closed',
        available_operations: config.operations.map(o => o.operation_id),
        degraded_operations: [],
      },
      data_classification: 'internal',
      owner_team: 'security-engineering',
      sla_response_ms: 5000,
      registered_at: new Date().toISOString(),
    };
  }

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();
    try {
      // Generic REST API call
      // In production: const response = await fetch(`${this.registration.connection.api_base_url}/${request.operation_id}`, { ... });
      const rawData: Record<string, unknown> = {};
      const entities = this.normalize(rawData, request.operation_id);
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(request, `REST API call failed: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    // Generic normalizer - override per API integration
    return [];
  }
}
