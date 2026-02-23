/**
 * Enterprise Internal Hunting MCP - Connector & Source Models
 * 
 * Defines the abstraction layer that treats MCP servers and REST APIs
 * as interchangeable data-plane connectors.
 */

import { SecurityEntity } from './entities';

// ─── Source Registry ─────────────────────────────────────────

export type ConnectorType = 'mcp' | 'rest_api' | 'database' | 'graphql' | 'grpc';

export interface DataSourceRegistration {
  source_id: string;             // Unique ID: "falcon-mcp", "okta-api", "kql-mcp"
  source_name: string;           // Human name: "CrowdStrike Falcon"
  connector_type: ConnectorType;
  
  // What this source provides
  capabilities: SourceCapabilities;
  
  // Connection config
  connection: ConnectionConfig;
  
  // Health & status
  health: SourceHealth;
  
  // Governance
  data_classification: 'public' | 'internal' | 'confidential' | 'restricted';
  owner_team: string;
  sla_response_ms: number;
  
  // Metadata
  registered_at: string;
  last_heartbeat?: string;
  version?: string;
}

export interface SourceCapabilities {
  // What entity types this source can provide
  entity_types: SecurityEntity['entity_type'][];
  
  // What operations it supports
  operations: SourceOperation[];
  
  // What query patterns it supports
  query_patterns: QueryPattern[];
  
  // Coverage info
  data_retention_days: number;
  real_time: boolean;
  batch_delay_seconds?: number;
  
  // Rate limits
  rate_limit_per_minute?: number;
  max_result_size?: number;
}

export interface SourceOperation {
  operation_id: string;          // "get_detections", "search_hosts", "query_logs"
  description: string;
  input_schema: Record<string, unknown>;  // JSON Schema of input parameters
  output_entity_types: SecurityEntity['entity_type'][];
  supports_time_range: boolean;
  supports_pagination: boolean;
  estimated_latency_ms: number;
}

export interface QueryPattern {
  pattern_id: string;
  description: string;           // "Lookup by hostname", "Search by IP range"
  entity_input_type: string;     // What entity type to query by
  entity_output_types: string[]; // What it returns
  example: string;               // Example query/parameters
}

export interface ConnectionConfig {
  // For MCP connectors
  mcp_server_url?: string;
  mcp_transport?: 'stdio' | 'sse' | 'streamable-http';
  mcp_auth?: MCPAuthConfig;
  
  // For REST API connectors
  api_base_url?: string;
  api_auth?: APIAuthConfig;
  api_headers?: Record<string, string>;
  
  // For database connectors
  db_connection_string?: string;
  db_type?: 'sqlite' | 'postgres' | 'mysql';
  
  // Common
  timeout_ms: number;
  retry_count: number;
  circuit_breaker_threshold: number;  // Failures before opening circuit
}

export interface MCPAuthConfig {
  type: 'none' | 'bearer' | 'api_key' | 'oauth2' | 'mtls';
  token_env_var?: string;        // Environment variable holding the token
  oauth2_config?: {
    token_url: string;
    client_id_env_var: string;
    client_secret_env_var: string;
    scope: string;
  };
}

export interface APIAuthConfig {
  type: 'bearer' | 'api_key' | 'basic' | 'oauth2' | 'custom_header';
  token_env_var?: string;
  header_name?: string;
  header_prefix?: string;        // "Bearer", "Token", etc.
  oauth2_config?: {
    token_url: string;
    client_id_env_var: string;
    client_secret_env_var: string;
    scope: string;
    grant_type: string;
  };
}

// ─── Source Health ────────────────────────────────────────────

export interface SourceHealth {
  status: 'healthy' | 'degraded' | 'unhealthy' | 'unknown';
  last_check: string;
  latency_p50_ms: number;
  latency_p99_ms: number;
  error_rate_percent: number;
  circuit_breaker_state: 'closed' | 'half_open' | 'open';
  available_operations: string[];
  degraded_operations: string[];
}

// ─── Source Selection ────────────────────────────────────────

export interface SourceSelectionRequest {
  intent_type: string;
  required_entity_types: SecurityEntity['entity_type'][];
  preferred_sources?: string[];
  excluded_sources?: string[];
  time_range_required: boolean;
  max_latency_ms?: number;
  min_confidence?: number;
}

export interface SourceSelectionResult {
  selected_sources: SelectedSource[];
  rejected_sources: RejectedSource[];
  selection_reasoning: string;
  coverage_assessment: {
    entity_types_covered: string[];
    entity_types_uncovered: string[];
    estimated_total_latency_ms: number;
  };
}

export interface SelectedSource {
  source_id: string;
  source_name: string;
  connector_type: ConnectorType;
  selection_reason: string;
  operations_to_use: string[];
  priority: number;              // 1 = primary, 2 = secondary/enrichment
  expected_latency_ms: number;
}

export interface RejectedSource {
  source_id: string;
  rejection_reason: string;
}

// ─── Connector Interface ─────────────────────────────────────

export interface ConnectorRequest {
  source_id: string;
  operation_id: string;
  parameters: Record<string, unknown>;
  timeout_ms: number;
  correlation_id: string;        // For tracing
}

export interface ConnectorResponse {
  source_id: string;
  operation_id: string;
  status: 'success' | 'partial' | 'error' | 'timeout';
  entities: SecurityEntity[];
  raw_data?: Record<string, unknown>;
  metadata: {
    latency_ms: number;
    result_count: number;
    truncated: boolean;
    data_freshness: string;
  };
  error?: {
    code: string;
    message: string;
    retryable: boolean;
  };
  correlation_id: string;
}
