/**
 * Connector Base - Abstract base for all data source connectors
 * 
 * Every connector (MCP or REST API) implements this interface.
 * This is the contract that makes MCPs and APIs interchangeable.
 */

import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity, EntityRelationship } from '../models/entities';

export interface IConnector {
  readonly sourceId: string;
  readonly registration: DataSourceRegistration;
  
  /** Execute an operation against this data source */
  execute(request: ConnectorRequest): Promise<ConnectorResponse>;
  
  /** Health check */
  healthCheck(): Promise<{ healthy: boolean; latency_ms: number; message: string }>;
  
  /** Normalize raw vendor data into canonical entities */
  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[];
}

/**
 * Base connector class with common functionality
 */
export abstract class BaseConnector implements IConnector {
  abstract readonly sourceId: string;
  abstract readonly registration: DataSourceRegistration;

  abstract execute(request: ConnectorRequest): Promise<ConnectorResponse>;
  abstract normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[];

  async healthCheck(): Promise<{ healthy: boolean; latency_ms: number; message: string }> {
    const start = Date.now();
    try {
      // Default: try a lightweight operation
      const response = await this.execute({
        source_id: this.sourceId,
        operation_id: 'health_check',
        parameters: {},
        timeout_ms: 5000,
        correlation_id: `health-${Date.now()}`,
      });
      return {
        healthy: response.status === 'success',
        latency_ms: Date.now() - start,
        message: response.status === 'success' ? 'OK' : `Degraded: ${response.error?.message}`,
      };
    } catch (err) {
      return {
        healthy: false,
        latency_ms: Date.now() - start,
        message: `Health check failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  protected buildSuccessResponse(
    request: ConnectorRequest,
    entities: SecurityEntity[],
    rawData?: Record<string, unknown>,
    latencyMs?: number
  ): ConnectorResponse {
    return {
      source_id: this.sourceId,
      operation_id: request.operation_id,
      status: 'success',
      entities,
      raw_data: rawData,
      metadata: {
        latency_ms: latencyMs || 0,
        result_count: entities.length,
        truncated: false,
        data_freshness: 'real-time',
      },
      correlation_id: request.correlation_id,
    };
  }

  protected buildErrorResponse(
    request: ConnectorRequest,
    error: string,
    retryable: boolean = false
  ): ConnectorResponse {
    return {
      source_id: this.sourceId,
      operation_id: request.operation_id,
      status: 'error',
      entities: [],
      metadata: {
        latency_ms: 0,
        result_count: 0,
        truncated: false,
        data_freshness: 'unknown',
      },
      error: {
        code: 'CONNECTOR_ERROR',
        message: error,
        retryable,
      },
      correlation_id: request.correlation_id,
    };
  }
}
