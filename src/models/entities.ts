/**
 * Enterprise Internal Hunting MCP - Vendor-Neutral Entity Models
 * 
 * These are the canonical security entities that ALL vendor data
 * gets normalized into. This is the lingua franca of the correlation engine.
 * 
 * Design principle: Every field is optional because not every source
 * provides every field. The correlation engine works with partial entities.
 */

// ─── Temporal ────────────────────────────────────────────────

export interface TimeRange {
  start: string;  // ISO 8601
  end: string;    // ISO 8601
}

export interface Timestamp {
  observed: string;        // When the event was seen
  ingested?: string;       // When it hit the data plane
  source_generated?: string; // When the source created it
}

// ─── Core Security Entities ──────────────────────────────────

export interface HostEntity {
  entity_type: 'host';
  id: string;                    // Canonical host ID (SHA256 of hostname+domain)
  hostname?: string;
  fqdn?: string;
  ip_addresses?: string[];
  mac_addresses?: string[];
  os_type?: 'windows' | 'linux' | 'macos' | 'ios' | 'android' | 'other';
  os_version?: string;
  agent_id?: string;             // EDR agent ID (Falcon AID, Defender Device ID, etc.)
  domain?: string;
  ou?: string;                   // Organizational unit
  asset_criticality?: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  tags?: string[];
  first_seen?: string;
  last_seen?: string;
  source: string;                // Which connector provided this
  raw_ids: Record<string, string>; // Vendor-specific IDs: { falcon_aid: "...", defender_id: "..." }
}

export interface IdentityEntity {
  entity_type: 'identity';
  id: string;                     // Canonical identity ID
  username?: string;
  email?: string;
  upn?: string;                   // User Principal Name
  display_name?: string;
  department?: string;
  title?: string;
  manager?: string;
  account_type?: 'user' | 'service' | 'admin' | 'shared' | 'external' | 'unknown';
  risk_level?: 'critical' | 'high' | 'medium' | 'low' | 'none';
  status?: 'active' | 'suspended' | 'locked' | 'deprovisioned';
  mfa_enrolled?: boolean;
  groups?: string[];
  privileged?: boolean;
  first_seen?: string;
  last_seen?: string;
  source: string;
  raw_ids: Record<string, string>; // { okta_id: "...", entra_id: "...", ad_sid: "..." }
}

export interface DetectionEntity {
  entity_type: 'detection';
  id: string;                     // Canonical detection ID
  title: string;
  description?: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  confidence?: number;            // 0-100
  tactic?: string;               // MITRE ATT&CK tactic
  technique?: string;            // MITRE ATT&CK technique ID (e.g., T1059.001)
  technique_name?: string;
  status?: 'new' | 'in_progress' | 'resolved' | 'false_positive' | 'true_positive';
  assigned_to?: string;
  related_host_ids?: string[];
  related_identity_ids?: string[];
  related_indicator_ids?: string[];
  timestamp: Timestamp;
  source: string;
  raw_ids: Record<string, string>; // { falcon_detection_id: "...", sentinel_incident_id: "..." }
}

export interface SessionEntity {
  entity_type: 'session';
  id: string;
  identity_id?: string;          // Links to IdentityEntity
  host_id?: string;              // Links to HostEntity
  session_type: 'authentication' | 'network' | 'application' | 'vpn' | 'rdp' | 'ssh' | 'other';
  source_ip?: string;
  source_geo?: GeoLocation;
  destination_ip?: string;
  destination_port?: number;
  protocol?: string;
  status: 'success' | 'failure' | 'mfa_challenge' | 'denied' | 'suspicious';
  auth_method?: string;          // password, mfa, sso, certificate, etc.
  application?: string;
  user_agent?: string;
  risk_reasons?: string[];
  duration_seconds?: number;
  timestamp: Timestamp;
  source: string;
  raw_ids: Record<string, string>;
}

export interface NetworkIndicator {
  entity_type: 'network_indicator';
  id: string;
  indicator_type: 'ip' | 'domain' | 'url' | 'hash_md5' | 'hash_sha1' | 'hash_sha256' | 'email' | 'file_path';
  value: string;
  threat_type?: string;          // malware, phishing, c2, etc.
  confidence?: number;           // 0-100
  reputation?: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  first_seen?: string;
  last_seen?: string;
  related_detections?: string[];
  tags?: string[];
  source: string;
  raw_ids: Record<string, string>;
}

export interface ApplicationEntity {
  entity_type: 'application';
  id: string;
  name: string;
  vendor?: string;
  category?: 'saas' | 'internal' | 'cloud_infrastructure' | 'security' | 'productivity' | 'other';
  risk_level?: 'critical' | 'high' | 'medium' | 'low';
  sanctioned?: boolean;
  url?: string;
  related_identity_ids?: string[];
  source: string;
  raw_ids: Record<string, string>;
}

export interface DataAssetEntity {
  entity_type: 'data_asset';
  id: string;
  name: string;
  asset_type: 'file' | 'database' | 'bucket' | 'share' | 'repository' | 'email' | 'other';
  classification?: 'public' | 'internal' | 'confidential' | 'restricted';
  location?: string;
  owner?: string;
  access_count?: number;
  last_accessed?: string;
  source: string;
  raw_ids: Record<string, string>;
}

// ─── GeoLocation ─────────────────────────────────────────────

export interface GeoLocation {
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  asn?: string;
  isp?: string;
}

// ─── Union Type ──────────────────────────────────────────────

export type SecurityEntity =
  | HostEntity
  | IdentityEntity
  | DetectionEntity
  | SessionEntity
  | NetworkIndicator
  | ApplicationEntity
  | DataAssetEntity;

// ─── Entity Relationships ────────────────────────────────────

export interface EntityRelationship {
  source_entity_id: string;
  source_entity_type: SecurityEntity['entity_type'];
  target_entity_id: string;
  target_entity_type: SecurityEntity['entity_type'];
  relationship_type: 'authenticated_from' | 'executed_on' | 'connected_to' | 'accessed' 
    | 'owns' | 'member_of' | 'detected_on' | 'resolved_to' | 'communicated_with' | 'lateral_movement';
  confidence: number;            // 0-100
  evidence: string[];            // Why we believe this relationship exists
  time_range?: TimeRange;
  source: string;
}

// ─── Entity Context (enriched view) ─────────────────────────

export interface EntityContext {
  entity: SecurityEntity;
  relationships: EntityRelationship[];
  related_entities: SecurityEntity[];
  activity_summary: {
    total_events: number;
    time_range: TimeRange;
    anomalies: string[];
    risk_score: number;           // 0-100
  };
  sources_consulted: string[];
  last_enriched: string;
}
