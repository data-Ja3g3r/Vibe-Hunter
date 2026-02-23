/**
 * Correlation Engine - Cross-Source Entity Correlation & Temporal Reasoning
 * 
 * This engine takes raw entities from multiple sources and:
 * 1. Normalizes them into the canonical entity model
 * 2. Finds cross-source matches (same host in Falcon + KQL)
 * 3. Builds entity relationships
 * 4. Performs temporal analysis
 * 5. Detects anomalies
 * 
 * This is where the real intelligence happens.
 */

import {
  SecurityEntity,
  HostEntity,
  IdentityEntity,
  DetectionEntity,
  SessionEntity,
  NetworkIndicator,
  EntityRelationship,
  TimeRange,
} from '../models/entities';
import {
  CorrelationResult,
  EntityGraphNode,
  CrossSourceLink,
  TemporalChain,
  TemporalEvent,
  Anomaly,
  StepResult,
} from '../models/investigation';

export class CorrelationEngine {

  // ─── Main Correlation Entry Point ────────────────────────

  correlate(stepResults: StepResult[], strategy: string): CorrelationResult {
    // 1. Collect all entities from all step results
    const allEntities = this.collectEntities(stepResults);
    const allRelationships = this.collectRelationships(stepResults);

    // 2. Deduplicate and merge entities from different sources
    const mergedEntities = this.deduplicateEntities(allEntities);

    // 3. Find cross-source links
    const crossSourceLinks = this.findCrossSourceLinks(allEntities);

    // 4. Infer additional relationships
    const inferredRelationships = this.inferRelationships(mergedEntities, crossSourceLinks);
    const allRels = [...allRelationships, ...inferredRelationships];

    // 5. Build entity graph
    const entityGraph = this.buildEntityGraph(mergedEntities, allRels);

    // 6. Perform temporal analysis
    const temporalChains = this.analyzeTemporalPatterns(mergedEntities, allRels);

    // 7. Detect anomalies
    const anomalies = this.detectAnomalies(mergedEntities, allRels, temporalChains);

    return {
      correlation_id: `corr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      execution_id: '', // Set by caller
      entity_graph: entityGraph,
      cross_source_links: crossSourceLinks,
      temporal_chains: temporalChains,
      anomalies,
    };
  }

  // ─── Entity Collection ───────────────────────────────────

  private collectEntities(stepResults: StepResult[]): SecurityEntity[] {
    return stepResults
      .filter(r => r.status === 'success' || r.status === 'partial')
      .flatMap(r => r.entities_found);
  }

  private collectRelationships(stepResults: StepResult[]): EntityRelationship[] {
    return stepResults
      .filter(r => r.status === 'success' || r.status === 'partial')
      .flatMap(r => r.relationships_found);
  }

  // ─── Entity Deduplication ────────────────────────────────

  private deduplicateEntities(entities: SecurityEntity[]): SecurityEntity[] {
    const seen = new Map<string, SecurityEntity>();

    for (const entity of entities) {
      const key = this.entityFingerprint(entity);
      const existing = seen.get(key);

      if (existing) {
        // Merge: keep the one with more data, merge raw_ids
        seen.set(key, this.mergeEntities(existing, entity));
      } else {
        seen.set(key, entity);
      }
    }

    return Array.from(seen.values());
  }

  private entityFingerprint(entity: SecurityEntity): string {
    switch (entity.entity_type) {
      case 'host': {
        const h = entity as HostEntity;
        return `host:${(h.hostname || h.fqdn || h.ip_addresses?.[0] || h.agent_id || h.id).toLowerCase()}`;
      }
      case 'identity': {
        const i = entity as IdentityEntity;
        return `identity:${(i.upn || i.email || i.username || i.id).toLowerCase()}`;
      }
      case 'detection': {
        const d = entity as DetectionEntity;
        return `detection:${d.id}:${d.source}`;
      }
      case 'session': {
        const s = entity as SessionEntity;
        return `session:${s.identity_id}:${s.source_ip}:${s.timestamp.observed}`;
      }
      case 'network_indicator': {
        const n = entity as NetworkIndicator;
        return `indicator:${n.indicator_type}:${n.value.toLowerCase()}`;
      }
      default:
        return `${entity.entity_type}:${entity.id}`;
    }
  }

  private mergeEntities(a: SecurityEntity, b: SecurityEntity): SecurityEntity {
    // Merge raw_ids from both sources
    const mergedRawIds = { ...a.raw_ids, ...b.raw_ids };

    // Simple merge: prefer a's fields, but fill in nulls from b
    const merged = { ...b, ...a, raw_ids: mergedRawIds };

    // If b has a field that a doesn't, use it
    for (const [key, value] of Object.entries(b)) {
      if ((merged as any)[key] === undefined || (merged as any)[key] === null) {
        (merged as any)[key] = value;
      }
    }

    return merged;
  }

  // ─── Cross-Source Link Detection ─────────────────────────

  private findCrossSourceLinks(entities: SecurityEntity[]): CrossSourceLink[] {
    const links: CrossSourceLink[] = [];

    // Group entities by type
    const byType = new Map<string, SecurityEntity[]>();
    for (const entity of entities) {
      const group = byType.get(entity.entity_type) || [];
      group.push(entity);
      byType.set(entity.entity_type, group);
    }

    // For each entity type, find cross-source matches
    for (const [type, typeEntities] of byType) {
      for (let i = 0; i < typeEntities.length; i++) {
        for (let j = i + 1; j < typeEntities.length; j++) {
          const a = typeEntities[i];
          const b = typeEntities[j];

          // Only link entities from different sources
          if (a.source === b.source) continue;

          const matchResult = this.entityMatch(a, b);
          if (matchResult.matched) {
            links.push({
              link_id: `link-${Date.now()}-${links.length}`,
              entity_a_id: a.id,
              entity_a_source: a.source,
              entity_b_id: b.id,
              entity_b_source: b.source,
              link_type: matchResult.link_type,
              confidence: matchResult.confidence,
              evidence: matchResult.evidence,
            });
          }
        }
      }
    }

    // Cross-type links: host ↔ identity via session
    const hosts = (byType.get('host') || []) as HostEntity[];
    const identities = (byType.get('identity') || []) as IdentityEntity[];
    const sessions = (byType.get('session') || []) as SessionEntity[];

    for (const session of sessions) {
      // Link session's identity to host
      if (session.identity_id && session.host_id) {
        const matchingHost = hosts.find(h => h.id === session.host_id || h.ip_addresses?.includes(session.destination_ip || ''));
        const matchingIdentity = identities.find(i => i.id === session.identity_id || i.username === session.identity_id);

        if (matchingHost && matchingIdentity && matchingHost.source !== matchingIdentity.source) {
          links.push({
            link_id: `link-session-${Date.now()}-${links.length}`,
            entity_a_id: matchingIdentity.id,
            entity_a_source: matchingIdentity.source,
            entity_b_id: matchingHost.id,
            entity_b_source: matchingHost.source,
            link_type: 'session_link',
            confidence: 85,
            evidence: [`Session ${session.id} connects identity to host via ${session.session_type}`],
          });
        }
      }
    }

    return links;
  }

  private entityMatch(a: SecurityEntity, b: SecurityEntity): { matched: boolean; confidence: number; link_type: string; evidence: string[] } {
    if (a.entity_type !== b.entity_type) {
      return { matched: false, confidence: 0, link_type: '', evidence: [] };
    }

    switch (a.entity_type) {
      case 'host': {
        const ha = a as HostEntity;
        const hb = b as HostEntity;
        
        if (ha.hostname && hb.hostname && ha.hostname.toLowerCase() === hb.hostname.toLowerCase()) {
          return { matched: true, confidence: 95, link_type: 'same_host', evidence: [`Hostname match: ${ha.hostname}`] };
        }
        if (ha.fqdn && hb.fqdn && ha.fqdn.toLowerCase() === hb.fqdn.toLowerCase()) {
          return { matched: true, confidence: 98, link_type: 'same_host', evidence: [`FQDN match: ${ha.fqdn}`] };
        }
        const commonIPs = ha.ip_addresses?.filter(ip => hb.ip_addresses?.includes(ip)) || [];
        if (commonIPs.length > 0) {
          return { matched: true, confidence: 80, link_type: 'same_host', evidence: [`IP match: ${commonIPs.join(', ')}`] };
        }
        break;
      }
      case 'identity': {
        const ia = a as IdentityEntity;
        const ib = b as IdentityEntity;

        if (ia.upn && ib.upn && ia.upn.toLowerCase() === ib.upn.toLowerCase()) {
          return { matched: true, confidence: 98, link_type: 'same_identity', evidence: [`UPN match: ${ia.upn}`] };
        }
        if (ia.email && ib.email && ia.email.toLowerCase() === ib.email.toLowerCase()) {
          return { matched: true, confidence: 95, link_type: 'same_identity', evidence: [`Email match: ${ia.email}`] };
        }
        if (ia.username && ib.username && ia.username.toLowerCase() === ib.username.toLowerCase()) {
          return { matched: true, confidence: 75, link_type: 'same_identity', evidence: [`Username match: ${ia.username} (lower confidence - usernames may not be globally unique)`] };
        }
        break;
      }
      case 'network_indicator': {
        const na = a as NetworkIndicator;
        const nb = b as NetworkIndicator;

        if (na.indicator_type === nb.indicator_type && na.value.toLowerCase() === nb.value.toLowerCase()) {
          return { matched: true, confidence: 99, link_type: 'same_indicator', evidence: [`${na.indicator_type} match: ${na.value}`] };
        }
        break;
      }
    }

    return { matched: false, confidence: 0, link_type: '', evidence: [] };
  }

  // ─── Relationship Inference ──────────────────────────────

  private inferRelationships(entities: SecurityEntity[], links: CrossSourceLink[]): EntityRelationship[] {
    const relationships: EntityRelationship[] = [];

    // Detections → Hosts
    const detections = entities.filter(e => e.entity_type === 'detection') as DetectionEntity[];
    const hosts = entities.filter(e => e.entity_type === 'host') as HostEntity[];

    for (const detection of detections) {
      for (const hostId of detection.related_host_ids || []) {
        const host = hosts.find(h => h.id === hostId || h.hostname === hostId);
        if (host) {
          relationships.push({
            source_entity_id: detection.id,
            source_entity_type: 'detection',
            target_entity_id: host.id,
            target_entity_type: 'host',
            relationship_type: 'detected_on',
            confidence: 95,
            evidence: [`Detection "${detection.title}" fired on host ${host.hostname || host.id}`],
            source: detection.source,
          });
        }
      }
    }

    // Sessions → Identities + Hosts
    const sessions = entities.filter(e => e.entity_type === 'session') as SessionEntity[];
    const identities = entities.filter(e => e.entity_type === 'identity') as IdentityEntity[];

    for (const session of sessions) {
      if (session.identity_id) {
        const identity = identities.find(i => i.id === session.identity_id || i.username === session.identity_id);
        if (identity) {
          relationships.push({
            source_entity_id: identity.id,
            source_entity_type: 'identity',
            target_entity_id: session.id,
            target_entity_type: 'session',
            relationship_type: 'authenticated_from',
            confidence: 90,
            evidence: [`${identity.username || identity.email} authenticated via ${session.session_type}`],
            source: session.source,
          });
        }
      }
    }

    return relationships;
  }

  // ─── Entity Graph Building ───────────────────────────────

  private buildEntityGraph(entities: SecurityEntity[], relationships: EntityRelationship[]): EntityGraphNode[] {
    const nodes: EntityGraphNode[] = entities.map(entity => ({
      entity,
      connections: [],
      centrality_score: 0,
      sources: [entity.source],
    }));

    // Build adjacency
    for (const rel of relationships) {
      const sourceNode = nodes.find(n => n.entity.id === rel.source_entity_id);
      const targetNode = nodes.find(n => n.entity.id === rel.target_entity_id);

      if (sourceNode && targetNode) {
        sourceNode.connections.push({ entity_id: targetNode.entity.id, relationship: rel });
        targetNode.connections.push({ entity_id: sourceNode.entity.id, relationship: rel });
      }
    }

    // Calculate centrality (simplified degree centrality)
    const maxConnections = Math.max(...nodes.map(n => n.connections.length), 1);
    for (const node of nodes) {
      node.centrality_score = node.connections.length / maxConnections;
    }

    return nodes;
  }

  // ─── Temporal Analysis ───────────────────────────────────

  private analyzeTemporalPatterns(entities: SecurityEntity[], relationships: EntityRelationship[]): TemporalChain[] {
    const chains: TemporalChain[] = [];

    // Extract timestamped events from entities
    const events: TemporalEvent[] = [];

    for (const entity of entities) {
      if (entity.entity_type === 'detection') {
        const d = entity as DetectionEntity;
        events.push({
          entity_id: d.id,
          entity_type: 'detection',
          event_type: d.tactic || 'detection',
          timestamp: d.timestamp.observed,
          source: d.source,
          description: `${d.severity} detection: ${d.title}`,
        });
      }
      if (entity.entity_type === 'session') {
        const s = entity as SessionEntity;
        events.push({
          entity_id: s.id,
          entity_type: 'session',
          event_type: s.session_type,
          timestamp: s.timestamp.observed,
          source: s.source,
          description: `${s.status} ${s.session_type} from ${s.source_ip || 'unknown'}`,
        });
      }
    }

    // Sort by timestamp
    events.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

    if (events.length < 2) return chains;

    // Find temporal chains using sliding window
    const windowMs = 3600000; // 1 hour windows
    let windowStart = 0;

    while (windowStart < events.length) {
      const windowEvents: TemporalEvent[] = [events[windowStart]];
      const startTime = new Date(events[windowStart].timestamp).getTime();

      let j = windowStart + 1;
      while (j < events.length && new Date(events[j].timestamp).getTime() - startTime <= windowMs) {
        windowEvents.push(events[j]);
        j++;
      }

      if (windowEvents.length >= 2) {
        const pattern = windowEvents.map(e => e.event_type).join(' -> ');
        chains.push({
          chain_id: `chain-${chains.length}`,
          events: windowEvents,
          time_span: {
            start: windowEvents[0].timestamp,
            end: windowEvents[windowEvents.length - 1].timestamp,
          },
          pattern,
          confidence: Math.min(90, 50 + windowEvents.length * 10),
        });
      }

      windowStart = j > windowStart + 1 ? j : windowStart + 1;
    }

    return chains;
  }

  // ─── Anomaly Detection ───────────────────────────────────

  private detectAnomalies(
    entities: SecurityEntity[],
    relationships: EntityRelationship[],
    chains: TemporalChain[]
  ): Anomaly[] {
    const anomalies: Anomaly[] = [];

    // 1. Geographic anomaly: logins from unusual locations
    const sessions = entities.filter(e => e.entity_type === 'session') as SessionEntity[];
    const sessionsByIdentity = new Map<string, SessionEntity[]>();
    for (const s of sessions) {
      const key = s.identity_id || 'unknown';
      const list = sessionsByIdentity.get(key) || [];
      list.push(s);
      sessionsByIdentity.set(key, list);
    }

    for (const [identityId, identitySessions] of sessionsByIdentity) {
      const countries = new Set(identitySessions.map(s => s.source_geo?.country_code).filter(Boolean));
      if (countries.size > 2) {
        anomalies.push({
          anomaly_id: `anomaly-geo-${identityId}`,
          type: 'geographic',
          description: `Identity ${identityId} has sessions from ${countries.size} different countries: ${Array.from(countries).join(', ')}`,
          affected_entities: [identityId],
          observed_value: `${countries.size} countries`,
          baseline_value: '1-2 countries',
          deviation_score: Math.min(100, countries.size * 25),
          source: 'correlation_engine',
        });
      }
    }

    // 2. Temporal anomaly: high velocity of events
    for (const chain of chains) {
      if (chain.events.length > 5) {
        const spanMs = new Date(chain.time_span.end).getTime() - new Date(chain.time_span.start).getTime();
        const eventsPerMinute = chain.events.length / (spanMs / 60000);

        if (eventsPerMinute > 10) {
          anomalies.push({
            anomaly_id: `anomaly-velocity-${chain.chain_id}`,
            type: 'volumetric',
            description: `High event velocity: ${eventsPerMinute.toFixed(1)} events/minute in pattern "${chain.pattern}"`,
            affected_entities: chain.events.map(e => e.entity_id),
            observed_value: `${eventsPerMinute.toFixed(1)} events/min`,
            baseline_value: '< 2 events/min',
            deviation_score: Math.min(100, eventsPerMinute * 5),
            source: 'correlation_engine',
          });
        }
      }
    }

    // 3. Behavioral anomaly: failed auth followed by success from different IP
    for (const [identityId, identitySessions] of sessionsByIdentity) {
      const sorted = [...identitySessions].sort((a, b) =>
        new Date(a.timestamp.observed).getTime() - new Date(b.timestamp.observed).getTime()
      );

      for (let i = 0; i < sorted.length - 1; i++) {
        if (sorted[i].status === 'failure' && sorted[i + 1].status === 'success') {
          if (sorted[i].source_ip !== sorted[i + 1].source_ip) {
            anomalies.push({
              anomaly_id: `anomaly-auth-${identityId}-${i}`,
              type: 'behavioral',
              description: `Failed auth from ${sorted[i].source_ip} followed by success from different IP ${sorted[i + 1].source_ip}`,
              affected_entities: [identityId],
              deviation_score: 75,
              source: 'correlation_engine',
            });
          }
        }
      }
    }

    return anomalies;
  }
}
