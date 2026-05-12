/**
 * Investigation Planner - Converts Intent to Deterministic Investigation Plans
 * 
 * This is the AI-assisted planning layer. It takes a natural language
 * security question and produces a structured, executable investigation plan.
 * 
 * The planner is deterministic in structure but uses AI for:
 * - Entity extraction from natural language
 * - Investigation type classification
 * - Hypothesis generation
 * - Source selection reasoning
 */

import {
  HuntIntent,
  ParsedEntity,
  InvestigationType,
  InvestigationScope,
  InvestigationPlan,
  InvestigationStep,
  StepDependency,
  DataFlowMapping,
} from '../models/investigation';
import { SourceRegistry } from './source-registry';
import { TimeRange, SecurityEntity } from '../models/entities';

export class InvestigationPlanner {
  private registry: SourceRegistry;

  constructor(registry: SourceRegistry) {
    this.registry = registry;
  }

  // ─── Main Planning Entry Point ───────────────────────────

  createPlan(rawQuery: string, overrides?: Partial<HuntIntent>): InvestigationPlan {
    // Step 1: Parse intent from natural language
    const intent = this.parseIntent(rawQuery, overrides);

    // Step 2: Select data sources based on intent
    const sourceSelection = this.registry.selectSources({
      intent_type: intent.investigation_type,
      required_entity_types: intent.scope.entity_types,
      preferred_sources: intent.scope.data_sources.length > 0 ? intent.scope.data_sources : undefined,
      time_range_required: true,
    });

    // Step 3: Generate investigation steps
    const steps = this.generateSteps(intent, sourceSelection.selected_sources.map(s => s.source_id));

    // Step 4: Build dependency graph
    const dependencies = this.buildDependencies(steps);

    // Step 5: Identify parallel groups
    const parallelGroups = this.identifyParallelGroups(steps, dependencies);

    const plan: InvestigationPlan = {
      plan_id: `plan-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      intent,
      created_at: new Date().toISOString(),
      steps,
      estimated_duration_seconds: this.estimateDuration(steps),
      required_sources: sourceSelection.selected_sources.filter(s => s.priority === 1).map(s => s.source_id),
      optional_sources: sourceSelection.selected_sources.filter(s => s.priority === 2).map(s => s.source_id),
      dependencies,
      parallel_groups: parallelGroups,
    };

    return plan;
  }

  // ─── Intent Parsing ──────────────────────────────────────

  parseIntent(rawQuery: string, overrides?: Partial<HuntIntent>): HuntIntent {
    const entities = this.extractEntities(rawQuery);
    const investigationType = overrides?.investigation_type || this.classifyInvestigation(rawQuery);
    const urgency = overrides?.urgency || this.assessUrgency(rawQuery, entities);
    const scope = overrides?.scope || this.determineScope(rawQuery, entities, investigationType);

    return {
      raw_query: rawQuery,
      parsed_entities: entities,
      investigation_type: investigationType,
      urgency,
      scope,
    };
  }

  private extractEntities(query: string): ParsedEntity[] {
    const entities: ParsedEntity[] = [];
    const q = query.toLowerCase();

    // IP addresses
    const ipRegex = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
    let match;
    while ((match = ipRegex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'ip', confidence: 95 });
    }

    // Hostnames (patterns like WORKSTATION-01, SRV-DC-01)
    const hostRegex = /\b([A-Z][A-Z0-9]+-[A-Z0-9-]+)\b/g;
    while ((match = hostRegex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'hostname', confidence: 80 });
    }

    // Email addresses
    const emailRegex = /\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g;
    while ((match = emailRegex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'email', confidence: 95 });
    }

    // Usernames (patterns like jsmith, john.smith)
    const usernamePatterns = /\b(?:user|username|account|identity)\s+["']?([a-zA-Z][a-zA-Z0-9._-]+)["']?\b/gi;
    while ((match = usernamePatterns.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'username', confidence: 85 });
    }

    // SHA256 hashes
    const sha256Regex = /\b([a-fA-F0-9]{64})\b/g;
    while ((match = sha256Regex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'hash', confidence: 99 });
    }

    // MD5 hashes
    const md5Regex = /\b([a-fA-F0-9]{32})\b/g;
    while ((match = md5Regex.exec(query)) !== null) {
      // Avoid matching UUIDs
      if (!query.includes('-')) {
        entities.push({ value: match[1], type: 'hash', confidence: 90 });
      }
    }

    // MITRE techniques
    const mitreRegex = /\b(T\d{4}(?:\.\d{3})?)\b/g;
    while ((match = mitreRegex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'mitre_technique', confidence: 95 });
    }

    // Domain names
    const domainRegex = /\b(?:domain|dns)\s+["']?([a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})["']?\b/gi;
    while ((match = domainRegex.exec(query)) !== null) {
      entities.push({ value: match[1], type: 'domain', confidence: 85 });
    }

    return entities;
  }

  private classifyInvestigation(query: string): InvestigationType {
    const q = query.toLowerCase();

    // Keywords → investigation type mapping
    const classifiers: { keywords: string[]; type: InvestigationType }[] = [
      { keywords: ['is this alert real', 'triage', 'false positive', 'true positive', 'validate alert'], type: 'alert_triage' },
      { keywords: ['hunt for', 'find evidence', 'look for signs', 'search for', 'sweep', 'proactive'], type: 'threat_hunt' },
      { keywords: ['what happened', 'investigate incident', 'timeline of', 'reconstruct', 'root cause'], type: 'incident_investigation' },
      { keywords: ['tell me about', 'context for', 'what do we know', 'enrich', 'who is', 'what is'], type: 'entity_enrichment' },
      { keywords: ['part of a larger', 'attack chain', 'kill chain', 'progression', 'related attacks'], type: 'attack_chain_analysis' },
      { keywords: ['blast radius', 'impact', 'scope of', 'how far', 'what else was affected'], type: 'blast_radius' },
      { keywords: ['is this normal', 'baseline', 'unusual', 'anomal', 'compared to'], type: 'baseline_comparison' },
      { keywords: ['has this hash', 'ioc', 'indicator', 'been seen', 'check this ip', 'check this domain'], type: 'ioc_sweep' },
    ];

    for (const classifier of classifiers) {
      if (classifier.keywords.some(kw => q.includes(kw))) {
        return classifier.type;
      }
    }

    // Default: if entities look like IOCs, do a sweep; otherwise, generic hunt
    return 'threat_hunt';
  }

  private assessUrgency(query: string, entities: ParsedEntity[]): 'critical' | 'high' | 'medium' | 'low' {
    const q = query.toLowerCase();

    if (q.includes('active breach') || q.includes('ransomware') || q.includes('ongoing attack') || q.includes('data exfil')) {
      return 'critical';
    }
    if (q.includes('compromised') || q.includes('malware') || q.includes('c2') || q.includes('command and control')) {
      return 'high';
    }
    if (entities.some(e => e.type === 'hash' || e.type === 'mitre_technique')) {
      return 'high';
    }
    if (q.includes('suspicious') || q.includes('anomal') || q.includes('unusual')) {
      return 'medium';
    }
    return 'low';
  }

  private determineScope(
    query: string,
    entities: ParsedEntity[],
    investigationType: InvestigationType
  ): InvestigationScope {
    // Determine entity types needed based on investigation type
    const entityTypeMap: Record<InvestigationType, SecurityEntity['entity_type'][]> = {
      'alert_triage': ['detection', 'host', 'identity', 'session'],
      'threat_hunt': ['detection', 'host', 'identity', 'network_indicator', 'session'],
      'incident_investigation': ['detection', 'host', 'identity', 'session', 'network_indicator', 'application'],
      'entity_enrichment': ['host', 'identity', 'detection', 'session'],
      'attack_chain_analysis': ['detection', 'host', 'identity', 'session', 'network_indicator'],
      'blast_radius': ['host', 'identity', 'application', 'data_asset'],
      'baseline_comparison': ['identity', 'session', 'host'],
      'ioc_sweep': ['network_indicator', 'detection', 'host'],
    };

    // Determine time range based on urgency/type
    const timeRangeMap: Record<InvestigationType, number> = {
      'alert_triage': 24,
      'threat_hunt': 168,       // 7 days
      'incident_investigation': 720, // 30 days
      'entity_enrichment': 720,
      'attack_chain_analysis': 336, // 14 days
      'blast_radius': 168,
      'baseline_comparison': 720,
      'ioc_sweep': 2160,        // 90 days
    };

    const hoursBack = timeRangeMap[investigationType] || 168;
    const now = new Date();
    const start = new Date(now.getTime() - hoursBack * 60 * 60 * 1000);

    return {
      time_range: {
        start: start.toISOString(),
        end: now.toISOString(),
      },
      entity_types: entityTypeMap[investigationType] || ['detection', 'host', 'identity'],
      data_sources: [],  // Let source selection handle this
      max_depth: investigationType === 'blast_radius' ? 4 : 2,
    };
  }

  // ─── Step Generation ─────────────────────────────────────

  private generateSteps(intent: HuntIntent, availableSourceIds: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [];
    let sequence = 1;

    // Step generation strategy based on investigation type
    const strategies: Record<InvestigationType, () => InvestigationStep[]> = {
      'alert_triage': () => this.generateAlertTriageSteps(intent, availableSourceIds),
      'threat_hunt': () => this.generateThreatHuntSteps(intent, availableSourceIds),
      'incident_investigation': () => this.generateIncidentSteps(intent, availableSourceIds),
      'entity_enrichment': () => this.generateEnrichmentSteps(intent, availableSourceIds),
      'attack_chain_analysis': () => this.generateAttackChainSteps(intent, availableSourceIds),
      'blast_radius': () => this.generateBlastRadiusSteps(intent, availableSourceIds),
      'baseline_comparison': () => this.generateBaselineSteps(intent, availableSourceIds),
      'ioc_sweep': () => this.generateIOCSweepSteps(intent, availableSourceIds),
    };

    const generator = strategies[intent.investigation_type];
    if (generator) {
      const generated = generator();
      generated.forEach((step, i) => {
        step.sequence = i + 1;
        steps.push(step);
      });
    }

    // Always add correlation and risk assessment as final steps
    steps.push({
      step_id: `step-correlate`,
      sequence: steps.length + 1,
      description: 'Correlate entities across all source results',
      source_id: 'internal:correlation_engine',
      tool_name: 'correlate_entities',
      parameters: { strategy: intent.investigation_type },
      expected_entity_types: [],
      timeout_seconds: 30,
      required: true,
      retry_count: 0,
    });

    steps.push({
      step_id: `step-risk`,
      sequence: steps.length + 1,
      description: 'Calculate risk score and infer attack stage',
      source_id: 'internal:risk_engine',
      tool_name: 'assess_risk',
      parameters: { investigation_type: intent.investigation_type },
      expected_entity_types: [],
      timeout_seconds: 10,
      required: true,
      retry_count: 0,
    });

    return steps;
  }

  private generateAlertTriageSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [];
    const entities = intent.parsed_entities;

    // 1. Get the detection details from EDR
    if (sources.some(s => s.includes('falcon') || s.includes('defender'))) {
      steps.push(this.createStep('step-edr-detection', 
        'Retrieve detection details from EDR',
        sources.find(s => s.includes('falcon-mcp')) || sources.find(s => s.includes('defender')) || sources[0],
        'get_detections',
        { entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));
    }

    // 2. Check identity context from IdP
    if (sources.some(s => s.includes('okta') || s.includes('entra'))) {
      steps.push(this.createStep('step-identity-context',
        'Retrieve identity context and recent auth events',
        sources.find(s => s.includes('okta')) || sources.find(s => s.includes('entra')) || '',
        'get_identity_context',
        { entities, time_range: intent.scope.time_range },
        ['identity', 'session']
      ));
    }

    // 3. Query security analytics for historical context
    if (sources.some(s => s.includes('kql') || s.includes('databricks'))) {
      steps.push(this.createStep('step-historical-context',
        'Query historical baseline from security analytics',
        sources.find(s => s.includes('kql')) || sources.find(s => s.includes('databricks')) || '',
        'query_historical',
        { entities, time_range: intent.scope.time_range, query_type: 'baseline' },
        ['session', 'detection']
      ));
    }

    // 4. Check network indicators
    if (entities.some(e => e.type === 'ip' || e.type === 'domain' || e.type === 'hash')) {
      steps.push(this.createStep('step-ioc-check',
        'Check indicators against threat intelligence',
        sources.find(s => s.includes('threat_intel')) || 'internal:threat_intel_api',
        'check_indicators',
        { indicators: entities.filter(e => ['ip', 'domain', 'hash'].includes(e.type)) },
        ['network_indicator']
      ));
    }

    // 5. NGSIEM: Search third-party logs (firewall, DNS, proxy, cloud, identity)
    if (sources.some(s => s.includes('ngsiem'))) {
      // Auth anomaly search across all identity sources in NGSIEM
      if (entities.some(e => e.type === 'email' || e.type === 'username')) {
        steps.push(this.createStep('step-ngsiem-auth',
          'Search NGSIEM for auth anomalies across third-party identity logs (Okta, Entra, PingIdentity)',
          'falcon-ngsiem',
          'ngsiem_auth_anomalies',
          { entities, time_range: intent.scope.time_range },
          ['identity', 'session']
        ));
      }

      // IOC sweep across all third-party logs in NGSIEM
      if (entities.some(e => ['ip', 'domain', 'hash'].includes(e.type))) {
        steps.push(this.createStep('step-ngsiem-ioc',
          'Sweep IOCs across ALL NGSIEM third-party logs (firewall, DNS, proxy, cloud, network)',
          'falcon-ngsiem',
          'ngsiem_ioc_sweep',
          { entities, indicators: entities.filter(e => ['ip', 'domain', 'hash'].includes(e.type)), time_range: intent.scope.time_range },
          ['network_indicator', 'detection', 'host']
        ));
      }

      // Firewall/proxy context
      steps.push(this.createStep('step-ngsiem-firewall',
        'Query firewall/proxy logs in NGSIEM for blocked connections and C2 indicators',
        'falcon-ngsiem',
        'ngsiem_firewall',
        { entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session']
      ));
    }

    // 6. Charlotte AI: AI-powered triage and threat assessment
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-triage',
        'Charlotte AI: AI-powered alert triage with contextual analysis',
        'charlotte-ai',
        'triage_alert',
        { entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'identity']
      ));

      steps.push(this.createStep('step-charlotte-threat',
        'Charlotte AI: Assess threat actor TTPs and campaign attribution',
        'charlotte-ai',
        'threat_assess',
        { entities, time_range: intent.scope.time_range },
        ['detection']
      ));
    }

    // 7. Palo Alto: Firewall logs, threat logs, and Cortex alerts
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-alerts',
        'Palo Alto Cortex: Query XSIAM alerts correlated with triage entities',
        'paloalto-cortex',
        'get_alerts',
        { entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));

      steps.push(this.createStep('step-paloalto-threat-logs',
        'PAN-OS: Retrieve threat logs (IPS/AV/anti-spyware) for triage entities',
        'paloalto-cortex',
        'get_threat_logs',
        { entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));

      if (entities.some(e => ['ip', 'domain', 'hash'].includes(e.type))) {
        steps.push(this.createStep('step-paloalto-ioc-sweep',
          'Palo Alto Cortex: Sweep IOCs across Extended Data Lake',
          'paloalto-cortex',
          'sweep_indicators',
          { indicators: entities.filter(e => ['ip', 'domain', 'hash'].includes(e.type)), time_range: intent.scope.time_range },
          ['network_indicator', 'detection', 'host']
        ));
      }
    }

    return steps;
  }

  private generateThreatHuntSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [];

    // 1. Broad detection sweep (Falcon FQL)
    steps.push(this.createStep('step-detection-sweep',
      'Sweep for related detections across EDR (Falcon FQL API)',
      sources.find(s => s === 'falcon-mcp') || sources[0] || '',
      'search_detections',
      { entities: intent.parsed_entities, time_range: intent.scope.time_range },
      ['detection', 'host']
    ));

    // 2. Identity anomaly check
    steps.push(this.createStep('step-identity-anomalies',
      'Search for identity anomalies in authentication logs',
      sources.find(s => s.includes('okta')) || sources.find(s => s.includes('kql')) || '',
      'search_identity_anomalies',
      { time_range: intent.scope.time_range, entities: intent.parsed_entities },
      ['identity', 'session']
    ));

    // 3. Large-scale data lake query
    if (sources.some(s => s.includes('databricks') || s.includes('kql'))) {
      steps.push(this.createStep('step-data-lake-hunt',
        'Execute hunt query across data lake / SIEM',
        sources.find(s => s.includes('databricks')) || sources.find(s => s.includes('kql')) || '',
        'execute_hunt_query',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'session', 'network_indicator']
      ));
    }

    // 4. Network telemetry
    steps.push(this.createStep('step-network-telemetry',
      'Query network telemetry for suspicious connections',
      sources.find(s => s.includes('network') || s.includes('kql')) || '',
      'query_network_telemetry',
      { entities: intent.parsed_entities, time_range: intent.scope.time_range },
      ['network_indicator', 'session']
    ));

    // 5. NGSIEM: Comprehensive third-party log search
    if (sources.some(s => s.includes('ngsiem'))) {
      // Process/endpoint hunt via NGSIEM (LOLBins, encoded commands)
      steps.push(this.createStep('step-ngsiem-process',
        'Hunt for suspicious process execution (LOLBins) in NGSIEM endpoint telemetry',
        'falcon-ngsiem',
        'ngsiem_process_hunt',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));

      // Lateral movement via NGSIEM (RDP, SMB, WinRM, PsExec)
      steps.push(this.createStep('step-ngsiem-lateral',
        'Hunt for lateral movement patterns (RDP/SMB/WinRM/SSH/PsExec) in NGSIEM',
        'falcon-ngsiem',
        'ngsiem_lateral_movement',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['session', 'host', 'identity']
      ));

      // Data exfiltration via NGSIEM
      steps.push(this.createStep('step-ngsiem-exfil',
        'Detect data exfiltration (large outbound, DNS tunneling) in NGSIEM firewall/proxy/DNS logs',
        'falcon-ngsiem',
        'ngsiem_data_exfil',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'host']
      ));

      // DNS threat hunting via NGSIEM
      steps.push(this.createStep('step-ngsiem-dns',
        'Hunt for DNS threats (DGA, tunneling, IOC domain resolution) in NGSIEM DNS logs',
        'falcon-ngsiem',
        'ngsiem_dns_hunt',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'host']
      ));

      // Cloud audit trail via NGSIEM
      steps.push(this.createStep('step-ngsiem-cloud',
        'Analyze cloud audit trails (AWS CloudTrail, Azure Activity, GCP) in NGSIEM for privilege escalation',
        'falcon-ngsiem',
        'ngsiem_cloud_audit',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['identity', 'application', 'data_asset']
      ));
    }

    // 6. Charlotte AI: Investigation summary and threat assessment
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-summary',
        'Charlotte AI: Generate NL investigation summary from collected evidence',
        'charlotte-ai',
        'investigate_summary',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'identity']
      ));

      steps.push(this.createStep('step-charlotte-threat',
        'Charlotte AI: Threat actor TTP analysis and campaign attribution',
        'charlotte-ai',
        'threat_assess',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection']
      ));

      steps.push(this.createStep('step-charlotte-remediation',
        'Charlotte AI: Generate context-aware remediation guidance',
        'charlotte-ai',
        'remediation_guide',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));
    }

    // 7. Palo Alto: Comprehensive network security hunt
    if (sources.some(s => s.includes('paloalto'))) {
      // XQL threat hunt across Cortex Extended Data Lake
      steps.push(this.createStep('step-paloalto-xql',
        'Palo Alto Cortex: Execute XQL threat hunt across Extended Data Lake',
        'paloalto-cortex',
        'execute_xql',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'network_indicator']
      ));

      // Firewall rule analysis
      steps.push(this.createStep('step-paloalto-firewall',
        'PAN-OS: Search firewall rules related to hunt entities',
        'paloalto-cortex',
        'search_firewall_rules',
        { entities: intent.parsed_entities },
        ['network_indicator']
      ));

      // Threat logs from PAN-OS
      steps.push(this.createStep('step-paloalto-threat-logs',
        'PAN-OS: Retrieve threat logs (IPS/AV/anti-spyware hits) for hunt entities',
        'paloalto-cortex',
        'get_threat_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));

      // Traffic logs for network patterns
      steps.push(this.createStep('step-paloalto-traffic',
        'PAN-OS: Analyze traffic logs for suspicious connection patterns',
        'paloalto-cortex',
        'get_traffic_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session']
      ));

      // DNS/URL logs
      steps.push(this.createStep('step-paloalto-url',
        'PAN-OS: Query URL filtering logs for malicious site access',
        'paloalto-cortex',
        'get_url_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator']
      ));
    }

    return steps;
  }

  // Simplified generators for other investigation types
  private generateIncidentSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps = [
      ...this.generateAlertTriageSteps(intent, sources),
      this.createStep('step-timeline', 'Build full incident timeline', 'internal:correlation_engine',
        'build_timeline', { time_range: intent.scope.time_range }, ['detection', 'session', 'host']),
    ];

    // Charlotte AI: Full investigation summary for incident reconstruction
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-incident-summary',
        'Charlotte AI: Generate comprehensive incident narrative with timeline analysis',
        'charlotte-ai',
        'investigate_summary',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'identity']
      ));

      steps.push(this.createStep('step-charlotte-remediation',
        'Charlotte AI: Incident-specific remediation and containment guidance',
        'charlotte-ai',
        'remediation_guide',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));
    }

    // Palo Alto: Incident context from Cortex cases and firewall
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-cases',
        'Palo Alto Cortex: Retrieve related XSIAM cases for incident correlation',
        'paloalto-cortex',
        'get_cases',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection']
      ));

      steps.push(this.createStep('step-paloalto-incidents',
        'Palo Alto Cortex: Get XSIAM incidents linked to this investigation',
        'paloalto-cortex',
        'get_incidents',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));

      steps.push(this.createStep('step-paloalto-threat-logs',
        'PAN-OS: Retrieve threat logs (IPS/AV) correlated with incident entities',
        'paloalto-cortex',
        'get_threat_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));
    }

    return steps;
  }

  private generateEnrichmentSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [];
    for (const source of sources.slice(0, 5)) { // Query up to 5 sources
      steps.push(this.createStep(`step-enrich-${source}`, 
        `Enrich entity from ${source}`, source, 'get_entity_context',
        { entities: intent.parsed_entities }, intent.scope.entity_types));
    }

    // Charlotte AI: Identity risk and exposure analysis for enrichment
    if (sources.some(s => s.includes('charlotte'))) {
      if (intent.parsed_entities.some(e => e.type === 'username' || e.type === 'email')) {
        steps.push(this.createStep('step-charlotte-identity-risk',
          'Charlotte AI: Assess identity compromise risk and anomalous behavior patterns',
          'charlotte-ai',
          'identity_risk_assess',
          { entities: intent.parsed_entities },
          ['identity']
        ));
      }

      if (intent.parsed_entities.some(e => e.type === 'hostname' || e.type === 'ip' || e.type === 'domain')) {
        steps.push(this.createStep('step-charlotte-exposure',
          'Charlotte AI: Analyze external exposure and attack surface for entity',
          'charlotte-ai',
          'exposure_analysis',
          { entities: intent.parsed_entities },
          ['host', 'network_indicator']
        ));
      }
    }

    // Palo Alto: Asset and endpoint enrichment from Cortex
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-assets',
        'Palo Alto Cortex: Enrich entity with XSIAM asset inventory data',
        'paloalto-cortex',
        'get_assets',
        { entities: intent.parsed_entities },
        ['host']
      ));

      steps.push(this.createStep('step-paloalto-endpoints',
        'Palo Alto Cortex: Get endpoint details and security posture from XSIAM',
        'paloalto-cortex',
        'get_endpoints',
        { entities: intent.parsed_entities },
        ['host']
      ));

      // GlobalProtect session data for VPN-connected entities
      if (intent.parsed_entities.some(e => e.type === 'username' || e.type === 'ip')) {
        steps.push(this.createStep('step-paloalto-gp',
          'PAN-OS: Check GlobalProtect VPN sessions for entity',
          'paloalto-cortex',
          'get_globalprotect_sessions',
          { entities: intent.parsed_entities },
          ['session', 'identity']
        ));
      }
    }

    return steps;
  }

  private generateAttackChainSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps = [
      ...this.generateAlertTriageSteps(intent, sources),
      this.createStep('step-lateral-movement', 'Detect lateral movement patterns',
        sources.find(s => s.includes('kql')) || sources[0] || '',
        'detect_lateral_movement', { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['session', 'host', 'identity']),
      this.createStep('step-attack-chain', 'Reconstruct attack chain progression',
        'internal:risk_engine', 'reconstruct_attack_chain', {},
        ['detection']),
    ];

    // NGSIEM: Lateral movement and process execution (key indicators of attack chain progression)
    if (sources.some(s => s.includes('ngsiem'))) {
      steps.push(this.createStep('step-ngsiem-lateral',
        'Hunt for lateral movement patterns (RDP/SMB/WinRM/SSH/PsExec) in NGSIEM',
        'falcon-ngsiem',
        'ngsiem_lateral_movement',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['session', 'host', 'identity']
      ));

      steps.push(this.createStep('step-ngsiem-process',
        'Hunt for suspicious process execution (LOLBins) in NGSIEM endpoint telemetry',
        'falcon-ngsiem',
        'ngsiem_process_hunt',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host']
      ));

      steps.push(this.createStep('step-ngsiem-cloud',
        'Analyze cloud audit trails (AWS/Azure/GCP) in NGSIEM for privilege escalation',
        'falcon-ngsiem',
        'ngsiem_cloud_audit',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['identity', 'application', 'data_asset']
      ));
    }

    // Charlotte AI: Attack chain analysis with AI-powered threat assessment
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-threat',
        'Charlotte AI: Assess threat actor TTPs and map to attack chain phases',
        'charlotte-ai',
        'threat_assess',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection']
      ));

      steps.push(this.createStep('step-charlotte-summary',
        'Charlotte AI: Generate NL attack chain narrative with progression analysis',
        'charlotte-ai',
        'investigate_summary',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'identity']
      ));
    }

    // Palo Alto: Network-layer attack chain evidence
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-xql-chain',
        'Palo Alto Cortex: XQL query for attack chain artifacts in Extended Data Lake',
        'paloalto-cortex',
        'execute_xql',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection', 'host', 'network_indicator']
      ));

      steps.push(this.createStep('step-paloalto-threat-logs',
        'PAN-OS: Threat log timeline for attack chain progression evidence',
        'paloalto-cortex',
        'get_threat_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));

      steps.push(this.createStep('step-paloalto-traffic',
        'PAN-OS: Traffic log analysis for lateral movement and C2 communication patterns',
        'paloalto-cortex',
        'get_traffic_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session']
      ));

      // WildFire for any hash IOCs in the attack chain
      if (intent.parsed_entities.some(e => e.type === 'hash')) {
        steps.push(this.createStep('step-paloalto-wildfire',
          'PAN-OS: WildFire malware verdicts for file hashes in attack chain',
          'paloalto-cortex',
          'wildfire_verdict',
          { indicators: intent.parsed_entities.filter(e => e.type === 'hash') },
          ['network_indicator']
        ));
      }
    }

    return steps;
  }

  private generateBlastRadiusSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [
      this.createStep('step-compromised-entities', 'Identify all compromised entities',
        sources[0] || '', 'get_related_entities', 
        { entities: intent.parsed_entities, depth: intent.scope.max_depth },
        ['host', 'identity', 'application']),
      this.createStep('step-data-access', 'Audit data access from compromised identities',
        sources.find(s => s.includes('databricks')) || sources[0] || '',
        'audit_data_access', { time_range: intent.scope.time_range },
        ['data_asset', 'application']),
    ];

    // NGSIEM: Full blast radius assessment — lateral movement + data exfil + cloud changes
    if (sources.some(s => s.includes('ngsiem'))) {
      steps.push(this.createStep('step-ngsiem-lateral',
        'NGSIEM: Map lateral movement spread from compromised hosts',
        'falcon-ngsiem',
        'ngsiem_lateral_movement',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['session', 'host', 'identity']
      ));

      steps.push(this.createStep('step-ngsiem-exfil',
        'NGSIEM: Detect data exfiltration from compromised hosts (outbound transfers, DNS tunneling)',
        'falcon-ngsiem',
        'ngsiem_data_exfil',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'host']
      ));

      steps.push(this.createStep('step-ngsiem-cloud',
        'NGSIEM: Audit cloud resource changes from compromised identities',
        'falcon-ngsiem',
        'ngsiem_cloud_audit',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['identity', 'application', 'data_asset']
      ));
    }

    // Charlotte AI: Blast radius exposure and identity risk assessment
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-exposure',
        'Charlotte AI: Analyze external exposure and attack surface for compromised entities',
        'charlotte-ai',
        'exposure_analysis',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['host', 'network_indicator']
      ));

      if (intent.parsed_entities.some(e => e.type === 'username' || e.type === 'email')) {
        steps.push(this.createStep('step-charlotte-identity-risk',
          'Charlotte AI: Assess identity compromise risk for affected users',
          'charlotte-ai',
          'identity_risk_assess',
          { entities: intent.parsed_entities },
          ['identity']
        ));
      }
    }

    // Palo Alto: Blast radius from network perspective
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-traffic',
        'PAN-OS: Map all network connections from compromised hosts to identify blast radius',
        'paloalto-cortex',
        'get_traffic_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session', 'host']
      ));

      steps.push(this.createStep('step-paloalto-gp',
        'PAN-OS: Check GlobalProtect VPN sessions from compromised users (remote access blast radius)',
        'paloalto-cortex',
        'get_globalprotect_sessions',
        { entities: intent.parsed_entities },
        ['session', 'identity']
      ));

      steps.push(this.createStep('step-paloalto-compliance',
        'Palo Alto Cortex: Check compliance posture of affected assets',
        'paloalto-cortex',
        'get_compliance',
        { entities: intent.parsed_entities },
        ['host']
      ));
    }

    return steps;
  }

  private generateBaselineSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [
      this.createStep('step-current-activity', 'Get current activity for entity',
        sources[0] || '', 'get_recent_activity',
        { entities: intent.parsed_entities, time_range: { start: new Date(Date.now() - 24*60*60*1000).toISOString(), end: new Date().toISOString() } },
        ['session', 'detection']),
      this.createStep('step-baseline', 'Get 30-day baseline for comparison',
        sources.find(s => s.includes('databricks') || s.includes('kql')) || sources[0] || '',
        'get_baseline',
        { entities: intent.parsed_entities, baseline_days: 30 },
        ['session']),
    ];

    // NGSIEM: Auth behaviour baseline across third-party identity logs
    if (sources.some(s => s.includes('ngsiem'))) {
      if (intent.parsed_entities.some(e => e.type === 'email' || e.type === 'username')) {
        steps.push(this.createStep('step-ngsiem-auth',
          'NGSIEM: Compare current auth behavior against historical baseline across all IdP logs',
          'falcon-ngsiem',
          'ngsiem_auth_anomalies',
          { entities: intent.parsed_entities, time_range: intent.scope.time_range },
          ['identity', 'session']
        ));
      }

      // Network baseline from firewall/proxy
      steps.push(this.createStep('step-ngsiem-firewall',
        'NGSIEM: Baseline network activity from firewall/proxy logs',
        'falcon-ngsiem',
        'ngsiem_firewall',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session']
      ));
    }

    // Charlotte AI: AI-powered behavioral baseline comparison
    if (sources.some(s => s.includes('charlotte'))) {
      if (intent.parsed_entities.some(e => e.type === 'username' || e.type === 'email')) {
        steps.push(this.createStep('step-charlotte-identity-baseline',
          'Charlotte AI: Compare identity behavior against AI-modeled baseline',
          'charlotte-ai',
          'identity_risk_assess',
          { entities: intent.parsed_entities },
          ['identity']
        ));
      }

      if (intent.parsed_entities.some(e => e.type === 'hostname' || e.type === 'ip')) {
        steps.push(this.createStep('step-charlotte-exposure-baseline',
          'Charlotte AI: Analyze host exposure changes vs baseline',
          'charlotte-ai',
          'exposure_analysis',
          { entities: intent.parsed_entities },
          ['host', 'network_indicator']
        ));
      }
    }

    // Palo Alto: Network traffic baseline from firewall
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-traffic-baseline',
        'PAN-OS: Establish traffic baseline from firewall logs for comparison',
        'paloalto-cortex',
        'get_traffic_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'session']
      ));

      // URL access baseline
      steps.push(this.createStep('step-paloalto-url-baseline',
        'PAN-OS: Compare URL access patterns against baseline from URL filtering logs',
        'paloalto-cortex',
        'get_url_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator']
      ));
    }

    return steps;
  }

  private generateIOCSweepSteps(intent: HuntIntent, sources: string[]): InvestigationStep[] {
    const steps: InvestigationStep[] = [];
    const iocs = intent.parsed_entities.filter(e => ['ip', 'domain', 'hash'].includes(e.type));
    
    for (const source of sources) {
      steps.push(this.createStep(`step-sweep-${source}`,
        `Sweep IOCs across ${source}`, source, 'sweep_indicators',
        { indicators: iocs, time_range: intent.scope.time_range },
        ['network_indicator', 'detection', 'host']));
    }

    // NGSIEM: Cross-sweep IOCs across ALL third-party logs (firewall, DNS, proxy, cloud, network)
    if (sources.some(s => s.includes('ngsiem'))) {
      steps.push(this.createStep('step-ngsiem-ioc',
        'NGSIEM: Sweep IOCs across ALL third-party logs (firewall, DNS, proxy, cloud, identity, network flow)',
        'falcon-ngsiem',
        'ngsiem_ioc_sweep',
        { entities: intent.parsed_entities, indicators: iocs, time_range: intent.scope.time_range },
        ['network_indicator', 'detection', 'host']
      ));

      // DNS-specific sweep for domain IOCs
      if (iocs.some(i => i.type === 'domain')) {
        steps.push(this.createStep('step-ngsiem-dns',
          'NGSIEM: Hunt DNS logs for domain IOCs (resolution, DGA detection)',
          'falcon-ngsiem',
          'ngsiem_dns_hunt',
          { entities: intent.parsed_entities, time_range: intent.scope.time_range },
          ['network_indicator', 'host']
        ));
      }

      // Threat intel correlation for IOCs
      steps.push(this.createStep('step-ngsiem-ti',
        'NGSIEM: Correlate IOCs against NGSIEM data with threat-level categorization',
        'falcon-ngsiem',
        'ngsiem_threat_intel',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));
    }

    // Palo Alto: IOC sweep across Cortex XDL + PAN-OS threat/URL logs + WildFire
    if (sources.some(s => s.includes('paloalto'))) {
      steps.push(this.createStep('step-paloalto-ioc-sweep',
        'Palo Alto Cortex: Sweep IOCs across Extended Data Lake (XDL)',
        'paloalto-cortex',
        'sweep_indicators',
        { indicators: iocs, time_range: intent.scope.time_range },
        ['network_indicator', 'detection', 'host']
      ));

      steps.push(this.createStep('step-paloalto-threat-logs-ioc',
        'PAN-OS: Search threat logs (IPS/AV/anti-spyware) for IOC hits',
        'paloalto-cortex',
        'get_threat_logs',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['network_indicator', 'detection']
      ));

      // URL log sweep for domain IOCs
      if (iocs.some(i => i.type === 'domain')) {
        steps.push(this.createStep('step-paloalto-url-ioc',
          'PAN-OS: Search URL filtering logs for domain IOCs',
          'paloalto-cortex',
          'get_url_logs',
          { entities: intent.parsed_entities, time_range: intent.scope.time_range },
          ['network_indicator']
        ));
      }

      // WildFire verdicts for hash IOCs
      if (iocs.some(i => i.type === 'hash')) {
        steps.push(this.createStep('step-paloalto-wildfire-ioc',
          'PAN-OS: Get WildFire malware analysis verdicts for hash IOCs',
          'paloalto-cortex',
          'wildfire_verdict',
          { indicators: iocs.filter(i => i.type === 'hash') },
          ['network_indicator']
        ));
      }
    }

    // Charlotte AI: AI-powered IOC context and threat assessment
    if (sources.some(s => s.includes('charlotte'))) {
      steps.push(this.createStep('step-charlotte-ioc-assess',
        'Charlotte AI: AI-powered threat assessment for swept IOCs',
        'charlotte-ai',
        'threat_assess',
        { entities: intent.parsed_entities, time_range: intent.scope.time_range },
        ['detection']
      ));
    }

    return steps;
  }

  // ─── Step Builder ────────────────────────────────────────

  private createStep(
    stepId: string,
    description: string,
    sourceId: string,
    toolName: string,
    parameters: Record<string, unknown>,
    expectedEntityTypes: SecurityEntity['entity_type'][]
  ): InvestigationStep {
    return {
      step_id: stepId,
      sequence: 0, // Set by caller
      description,
      source_id: sourceId,
      tool_name: toolName,
      parameters,
      expected_entity_types: expectedEntityTypes,
      timeout_seconds: 30,
      required: sourceId.startsWith('internal:') ? true : false,
      retry_count: 2,
    };
  }

  // ─── Dependency Analysis ─────────────────────────────────

  private buildDependencies(steps: InvestigationStep[]): StepDependency[] {
    const deps: StepDependency[] = [];

    // Correlation depends on all data-gathering steps
    const correlateStep = steps.find(s => s.step_id === 'step-correlate');
    if (correlateStep) {
      const dataSteps = steps.filter(s => !s.step_id.startsWith('step-correlate') && !s.step_id.startsWith('step-risk'));
      deps.push({
        step_id: correlateStep.step_id,
        depends_on: dataSteps.map(s => s.step_id),
        data_flow: dataSteps.map(s => ({
          from_step_id: s.step_id,
          from_field: '$.entities_found',
          to_parameter: 'entities',
        })),
      });
    }

    // Risk assessment depends on correlation
    const riskStep = steps.find(s => s.step_id === 'step-risk');
    if (riskStep && correlateStep) {
      deps.push({
        step_id: riskStep.step_id,
        depends_on: [correlateStep.step_id],
        data_flow: [{
          from_step_id: correlateStep.step_id,
          from_field: '$.correlation_result',
          to_parameter: 'correlation',
        }],
      });
    }

    return deps;
  }

  private identifyParallelGroups(steps: InvestigationStep[], deps: StepDependency[]): string[][] {
    const dependentSteps = new Set(deps.map(d => d.step_id));
    
    // All non-dependent data-gathering steps can run in parallel
    const parallelDataSteps = steps
      .filter(s => !dependentSteps.has(s.step_id))
      .map(s => s.step_id);

    const groups: string[][] = [];
    if (parallelDataSteps.length > 0) groups.push(parallelDataSteps);

    // Then correlation, then risk (sequential)
    const correlateId = steps.find(s => s.step_id === 'step-correlate')?.step_id;
    if (correlateId) groups.push([correlateId]);

    const riskId = steps.find(s => s.step_id === 'step-risk')?.step_id;
    if (riskId) groups.push([riskId]);

    return groups;
  }

  private estimateDuration(steps: InvestigationStep[]): number {
    // Parallel data-gathering steps take the max of their timeouts
    const dataSteps = steps.filter(s => !s.step_id.startsWith('step-correlate') && !s.step_id.startsWith('step-risk'));
    const maxDataTime = Math.max(...dataSteps.map(s => s.timeout_seconds), 0);
    
    // Plus correlation + risk
    const correlateTime = steps.find(s => s.step_id === 'step-correlate')?.timeout_seconds || 0;
    const riskTime = steps.find(s => s.step_id === 'step-risk')?.timeout_seconds || 0;

    return maxDataTime + correlateTime + riskTime;
  }
}
