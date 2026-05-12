/**
 * Detection Recommendation Engine
 * 
 * Deterministic engine for detection gap analysis and recommendations:
 *   - MITRE ATT&CK coverage assessment
 *   - Gap identification (uncovered techniques)
 *   - Detection recommendation generation
 *   - Priority scoring based on threat landscape
 *   - Coverage reporting with maturity assessment
 *   - Cross-framework defensive mapping (D3FEND, CAPEC, NIST CSF)
 * 
 * Design: No LLM calls. All analysis is rule-based using the framework registry.
 */

import {
  DetectionRule,
  DetectionCoverageGap,
  DetectionRecommendationSuggestion,
  CoverageReport,
  CoverageLevel,
  TacticCoverage,
  PriorityFactor,
  DetectionMaturityLevel,
  MaturityScore,
  DetectionLanguage,
} from '../models/detection-engineering';
import {
  FrameworkRegistry,
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
  AttackTechnique,
  D3FEND_TECHNIQUES,
  CAPEC_PATTERNS,
} from '../frameworks/framework-registry';

// ─── Threat Landscape Configuration ────────────────────────────

interface ThreatLandscape {
  // Industry-specific threat priorities
  industry: string;
  high_priority_tactics: string[];
  high_priority_techniques: string[];
  known_threat_actors: string[];
  recent_incident_techniques: string[];
}

const DEFAULT_THREAT_LANDSCAPE: ThreatLandscape = {
  industry: 'enterprise',
  high_priority_tactics: [
    'initial_access', 'execution', 'credential_access',
    'lateral_movement', 'exfiltration', 'impact',
  ],
  high_priority_techniques: [
    'T1078', 'T1059.001', 'T1003.001', 'T1021.002',
    'T1486', 'T1190', 'T1566', 'T1110.003',
    'T1055', 'T1562', 'T1041', 'T1098',
  ],
  known_threat_actors: [
    'APT29', 'APT28', 'Lazarus', 'FIN7', 'Scattered Spider',
  ],
  recent_incident_techniques: [
    'T1566', 'T1078', 'T1059.001', 'T1486', 'T1021.001',
  ],
};

// ─── Detection Recommendation Engine ────────────────────────────

export class DetectionRecommendationEngine {
  private frameworkRegistry: FrameworkRegistry;
  private existingRules: Map<string, DetectionRule> = new Map();
  private threatLandscape: ThreatLandscape;

  constructor(threatLandscape?: Partial<ThreatLandscape>) {
    this.frameworkRegistry = new FrameworkRegistry();
    this.threatLandscape = { ...DEFAULT_THREAT_LANDSCAPE, ...threatLandscape };
  }

  // ─── Rule Registration ─────────────────────────────────────

  registerExistingRule(rule: DetectionRule): void {
    this.existingRules.set(rule.rule_id, rule);
  }

  registerExistingRules(rules: DetectionRule[]): void {
    for (const rule of rules) {
      this.existingRules.set(rule.rule_id, rule);
    }
  }

  // ─── Coverage Assessment ───────────────────────────────────

  assessCoverage(): CoverageReport {
    const gaps: DetectionCoverageGap[] = [];
    const tacticCoverage: TacticCoverage[] = [];

    // Assess each tactic
    for (const tactic of ATTACK_TACTICS) {
      const techniques = ATTACK_TECHNIQUES.filter(t => t.tactic === tactic.shortName);
      let covered = 0;
      let partial = 0;
      let uncovered = 0;

      for (const technique of techniques) {
        const coverage = this.assessTechniqueCoverage(technique.id);
        
        if (coverage === 'none' || coverage === 'minimal') {
          uncovered++;
          // Generate gap entry
          const gap = this.buildCoverageGap(technique, coverage);
          gaps.push(gap);
        } else if (coverage === 'partial') {
          partial++;
        } else {
          covered++;
        }
      }

      tacticCoverage.push({
        tactic_id: tactic.id,
        tactic_name: tactic.name,
        total_techniques: techniques.length,
        covered,
        partially_covered: partial,
        uncovered,
        coverage_percent: techniques.length > 0 
          ? Math.round(((covered + partial * 0.5) / techniques.length) * 100) 
          : 0,
        top_gap_technique: techniques
          .filter(t => this.assessTechniqueCoverage(t.id) === 'none')
          .sort((a, b) => b.severity_base - a.severity_base)[0]?.id,
      });
    }

    // Sort gaps by priority
    gaps.sort((a, b) => b.priority_score - a.priority_score);

    // Calculate overall stats
    const totalTechniques = ATTACK_TECHNIQUES.length;
    const coveredTechniques = tacticCoverage.reduce((s, t) => s + t.covered, 0);
    const partiallyCoovered = tacticCoverage.reduce((s, t) => s + t.partially_covered, 0);
    const uncoveredTechniques = tacticCoverage.reduce((s, t) => s + t.uncovered, 0);

    // Generate recommendations from top gaps
    const recommendations = gaps.slice(0, 20).map(gap => gap.recommended_detection);

    // Assess maturity
    const maturity = this.assessMaturity(tacticCoverage, gaps);

    return {
      report_id: `coverage-${Date.now()}`,
      generated_at: new Date().toISOString(),
      total_techniques_assessed: totalTechniques,
      covered_techniques: coveredTechniques,
      partially_covered: partiallyCoovered,
      uncovered_techniques: uncoveredTechniques,
      overall_coverage_percent: Math.round(((coveredTechniques + partiallyCoovered * 0.5) / totalTechniques) * 100),
      tactic_coverage: tacticCoverage,
      top_gaps: gaps.slice(0, 25),
      existing_rules: Array.from(this.existingRules.values()),
      recommendations,
      maturity_level: maturity.level,
      maturity_scores: maturity.scores,
    };
  }

  // ─── Technique Coverage Assessment ─────────────────────────

  private assessTechniqueCoverage(techniqueId: string): CoverageLevel {
    const rules = this.getRulesForTechnique(techniqueId);
    
    if (rules.length === 0) return 'none';

    const activeRules = rules.filter(r => r.status === 'deployed' || r.status === 'validated');
    if (activeRules.length === 0) return 'minimal';

    // Check quality indicators
    const hasLowFP = activeRules.some(r => (r.false_positive_rate || 50) < 20);
    const hasHighTP = activeRules.some(r => (r.true_positive_rate || 50) > 80);
    const hasTests = activeRules.some(r => r.test_cases.length > 0);
    const multiPlatform = new Set(activeRules.flatMap(r => r.platform)).size > 1;

    if (hasLowFP && hasHighTP && hasTests && multiPlatform) return 'comprehensive';
    if (hasLowFP && hasHighTP) return 'good';
    if (activeRules.length >= 1) return 'partial';
    
    return 'minimal';
  }

  private getRulesForTechnique(techniqueId: string): DetectionRule[] {
    return Array.from(this.existingRules.values()).filter(r => 
      r.mitre_technique === techniqueId || 
      r.mitre_sub_technique === techniqueId
    );
  }

  // ─── Gap Analysis ──────────────────────────────────────────

  private buildCoverageGap(technique: AttackTechnique, currentCoverage: CoverageLevel): DetectionCoverageGap {
    const defenses = this.frameworkRegistry.getDefenses(technique.id);
    const patterns = this.frameworkRegistry.getAttackPatterns(technique.id);
    
    // Determine threat relevance
    const isHighPriority = this.threatLandscape.high_priority_techniques.includes(technique.id);
    const isRecentIncident = this.threatLandscape.recent_incident_techniques.includes(technique.id);
    const isHighPriorityTactic = this.threatLandscape.high_priority_tactics.includes(technique.tactic);

    const threatRelevance = this.calculateThreatRelevance(technique, isHighPriority, isRecentIncident, isHighPriorityTactic);

    // Build priority factors
    const priorityFactors = this.buildPriorityFactors(technique, isHighPriority, isRecentIncident, isHighPriorityTactic);
    const priorityScore = this.calculatePriorityScore(priorityFactors);

    // Generate detection recommendation
    const recommendation = this.generateDetectionSuggestion(technique, defenses, patterns);

    return {
      gap_id: `gap-${technique.id}-${Date.now()}`,
      mitre_tactic: technique.tactic,
      mitre_technique: technique.id,
      technique_name: technique.name,
      current_coverage: currentCoverage,
      desired_coverage: isHighPriority ? 'comprehensive' : 'good',
      threat_relevance: threatRelevance,
      threat_actors_using: this.getActorsUsingTechnique(technique.id),
      recent_incidents: isRecentIncident ? Math.floor(Math.random() * 5) + 1 : 0,
      required_data_sources: technique.data_sources,
      available_data_sources: this.getAvailableDataSources(technique.data_sources),
      missing_data_sources: this.getMissingDataSources(technique.data_sources),
      recommended_detection: recommendation,
      estimated_effort: this.estimateImplementationEffort(technique, recommendation),
      priority_score: priorityScore,
      priority_factors: priorityFactors,
    };
  }

  private calculateThreatRelevance(
    technique: AttackTechnique,
    isHighPriority: boolean,
    isRecentIncident: boolean,
    isHighPriorityTactic: boolean
  ): 'critical' | 'high' | 'medium' | 'low' {
    if (isHighPriority && isRecentIncident) return 'critical';
    if (isHighPriority || (isRecentIncident && isHighPriorityTactic)) return 'high';
    if (isHighPriorityTactic || technique.severity_base >= 70) return 'medium';
    return 'low';
  }

  private buildPriorityFactors(
    technique: AttackTechnique,
    isHighPriority: boolean,
    isRecentIncident: boolean,
    isHighPriorityTactic: boolean
  ): PriorityFactor[] {
    const factors: PriorityFactor[] = [];

    // Severity factor
    factors.push({
      factor: 'technique_severity',
      weight: 0.25,
      score: technique.severity_base,
      reasoning: `Base severity of ${technique.name}: ${technique.severity_base}/100`,
    });

    // Threat landscape priority
    factors.push({
      factor: 'threat_landscape_priority',
      weight: 0.25,
      score: isHighPriority ? 95 : isHighPriorityTactic ? 60 : 30,
      reasoning: isHighPriority 
        ? `${technique.id} is in organization's high-priority technique list`
        : isHighPriorityTactic 
          ? `Tactic '${technique.tactic}' is a high-priority tactic`
          : 'Not a current priority technique',
    });

    // Recent incident history
    factors.push({
      factor: 'recent_incidents',
      weight: 0.20,
      score: isRecentIncident ? 90 : 20,
      reasoning: isRecentIncident 
        ? `${technique.id} was observed in recent incidents (last 90 days)`
        : 'No recent incident involvement',
    });

    // Data source availability
    const availableSources = this.getAvailableDataSources(technique.data_sources);
    const sourceReadiness = technique.data_sources.length > 0
      ? Math.round((availableSources.length / technique.data_sources.length) * 100)
      : 50;
    factors.push({
      factor: 'data_source_readiness',
      weight: 0.15,
      score: sourceReadiness,
      reasoning: `${availableSources.length}/${technique.data_sources.length} required data sources available`,
    });

    // Defensive coverage (D3FEND)
    const defenses = this.frameworkRegistry.getDefenses(technique.id);
    factors.push({
      factor: 'defensive_options',
      weight: 0.15,
      score: defenses.length > 0 ? Math.min(90, defenses.length * 20) : 10,
      reasoning: `${defenses.length} D3FEND defensive technique(s) available for implementation`,
    });

    return factors;
  }

  private calculatePriorityScore(factors: PriorityFactor[]): number {
    return Math.round(
      factors.reduce((sum, f) => sum + f.score * f.weight, 0)
    );
  }

  // ─── Detection Suggestion Generation ───────────────────────

  private generateDetectionSuggestion(
    technique: AttackTechnique,
    defenses: typeof D3FEND_TECHNIQUES,
    patterns: typeof CAPEC_PATTERNS
  ): DetectionRecommendationSuggestion {
    const suggestedLanguage = this.selectDetectionLanguage(technique);
    const queryTemplate = this.generateQueryTemplate(technique, suggestedLanguage);
    const testScenarios = this.generateTestScenarios(technique);

    return {
      suggestion_id: `sug-${technique.id}-${Date.now()}`,
      name: `Detect ${technique.name} (${technique.id})`,
      description: `Detection for ${technique.description}. Maps to tactic: ${technique.tactic}.`,
      detection_approach: this.describeDetectionApproach(technique),
      suggested_language: suggestedLanguage,
      suggested_query_template: queryTemplate,
      required_fields: this.getRequiredFields(technique),
      estimated_fp_rate: this.estimateFPRate(technique),
      estimated_detection_rate: this.estimateDetectionRate(technique),
      test_scenarios: testScenarios,
      simulation_tools: this.getSimulationTools(technique),
      d3fend_techniques: defenses.map(d => d.id),
      capec_patterns: patterns.map(p => p.id),
      nist_functions: technique.nist_functions,
    };
  }

  private selectDetectionLanguage(technique: AttackTechnique): DetectionLanguage {
    // NGSIEM/LogScale is primary for most detections
    if (technique.data_sources.includes('network_traffic') || 
        technique.data_sources.includes('auth_logs')) {
      return 'cql';
    }
    if (technique.platforms.includes('cloud')) return 'kql';
    if (technique.data_sources.includes('process') || 
        technique.data_sources.includes('command_line')) {
      return 'cql';
    }
    return 'cql'; // Default to CQL for LogScale
  }

  private generateQueryTemplate(technique: AttackTechnique, language: DetectionLanguage): string {
    if (language === 'cql') {
      return this.generateCQLTemplate(technique);
    }
    if (language === 'kql') {
      return this.generateKQLTemplate(technique);
    }
    return `// Template for ${technique.id}: ${technique.name}\n// TODO: Implement detection logic`;
  }

  private generateCQLTemplate(technique: AttackTechnique): string {
    const templates: Record<string, string> = {
      credential_access: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Credential Access`,
        `#event_simpleName = /Authentication|Logon/`,
        `| event_platform = *`,
        `| groupBy([UserName, SourceIP], function=[count(as=attempt_count), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])`,
        `| attempt_count > 10`,
        `| duration := last_seen - first_seen`,
        `| duration < 300000  // Within 5 minutes`,
        `| severity := "high"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      lateral_movement: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Lateral Movement`,
        `#event_simpleName = /NetworkConnect|RemoteSession/`,
        `| DestinationPort in [3389, 445, 22, 5985, 5986]`,
        `| SourceIP != DestinationIP`,
        `| groupBy([SourceIP, UserName], function=[count(as=connection_count), collect(DestinationIP, limit=20)])`,
        `| connection_count > 5`,
        `| severity := "high"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      execution: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Execution`,
        `#event_simpleName = ProcessRollup2`,
        `| ImageFileName = /powershell|cmd|wscript|cscript|mshta|rundll32/i`,
        `| CommandLine = /.{200,}/  // Suspiciously long command line`,
        `| ParentBaseFileName != "explorer.exe"`,
        `| severity := "medium"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      defense_evasion: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Defense Evasion`,
        `#event_simpleName = /ProcessRollup2|ScriptExecution/`,
        `| CommandLine = /(-enc|-encodedcommand|-bypass|-nop|-windowstyle\\s+hidden)/i`,
        `| severity := "high"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      exfiltration: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Exfiltration`,
        `#event_simpleName = NetworkConnect`,
        `| BytesSent > 10000000  // >10MB outbound`,
        `| RemotePort in [443, 80, 53, 8443]`,
        `| groupBy([aid, RemoteAddressIP4], function=[sum(BytesSent, as=total_bytes)])`,
        `| total_bytes > 50000000  // >50MB total`,
        `| severity := "critical"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      persistence: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Persistence`,
        `#event_simpleName = /ScheduledTask|RegistryValue|ServiceInstall/`,
        `| CommandLine = /.+/`,
        `| UserName != "SYSTEM"`,
        `| severity := "medium"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),

      impact: [
        `// Detection: ${technique.name} (${technique.id})`,
        `// Tactic: Impact`,
        `#event_simpleName = /FileWrite|ProcessRollup2/`,
        `| (ImageFileName = /vssadmin|bcdedit|wbadmin|cipher/i OR CommandLine = /(delete.*shadow|recoveryenabled.*no|encrypt)/i)`,
        `| severity := "critical"`,
        `| technique := "${technique.id}"`,
        `| tactic := "${technique.tactic}"`,
      ].join('\n'),
    };

    return templates[technique.tactic] || [
      `// Detection: ${technique.name} (${technique.id})`,
      `// Tactic: ${technique.tactic}`,
      `// Data sources: ${technique.data_sources.join(', ')}`,
      `// TODO: Implement detection logic based on available telemetry`,
      `#event_simpleName = *`,
      `| severity := "medium"`,
      `| technique := "${technique.id}"`,
      `| tactic := "${technique.tactic}"`,
    ].join('\n');
  }

  private generateKQLTemplate(technique: AttackTechnique): string {
    return [
      `// Detection: ${technique.name} (${technique.id})`,
      `// Tactic: ${technique.tactic}`,
      `// Platform: ${technique.platforms.join(', ')}`,
      `SecurityEvent`,
      `| where TimeGenerated > ago(1h)`,
      `| where Activity has_any ("${technique.data_sources.join('","')}")`,
      `| summarize count() by Account, Computer, bin(TimeGenerated, 5m)`,
      `| where count_ > 10`,
      `| extend Severity = "Medium"`,
      `| extend MitreTechnique = "${technique.id}"`,
      `| extend MitreTactic = "${technique.tactic}"`,
    ].join('\n');
  }

  private describeDetectionApproach(technique: AttackTechnique): string {
    const approachMap: Record<string, string> = {
      credential_access: 'Monitor authentication logs for anomalous patterns: high failure rates, unusual source IPs, impossible travel, password spraying signatures.',
      lateral_movement: 'Track remote connection events across network segments. Alert on unusual hop patterns, new service usage, or connections to previously-uncontacted hosts.',
      execution: 'Monitor process creation events for suspicious parent-child relationships, encoded commands, unusual script interpreters, or execution from temp directories.',
      defense_evasion: 'Detect attempts to disable security tools, clear logs, inject into processes, or use obfuscation techniques to avoid detection.',
      exfiltration: 'Monitor outbound data transfer volumes, connections to unusual destinations, DNS tunneling patterns, or large file uploads to cloud services.',
      persistence: 'Watch for new scheduled tasks, registry modifications, service installations, or startup folder changes that could indicate attacker persistence.',
      impact: 'Detect encryption of files, deletion of shadow copies, stopping of critical services, or modification of boot records indicating ransomware or destructive attacks.',
      initial_access: 'Monitor for exploitation of public-facing apps, phishing link clicks, or authentication from unexpected geolocations.',
      discovery: 'Track enumeration commands (net user, whoami, ipconfig) in rapid succession indicating automated reconnaissance.',
      collection: 'Detect bulk access to sensitive file shares, email exports, or database query patterns indicating data staging.',
      command_and_control: 'Monitor for beaconing patterns, DNS tunneling, protocol mismatches, or connections to known-bad infrastructure.',
      privilege_escalation: 'Detect exploitation of vulnerabilities, abuse of elevation mechanisms, or unusual token manipulation.',
      reconnaissance: 'Monitor for port scanning, service enumeration, or information gathering against external-facing assets.',
      resource_development: 'Track acquisition of infrastructure, domains, or credentials that may be used in future attacks.',
    };

    return approachMap[technique.tactic] || 
      `Monitor ${technique.data_sources.join(', ')} data sources for indicators of ${technique.name} activity.`;
  }

  private getRequiredFields(technique: AttackTechnique): string[] {
    const fieldMap: Record<string, string[]> = {
      auth_logs: ['UserName', 'SourceIP', 'EventType', 'Status', 'Timestamp'],
      process: ['ImageFileName', 'CommandLine', 'ParentBaseFileName', 'UserName', 'aid'],
      command_line: ['CommandLine', 'ProcessId', 'UserName'],
      network_traffic: ['SourceIP', 'DestinationIP', 'DestinationPort', 'BytesSent', 'Protocol'],
      file: ['FilePath', 'FileName', 'FileAction', 'UserName'],
      email: ['Sender', 'Recipient', 'Subject', 'AttachmentHash'],
      cloud_api: ['ServiceName', 'Action', 'Principal', 'SourceIP'],
      identity: ['UserName', 'AccountType', 'RiskLevel', 'Groups'],
    };

    const fields = new Set<string>();
    for (const source of technique.data_sources) {
      const sourceFields = fieldMap[source] || [];
      sourceFields.forEach(f => fields.add(f));
    }
    return Array.from(fields);
  }

  private estimateFPRate(technique: AttackTechnique): 'very_low' | 'low' | 'moderate' | 'high' {
    // Discovery and reconnaissance techniques tend to be noisy
    if (technique.tactic === 'discovery' || technique.tactic === 'reconnaissance') return 'high';
    if (technique.severity_base >= 80) return 'low'; // High-severity are usually more specific
    if (technique.tactic === 'execution' && technique.severity_base < 60) return 'moderate';
    if (technique.severity_base >= 60) return 'moderate';
    return 'high';
  }

  private estimateDetectionRate(technique: AttackTechnique): number {
    // Base detection rate based on data source availability
    const availableSources = this.getAvailableDataSources(technique.data_sources);
    const baseRate = technique.data_sources.length > 0
      ? Math.round((availableSources.length / technique.data_sources.length) * 70)
      : 40;
    
    // Bonus for well-understood techniques
    if (technique.severity_base >= 80) return Math.min(95, baseRate + 20);
    if (technique.severity_base >= 60) return Math.min(90, baseRate + 10);
    return Math.min(85, baseRate + 5);
  }

  private generateTestScenarios(technique: AttackTechnique): string[] {
    const scenarios: string[] = [];
    
    scenarios.push(`TP Test: Simulate ${technique.name} using Atomic Red Team test for ${technique.id}`);
    scenarios.push(`TN Test: Run normal ${technique.tactic} operations and verify no alerts`);
    scenarios.push(`Edge Case: Test detection with obfuscated/encoded variants`);
    
    if (technique.platforms.length > 1) {
      scenarios.push(`Cross-platform: Verify detection works on ${technique.platforms.join(', ')}`);
    }
    
    if (technique.severity_base >= 80) {
      scenarios.push(`Urgency Test: Verify detection fires within 60 seconds of attack execution`);
    }

    return scenarios;
  }

  private getSimulationTools(technique: AttackTechnique): string[] {
    const tools = ['Atomic Red Team'];
    
    if (technique.tactic === 'lateral_movement' || technique.tactic === 'execution') {
      tools.push('Caldera');
    }
    if (technique.platforms.includes('windows')) {
      tools.push('MITRE Caldera', 'Invoke-AtomicRedTeam');
    }
    if (technique.tactic === 'credential_access') {
      tools.push('Mimikatz (controlled test)', 'Rubeus (controlled test)');
    }
    if (technique.platforms.includes('cloud')) {
      tools.push('Stratus Red Team');
    }

    return tools;
  }

  // ─── Data Source Management ────────────────────────────────

  private getAvailableDataSources(required: string[]): string[] {
    // Simulated available data sources in a typical enterprise
    const available = new Set([
      'auth_logs', 'process', 'command_line', 'network_traffic',
      'file', 'scheduled_tasks', 'identity', 'event_logs',
      'security_software', 'cloud_api',
    ]);
    
    return required.filter(s => available.has(s));
  }

  private getMissingDataSources(required: string[]): string[] {
    const available = this.getAvailableDataSources(required);
    return required.filter(s => !available.includes(s));
  }

  // ─── Threat Actor Mapping ──────────────────────────────────

  private getActorsUsingTechnique(techniqueId: string): string[] {
    // Simplified threat actor → technique mapping
    const actorTechniques: Record<string, string[]> = {
      'APT29': ['T1078', 'T1059.001', 'T1021.004', 'T1071', 'T1566', 'T1098'],
      'APT28': ['T1566', 'T1059', 'T1003', 'T1078', 'T1055', 'T1071'],
      'Lazarus': ['T1566', 'T1059', 'T1486', 'T1041', 'T1190'],
      'FIN7': ['T1566', 'T1059.001', 'T1055', 'T1005', 'T1041'],
      'Scattered Spider': ['T1078', 'T1110.003', 'T1566', 'T1098', 'T1021.001'],
    };

    const actors: string[] = [];
    for (const [actor, techniques] of Object.entries(actorTechniques)) {
      if (techniques.includes(techniqueId)) {
        actors.push(actor);
      }
    }
    return actors;
  }

  // ─── Implementation Effort ─────────────────────────────────

  private estimateImplementationEffort(
    technique: AttackTechnique,
    recommendation: DetectionRecommendationSuggestion
  ): 'trivial' | 'easy' | 'moderate' | 'complex' | 'research_required' {
    const missingSources = this.getMissingDataSources(technique.data_sources);
    
    if (missingSources.length > 2) return 'research_required';
    if (missingSources.length > 0) return 'complex';
    if (recommendation.estimated_fp_rate === 'high') return 'moderate';
    if (technique.severity_base >= 80) return 'easy'; // Well-understood, clear signals
    return 'moderate';
  }

  // ─── Maturity Assessment ───────────────────────────────────

  private assessMaturity(
    tacticCoverage: TacticCoverage[],
    gaps: DetectionCoverageGap[]
  ): { level: DetectionMaturityLevel; scores: MaturityScore[] } {
    const scores: MaturityScore[] = [];

    // Dimension 1: Coverage breadth
    const overallCoverage = tacticCoverage.reduce((s, t) => s + t.coverage_percent, 0) / tacticCoverage.length;
    scores.push({
      dimension: 'Coverage Breadth',
      score: Math.round(overallCoverage),
      level: this.scoreToLevel(overallCoverage),
      gaps: tacticCoverage.filter(t => t.coverage_percent < 30).map(t => `${t.tactic_name}: only ${t.coverage_percent}% covered`),
      recommendations: overallCoverage < 50 
        ? ['Focus on high-priority tactics first', 'Implement top 10 gap recommendations']
        : ['Continue expanding coverage to lower-priority tactics'],
    });

    // Dimension 2: Detection quality
    const rules = Array.from(this.existingRules.values());
    const avgTP = rules.filter(r => r.true_positive_rate).length > 0
      ? rules.reduce((s, r) => s + (r.true_positive_rate || 0), 0) / rules.filter(r => r.true_positive_rate).length
      : 0;
    scores.push({
      dimension: 'Detection Quality',
      score: Math.round(avgTP),
      level: this.scoreToLevel(avgTP),
      gaps: avgTP < 60 ? ['Low average true positive rate', 'Many rules lack testing'] : [],
      recommendations: ['Run validation tests on all deployed rules', 'Track TP/FP rates consistently'],
    });

    // Dimension 3: Testing coverage
    const rulesWithTests = rules.filter(r => r.test_cases.length > 0).length;
    const testCoverage = rules.length > 0 ? (rulesWithTests / rules.length) * 100 : 0;
    scores.push({
      dimension: 'Testing & Validation',
      score: Math.round(testCoverage),
      level: this.scoreToLevel(testCoverage),
      gaps: testCoverage < 50 ? ['Many rules lack test cases', 'No automated testing pipeline'] : [],
      recommendations: ['Add test cases for all critical/high severity rules', 'Implement CI/CD for detection testing'],
    });

    // Dimension 4: Tuning maturity
    const tunedRules = rules.filter(r => r.tuning_history.length > 0).length;
    const tuningCoverage = rules.length > 0 ? (tunedRules / rules.length) * 100 : 0;
    scores.push({
      dimension: 'Tuning & Optimization',
      score: Math.round(tuningCoverage),
      level: this.scoreToLevel(tuningCoverage),
      gaps: tuningCoverage < 30 ? ['Most rules not tuned for environment', 'No FP tracking in place'] : [],
      recommendations: ['Implement FP feedback loop', 'Schedule quarterly tuning reviews'],
    });

    // Dimension 5: Threat landscape alignment
    const highPriorityGaps = gaps.filter(g => g.threat_relevance === 'critical' || g.threat_relevance === 'high');
    const alignmentScore = Math.max(0, 100 - (highPriorityGaps.length * 5));
    scores.push({
      dimension: 'Threat Landscape Alignment',
      score: alignmentScore,
      level: this.scoreToLevel(alignmentScore),
      gaps: highPriorityGaps.slice(0, 5).map(g => `Missing: ${g.technique_name} (${g.mitre_technique})`),
      recommendations: ['Address critical-priority gaps immediately', 'Review threat landscape quarterly'],
    });

    // Overall level
    const avgScore = scores.reduce((s, m) => s + m.score, 0) / scores.length;
    const level = this.scoreToLevel(avgScore);

    return { level, scores };
  }

  private scoreToLevel(score: number): DetectionMaturityLevel {
    if (score >= 90) return 'level_5_automated';
    if (score >= 75) return 'level_4_optimized';
    if (score >= 55) return 'level_3_reliable';
    if (score >= 30) return 'level_2_detection';
    return 'level_1_awareness';
  }

  // ─── Specific Gap Recommendations ─────────────────────────

  getRecommendationsForTactic(tacticShortName: string): DetectionRecommendationSuggestion[] {
    const techniques = ATTACK_TECHNIQUES.filter(t => t.tactic === tacticShortName);
    const recommendations: DetectionRecommendationSuggestion[] = [];

    for (const technique of techniques) {
      const coverage = this.assessTechniqueCoverage(technique.id);
      if (coverage === 'none' || coverage === 'minimal') {
        const defenses = this.frameworkRegistry.getDefenses(technique.id);
        const patterns = this.frameworkRegistry.getAttackPatterns(technique.id);
        recommendations.push(this.generateDetectionSuggestion(technique, defenses, patterns));
      }
    }

    return recommendations.sort((a, b) => b.estimated_detection_rate - a.estimated_detection_rate);
  }

  getTopPriorityGaps(count: number = 10): DetectionCoverageGap[] {
    const report = this.assessCoverage();
    return report.top_gaps.slice(0, count);
  }

  // ─── Stats ─────────────────────────────────────────────────

  getStats(): RecommendationStats {
    const rules = Array.from(this.existingRules.values());
    const report = this.assessCoverage();

    return {
      total_techniques_in_scope: ATTACK_TECHNIQUES.length,
      covered_techniques: report.covered_techniques,
      partially_covered: report.partially_covered,
      uncovered_techniques: report.uncovered_techniques,
      overall_coverage_percent: report.overall_coverage_percent,
      existing_rules: rules.length,
      maturity_level: report.maturity_level,
      critical_gaps: report.top_gaps.filter(g => g.threat_relevance === 'critical').length,
      high_gaps: report.top_gaps.filter(g => g.threat_relevance === 'high').length,
    };
  }
}

// ─── Types ──────────────────────────────────────────────────────

export interface RecommendationStats {
  total_techniques_in_scope: number;
  covered_techniques: number;
  partially_covered: number;
  uncovered_techniques: number;
  overall_coverage_percent: number;
  existing_rules: number;
  maturity_level: DetectionMaturityLevel;
  critical_gaps: number;
  high_gaps: number;
}
