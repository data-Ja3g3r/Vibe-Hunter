/**
 * Risk Engine - Risk Assessment, Attack Stage Inference, and Signal Fusion
 * 
 * Combines multiple weak signals into a unified risk assessment.
 * Maps observed behaviors to MITRE ATT&CK stages.
 * Calculates blast radius.
 */

import {
  RiskAssessment,
  RiskFactor,
  BlastRadius,
  MitreAttackStage,
  CorrelationResult,
  Anomaly,
  TemporalChain,
} from '../models/investigation';
import {
  SecurityEntity,
  DetectionEntity,
  SessionEntity,
  HostEntity,
  IdentityEntity,
} from '../models/entities';

// MITRE technique → tactic mapping (simplified but covering key techniques)
const TECHNIQUE_TO_TACTIC: Record<string, MitreAttackStage> = {
  'T1059': 'execution',
  'T1059.001': 'execution',
  'T1059.003': 'execution',
  'T1053': 'persistence',
  'T1053.005': 'persistence',
  'T1078': 'initial_access',      // Valid Accounts
  'T1078.001': 'initial_access',
  'T1078.002': 'initial_access',
  'T1110': 'credential_access',    // Brute Force
  'T1110.001': 'credential_access',
  'T1110.003': 'credential_access', // Password Spraying
  'T1003': 'credential_access',    // OS Credential Dumping
  'T1003.001': 'credential_access',
  'T1021': 'lateral_movement',     // Remote Services
  'T1021.001': 'lateral_movement', // RDP
  'T1021.002': 'lateral_movement', // SMB
  'T1021.004': 'lateral_movement', // SSH
  'T1076': 'lateral_movement',     // Remote Desktop
  'T1047': 'execution',            // WMI
  'T1055': 'defense_evasion',      // Process Injection
  'T1071': 'command_and_control',  // Application Layer Protocol
  'T1041': 'exfiltration',         // Exfiltration Over C2
  'T1048': 'exfiltration',         // Exfiltration Over Alternative Protocol
  'T1567': 'exfiltration',         // Exfiltration Over Web Service
  'T1486': 'impact',               // Data Encrypted for Impact (Ransomware)
  'T1489': 'impact',               // Service Stop
  'T1098': 'persistence',          // Account Manipulation
  'T1136': 'persistence',          // Create Account
  'T1068': 'privilege_escalation', // Exploitation for Privilege Escalation
  'T1548': 'privilege_escalation', // Abuse Elevation Control Mechanism
  'T1087': 'discovery',            // Account Discovery
  'T1082': 'discovery',            // System Information Discovery
  'T1083': 'discovery',            // File and Directory Discovery
  'T1018': 'discovery',            // Remote System Discovery
  'T1005': 'collection',           // Data from Local System
  'T1114': 'collection',           // Email Collection
  'T1560': 'collection',           // Archive Collected Data
};

// Attack stage ordering for progression inference
const ATTACK_STAGE_ORDER: MitreAttackStage[] = [
  'reconnaissance',
  'resource_development',
  'initial_access',
  'execution',
  'persistence',
  'privilege_escalation',
  'defense_evasion',
  'credential_access',
  'discovery',
  'lateral_movement',
  'collection',
  'command_and_control',
  'exfiltration',
  'impact',
];

export class RiskEngine {

  // ─── Main Risk Assessment ────────────────────────────────

  assess(correlation: CorrelationResult, allEntities: SecurityEntity[]): RiskAssessment {
    const riskFactors: RiskFactor[] = [];

    // 1. Severity-based risk from detections
    riskFactors.push(...this.assessDetectionSeverity(allEntities));

    // 2. Anomaly-based risk
    riskFactors.push(...this.assessAnomalies(correlation.anomalies));

    // 3. Asset criticality risk
    riskFactors.push(...this.assessAssetCriticality(allEntities));

    // 4. User privilege risk
    riskFactors.push(...this.assessUserPrivilege(allEntities));

    // 5. Temporal velocity risk
    riskFactors.push(...this.assessTemporalVelocity(correlation.temporal_chains));

    // 6. Cross-source corroboration (more sources = more confidence)
    riskFactors.push(...this.assessCrossSourceCorroboration(correlation.cross_source_links));

    // 7. Attack chain progression risk
    const attackStage = this.inferAttackStage(allEntities, correlation.temporal_chains);
    riskFactors.push(...this.assessAttackProgression(attackStage, allEntities));

    // Calculate overall score
    const overallScore = this.calculateOverallScore(riskFactors);
    const riskLevel = this.scoreToLevel(overallScore);
    const confidence = this.calculateConfidence(riskFactors, correlation);

    // Calculate blast radius
    const blastRadius = this.calculateBlastRadius(allEntities, correlation);

    // Generate recommended actions
    const actions = this.generateRecommendedActions(riskLevel, attackStage, riskFactors, blastRadius);

    return {
      assessment_id: `risk-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      correlation_id: correlation.correlation_id,
      overall_risk_score: overallScore,
      risk_level: riskLevel,
      confidence,
      attack_stage: attackStage,
      risk_factors: riskFactors,
      blast_radius: blastRadius,
      recommended_actions: actions,
    };
  }

  // ─── Detection Severity Assessment ───────────────────────

  private assessDetectionSeverity(entities: SecurityEntity[]): RiskFactor[] {
    const detections = entities.filter(e => e.entity_type === 'detection') as DetectionEntity[];
    if (detections.length === 0) return [];

    const severityScores: Record<string, number> = {
      'critical': 95, 'high': 75, 'medium': 50, 'low': 25, 'informational': 10,
    };

    const maxSeverity = Math.max(...detections.map(d => severityScores[d.severity] || 0));
    const avgSeverity = detections.reduce((sum, d) => sum + (severityScores[d.severity] || 0), 0) / detections.length;

    const factors: RiskFactor[] = [{
      factor_id: 'detection-severity',
      category: 'severity',
      description: `${detections.length} detection(s) found. Highest severity: ${detections.find(d => severityScores[d.severity] === maxSeverity)?.severity}`,
      weight: 0.3,
      score: Math.round((maxSeverity * 0.7 + avgSeverity * 0.3)),
      evidence: detections.map(d => `[${d.severity.toUpperCase()}] ${d.title} (${d.source})`),
      source: 'risk_engine',
    }];

    // Multiple high-severity detections amplify risk
    const highSevCount = detections.filter(d => severityScores[d.severity] >= 75).length;
    if (highSevCount > 1) {
      factors.push({
        factor_id: 'multi-detection',
        category: 'severity',
        description: `${highSevCount} high/critical severity detections - indicates active threat`,
        weight: 0.15,
        score: Math.min(100, highSevCount * 30),
        evidence: [`${highSevCount} detections at high or critical severity across sources`],
        source: 'risk_engine',
      });
    }

    return factors;
  }

  // ─── Anomaly Risk ────────────────────────────────────────

  private assessAnomalies(anomalies: Anomaly[]): RiskFactor[] {
    if (anomalies.length === 0) return [];

    return [{
      factor_id: 'anomaly-score',
      category: 'anomaly',
      description: `${anomalies.length} anomaly(ies) detected during correlation`,
      weight: 0.2,
      score: Math.min(100, anomalies.reduce((sum, a) => sum + a.deviation_score, 0) / anomalies.length),
      evidence: anomalies.map(a => `[${a.type}] ${a.description}`),
      source: 'risk_engine',
    }];
  }

  // ─── Asset Criticality ──────────────────────────────────

  private assessAssetCriticality(entities: SecurityEntity[]): RiskFactor[] {
    const hosts = entities.filter(e => e.entity_type === 'host') as HostEntity[];
    const criticalHosts = hosts.filter(h => h.asset_criticality === 'critical' || h.asset_criticality === 'high');

    if (criticalHosts.length === 0) return [];

    return [{
      factor_id: 'asset-criticality',
      category: 'asset_criticality',
      description: `${criticalHosts.length} high/critical asset(s) involved`,
      weight: 0.15,
      score: criticalHosts.some(h => h.asset_criticality === 'critical') ? 90 : 70,
      evidence: criticalHosts.map(h => `${h.hostname || h.id}: ${h.asset_criticality} criticality`),
      source: 'risk_engine',
    }];
  }

  // ─── User Privilege Risk ─────────────────────────────────

  private assessUserPrivilege(entities: SecurityEntity[]): RiskFactor[] {
    const identities = entities.filter(e => e.entity_type === 'identity') as IdentityEntity[];
    const privilegedUsers = identities.filter(i => i.privileged || i.account_type === 'admin');

    if (privilegedUsers.length === 0) return [];

    return [{
      factor_id: 'user-privilege',
      category: 'user_privilege',
      description: `${privilegedUsers.length} privileged/admin account(s) involved`,
      weight: 0.15,
      score: 85,
      evidence: privilegedUsers.map(i => `${i.username || i.email}: ${i.account_type} account${i.privileged ? ' (privileged)' : ''}`),
      source: 'risk_engine',
    }];
  }

  // ─── Temporal Velocity ───────────────────────────────────

  private assessTemporalVelocity(chains: TemporalChain[]): RiskFactor[] {
    if (chains.length === 0) return [];

    const maxChainLength = Math.max(...chains.map(c => c.events.length));
    
    return [{
      factor_id: 'temporal-velocity',
      category: 'velocity',
      description: `${chains.length} temporal chain(s) detected, longest has ${maxChainLength} events`,
      weight: 0.1,
      score: Math.min(100, maxChainLength * 15),
      evidence: chains.map(c => `Chain: ${c.pattern} (${c.events.length} events in ${this.formatTimeSpan(c.time_span.start, c.time_span.end)})`),
      source: 'risk_engine',
    }];
  }

  // ─── Cross-Source Corroboration ──────────────────────────

  private assessCrossSourceCorroboration(links: { confidence: number; link_type: string; entity_a_source: string; entity_b_source: string }[]): RiskFactor[] {
    if (links.length === 0) return [];

    const uniqueSources = new Set<string>();
    links.forEach(l => {
      uniqueSources.add(l.entity_a_source);
      uniqueSources.add(l.entity_b_source);
    });

    return [{
      factor_id: 'cross-source',
      category: 'confidence',
      description: `Activity corroborated across ${uniqueSources.size} independent source(s)`,
      weight: 0.1,
      score: Math.min(100, uniqueSources.size * 25),
      evidence: [`Entities linked across: ${Array.from(uniqueSources).join(', ')}`],
      source: 'risk_engine',
    }];
  }

  // ─── Attack Stage Inference ──────────────────────────────

  private inferAttackStage(entities: SecurityEntity[], chains: TemporalChain[]): MitreAttackStage | undefined {
    const detections = entities.filter(e => e.entity_type === 'detection') as DetectionEntity[];
    
    // Collect all observed tactics
    const observedTactics = new Set<MitreAttackStage>();

    for (const detection of detections) {
      // From explicit tactic field
      if (detection.tactic) {
        const normalizedTactic = detection.tactic.toLowerCase().replace(/\s+/g, '_') as MitreAttackStage;
        if (ATTACK_STAGE_ORDER.includes(normalizedTactic)) {
          observedTactics.add(normalizedTactic);
        }
      }

      // From technique mapping
      if (detection.technique) {
        const mappedTactic = TECHNIQUE_TO_TACTIC[detection.technique];
        if (mappedTactic) observedTactics.add(mappedTactic);
      }
    }

    if (observedTactics.size === 0) return undefined;

    // Find the latest stage in the attack progression
    let latestStageIndex = -1;
    for (const tactic of observedTactics) {
      const index = ATTACK_STAGE_ORDER.indexOf(tactic);
      if (index > latestStageIndex) {
        latestStageIndex = index;
      }
    }

    return latestStageIndex >= 0 ? ATTACK_STAGE_ORDER[latestStageIndex] : undefined;
  }

  private assessAttackProgression(stage: MitreAttackStage | undefined, entities: SecurityEntity[]): RiskFactor[] {
    if (!stage) return [];

    const stageIndex = ATTACK_STAGE_ORDER.indexOf(stage);
    // Later stages = higher risk
    const progressionScore = Math.round((stageIndex / (ATTACK_STAGE_ORDER.length - 1)) * 100);

    return [{
      factor_id: 'attack-progression',
      category: 'historical',
      description: `Latest observed attack stage: ${stage.replace(/_/g, ' ')} (stage ${stageIndex + 1}/${ATTACK_STAGE_ORDER.length})`,
      weight: 0.2,
      score: progressionScore,
      evidence: [
        `Attack has progressed to "${stage}" stage`,
        stageIndex >= 9 ? 'WARNING: Post-exploitation stage detected - active threat likely' : '',
      ].filter(Boolean),
      source: 'risk_engine',
    }];
  }

  // ─── Score Calculation ───────────────────────────────────

  private calculateOverallScore(factors: RiskFactor[]): number {
    if (factors.length === 0) return 0;

    const totalWeight = factors.reduce((sum, f) => sum + f.weight, 0);
    if (totalWeight === 0) return 0;

    const weightedScore = factors.reduce((sum, f) => sum + (f.score * f.weight), 0);
    return Math.round(weightedScore / totalWeight);
  }

  private scoreToLevel(score: number): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
    if (score >= 85) return 'critical';
    if (score >= 65) return 'high';
    if (score >= 40) return 'medium';
    if (score >= 15) return 'low';
    return 'informational';
  }

  private calculateConfidence(factors: RiskFactor[], correlation: CorrelationResult): number {
    let confidence = 50; // Base confidence

    // More sources = higher confidence
    const sourcesUsed = new Set(factors.map(f => f.source)).size;
    confidence += Math.min(20, sourcesUsed * 5);

    // Cross-source corroboration boosts confidence
    confidence += Math.min(15, correlation.cross_source_links.length * 5);

    // More evidence = higher confidence
    const totalEvidence = factors.reduce((sum, f) => sum + f.evidence.length, 0);
    confidence += Math.min(15, totalEvidence * 2);

    return Math.min(100, Math.max(0, confidence));
  }

  // ─── Blast Radius ────────────────────────────────────────

  private calculateBlastRadius(entities: SecurityEntity[], correlation: CorrelationResult): BlastRadius {
    const hosts = entities.filter(e => e.entity_type === 'host') as HostEntity[];
    const identities = entities.filter(e => e.entity_type === 'identity') as IdentityEntity[];
    const apps = entities.filter(e => e.entity_type === 'application');
    const dataAssets = entities.filter(e => e.entity_type === 'data_asset');

    const criticalAssets = [
      ...hosts.filter(h => h.asset_criticality === 'critical').map(h => `Host: ${h.hostname || h.id}`),
      ...identities.filter(i => i.privileged).map(i => `Identity: ${i.username || i.email}`),
    ];

    let scope: BlastRadius['estimated_scope'];
    const totalAffected = hosts.length + identities.length;
    if (totalAffected <= 2) scope = 'isolated';
    else if (totalAffected <= 5) scope = 'limited';
    else if (totalAffected <= 15) scope = 'department';
    else if (totalAffected <= 50) scope = 'cross_department';
    else scope = 'organization_wide';

    return {
      affected_hosts: hosts.length,
      affected_identities: identities.length,
      affected_applications: apps.length,
      affected_data_assets: dataAssets.length,
      critical_assets_at_risk: criticalAssets,
      estimated_scope: scope,
    };
  }

  // ─── Action Recommendations ──────────────────────────────

  private generateRecommendedActions(
    riskLevel: string,
    attackStage: MitreAttackStage | undefined,
    factors: RiskFactor[],
    blastRadius: BlastRadius
  ): string[] {
    const actions: string[] = [];

    // Risk-level based actions
    if (riskLevel === 'critical' || riskLevel === 'high') {
      actions.push('IMMEDIATE: Escalate to incident response team');
      actions.push('Isolate affected hosts from network');
    }

    // Attack-stage based actions
    if (attackStage) {
      const stageIndex = ATTACK_STAGE_ORDER.indexOf(attackStage);
      if (stageIndex >= ATTACK_STAGE_ORDER.indexOf('lateral_movement')) {
        actions.push('Check for persistence mechanisms on all affected hosts');
        actions.push('Force password reset for all affected identities');
        actions.push('Review privileged account access logs for the last 30 days');
      }
      if (stageIndex >= ATTACK_STAGE_ORDER.indexOf('exfiltration')) {
        actions.push('URGENT: Check DLP logs for data exfiltration evidence');
        actions.push('Block identified C2 domains/IPs at perimeter');
      }
      if (stageIndex >= ATTACK_STAGE_ORDER.indexOf('credential_access')) {
        actions.push('Reset credentials for compromised accounts');
        actions.push('Enable enhanced monitoring on affected hosts');
      }
    }

    // Blast radius actions
    if (blastRadius.critical_assets_at_risk.length > 0) {
      actions.push(`Priority: Assess ${blastRadius.critical_assets_at_risk.length} critical asset(s) at risk`);
    }

    // Generic actions based on risk factors
    if (factors.some(f => f.category === 'anomaly')) {
      actions.push('Investigate detected anomalies with expanded time range');
    }

    if (actions.length === 0) {
      actions.push('Continue monitoring - no immediate action required');
      actions.push('Consider expanding investigation scope if new signals emerge');
    }

    return actions;
  }

  // ─── Utilities ───────────────────────────────────────────

  private formatTimeSpan(start: string, end: string): string {
    const ms = new Date(end).getTime() - new Date(start).getTime();
    if (ms < 60000) return `${Math.round(ms / 1000)}s`;
    if (ms < 3600000) return `${Math.round(ms / 60000)}m`;
    if (ms < 86400000) return `${Math.round(ms / 3600000)}h`;
    return `${Math.round(ms / 86400000)}d`;
  }
}
