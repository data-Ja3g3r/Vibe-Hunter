/**
 * Falcon NGSIEM Connector — CQL Query Builder & Normalization
 * 
 * Translates investigation parameters into CrowdStrike Query Language (CQL)
 * queries for Falcon Next-Gen SIEM (LogScale). In production, these CQL
 * queries are sent to falcon-mcp's `search_ngsiem` tool.
 * 
 * CQL is NOT the same as FQL or KQL:
 *   - FQL (Falcon Query Language)  → Falcon API endpoints (detections, hosts, incidents)
 *   - CQL (CrowdStrike Query Language) → Falcon NGSIEM / LogScale log search
 *   - KQL (Kusto Query Language)   → Azure Sentinel / ADX
 * 
 * The NGSIEM is critical because it ingests third-party data:
 *   - Firewall logs (Palo Alto, Fortinet, Checkpoint)
 *   - DNS logs (Infoblox, Umbrella, Route53)
 *   - Proxy/WAF logs (Zscaler, Cloudflare, Akamai)
 *   - Cloud audit trails (AWS CloudTrail, Azure Activity, GCP Audit)
 *   - Identity logs (Okta, Entra ID, Ping)
 *   - Network flow (NetFlow, VPC Flow Logs)
 *   - Custom application logs
 * 
 * Reference: https://library.humio.com/data-analysis/syntax.html
 */

import { BaseConnector } from './base-connector';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity, DetectionEntity, SessionEntity, NetworkIndicator, HostEntity, IdentityEntity } from '../models/entities';

// ─── CQL Query Templates ─────────────────────────────────────

export interface CQLQuery {
  cql: string;
  repository: string;
  time_range: { start: string; end: string };
  description: string;
  expected_fields: string[];
}

/**
 * CQL Query Builder — deterministic translation of investigation
 * parameters into CrowdStrike Query Language for NGSIEM/LogScale.
 * 
 * Each method builds a CQL query string that would be passed to
 * falcon-mcp's `search_ngsiem` tool.
 */
export class CQLQueryBuilder {

  // ─── IOC Sweep ───────────────────────────────────────────
  // Sweep all NGSIEM repositories for indicators of compromise

  buildIOCSweep(indicators: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];

    const ips = indicators.filter(i => i.type === 'ip').map(i => i.value);
    const domains = indicators.filter(i => i.type === 'domain').map(i => i.value);
    const hashes = indicators.filter(i => i.type === 'hash').map(i => i.value);

    // IP sweep across all log sources
    if (ips.length > 0) {
      const ipList = ips.map(ip => `"${ip}"`).join(' OR ');
      queries.push({
        cql: [
          `${ipList}`,
          `| groupBy([#repo, src_ip, dest_ip, #event_simpleName], function=count())`,
          `| sort(_count, order=desc)`,
          `| head(100)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `IOC sweep: IPs ${ips.join(', ')} across all NGSIEM repositories`,
        expected_fields: ['#repo', 'src_ip', 'dest_ip', '#event_simpleName', '_count'],
      });

      // Network connection detail for matched IPs
      queries.push({
        cql: [
          `src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}]) OR dest_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])`,
          `| select([src_ip, dest_ip, src_port, dest_port, proto, duration, orig_bytes, resp_bytes, @timestamp, #event_simpleName])`,
          `| sort(@timestamp, order=desc)`,
          `| head(200)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `Network connection detail for IPs: ${ips.join(', ')}`,
        expected_fields: ['src_ip', 'dest_ip', 'src_port', 'dest_port', 'proto', 'duration', 'orig_bytes', 'resp_bytes'],
      });
    }

    // Domain sweep (DNS logs, proxy logs, firewall logs)
    if (domains.length > 0) {
      const domainList = domains.map(d => `"${d}"`).join(' OR ');
      queries.push({
        cql: [
          `${domainList}`,
          `| groupBy([#repo, query, answer, src_ip], function=count())`,
          `| sort(_count, order=desc)`,
          `| head(100)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `IOC sweep: domains ${domains.join(', ')} across DNS/proxy/firewall logs`,
        expected_fields: ['#repo', 'query', 'answer', 'src_ip', '_count'],
      });
    }

    // Hash sweep (endpoint telemetry)
    if (hashes.length > 0) {
      const hashList = hashes.map(h => `"${h}"`).join(' OR ');
      queries.push({
        cql: [
          `${hashList}`,
          `| groupBy([#repo, SHA256HashData, MD5HashData, FileName, ComputerName], function=count())`,
          `| sort(_count, order=desc)`,
          `| head(100)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `IOC sweep: hashes across endpoint telemetry`,
        expected_fields: ['SHA256HashData', 'MD5HashData', 'FileName', 'ComputerName', '_count'],
      });
    }

    return queries;
  }

  // ─── Authentication Anomaly Detection ────────────────────
  // Query third-party identity logs ingested into NGSIEM

  buildAuthAnomalyQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const emails = entities.filter(e => e.type === 'email').map(e => e.value);
    const usernames = entities.filter(e => e.type === 'username').map(e => e.value);
    const users = [...emails, ...usernames];

    // Failed authentication events across all identity sources
    queries.push({
      cql: [
        users.length > 0
          ? `(${users.map(u => `"${u}"`).join(' OR ')}) AND (outcome.result="FAILURE" OR EventResult="Failure" OR status="failure" OR ResultType!="0")`
          : `outcome.result="FAILURE" OR EventResult="Failure" OR status="failure"`,
        `| groupBy([actor.displayName, actor.alternateId, client.ipAddress, client.geographicalContext.country, outcome.reason, @timestamp], function=count())`,
        `| sort(_count, order=desc)`,
        `| head(200)`,
      ].join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `Failed authentication sweep${users.length > 0 ? ` for: ${users.join(', ')}` : ' across all users'}`,
      expected_fields: ['actor.displayName', 'actor.alternateId', 'client.ipAddress', 'client.geographicalContext.country', 'outcome.reason', '_count'],
    });

    // Impossible travel / geo-anomaly detection
    if (users.length > 0) {
      queries.push({
        cql: [
          `(${users.map(u => `"${u}"`).join(' OR ')})`,
          `| eventType = "user.session.start" OR eventType = "user.authentication.sso" OR #event_simpleName = "UserLogon"`,
          `| select([actor.displayName, actor.alternateId, client.ipAddress, client.geographicalContext.city, client.geographicalContext.country, client.geographicalContext.geolocation.lat, client.geographicalContext.geolocation.lon, @timestamp])`,
          `| sort(@timestamp)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `Geo-location timeline for impossible travel detection: ${users.join(', ')}`,
        expected_fields: ['actor.displayName', 'client.ipAddress', 'client.geographicalContext.city', 'client.geographicalContext.country'],
      });
    }

    // Brute force detection (high volume failed auth from single source)
    queries.push({
      cql: [
        `outcome.result="FAILURE" OR EventResult="Failure" OR ResultType!="0"`,
        `| timechart(function=count(), span=5m)`,
      ].join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Brute force detection: failed auth volume over 5-minute windows',
      expected_fields: ['_count', '_bucket'],
    });

    return queries;
  }

  // ─── Lateral Movement Detection ──────────────────────────
  // Hunt for lateral movement patterns in network/endpoint logs

  buildLateralMovementQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);
    const hostnames = entities.filter(e => e.type === 'hostname').map(e => e.value);

    // RDP/SMB/WinRM/SSH lateral movement patterns
    queries.push({
      cql: [
        `dest_port = in(values=["3389", "445", "5985", "5986", "22", "135"])`,
        ips.length > 0 ? `| src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}]) OR dest_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : '',
        `| groupBy([src_ip, dest_ip, dest_port, UserName, #event_simpleName], function=count())`,
        `| sort(_count, order=desc)`,
        `| head(100)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `Lateral movement pattern detection (RDP/SMB/WinRM/SSH)${ips.length > 0 ? ` from IPs: ${ips.join(', ')}` : ''}`,
      expected_fields: ['src_ip', 'dest_ip', 'dest_port', 'UserName', '_count'],
    });

    // PsExec / remote service creation
    queries.push({
      cql: [
        `#event_simpleName = in(values=["ProcessRollup2", "ServiceStarted", "NewExecutableWritten"])`,
        `| FileName = in(values=["*psexec*", "*paexec*", "*smbexec*", "*wmiexec*"]) OR ImageFileName = /(?i)(psexec|paexec|smbexec|wmiexec)/`,
        hostnames.length > 0 ? `| ComputerName = in(values=[${hostnames.map(h => `"${h}"`).join(', ')}])` : '',
        `| select([ComputerName, UserName, FileName, ImageFileName, CommandLine, @timestamp])`,
        `| sort(@timestamp, order=desc)`,
        `| head(100)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Remote execution tool detection (PsExec, WMIExec, SMBExec)',
      expected_fields: ['ComputerName', 'UserName', 'FileName', 'CommandLine'],
    });

    // Anomalous internal connections (fan-out detection)
    queries.push({
      cql: [
        `| in(#event_simpleName, values=["NetworkConnectIP4", "NetworkConnectIP6", "DnsRequest"])`,
        ips.length > 0 ? `| src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : `| src_ip = /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/`,
        `| dest_ip = /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/`,
        `| groupBy([src_ip], function=[count(), collect(dest_ip)])`,
        `| _count > 20`,
        `| sort(_count, order=desc)`,
        `| head(50)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Internal network fan-out detection (possible lateral movement reconnaissance)',
      expected_fields: ['src_ip', 'dest_ip', '_count'],
    });

    return queries;
  }

  // ─── Data Exfiltration Detection ─────────────────────────
  // Monitor for unusual outbound data transfers

  buildDataExfilQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);

    // Large outbound data transfers
    queries.push({
      cql: [
        `orig_bytes > 10000000`,  // > 10MB
        ips.length > 0 ? `| src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : '',
        `| dest_ip != /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/`,  // external destinations
        `| groupBy([src_ip, dest_ip, dest_port], function=[sum(orig_bytes), count()])`,
        `| eval(sizeInMB=_sum / 1048576)`,
        `| sort(sizeInMB, order=desc)`,
        `| head(50)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Large outbound data transfer detection (>10MB to external IPs)',
      expected_fields: ['src_ip', 'dest_ip', 'dest_port', 'sizeInMB', '_count'],
    });

    // Outbound data volume over time (anomaly baseline)
    queries.push({
      cql: [
        ips.length > 0 ? `src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : `src_ip = *`,
        `| dest_ip != /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/`,
        `| timechart(function=[sum(orig_bytes), avg(orig_bytes), max(orig_bytes)], span=10m)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Outbound data transfer volume over time (exfiltration baseline)',
      expected_fields: ['_sum', '_avg', '_max', '_bucket'],
    });

    // DNS exfiltration (unusually long DNS queries or high volume)
    queries.push({
      cql: [
        `#event_simpleName = "DnsRequest" OR #repo = /dns/`,
        `| query = /^.{50,}/`,  // DNS queries > 50 chars (possible tunneling)
        `| groupBy([query, src_ip, ComputerName], function=count())`,
        `| sort(_count, order=desc)`,
        `| head(50)`,
      ].join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'DNS exfiltration/tunneling detection (long query strings)',
      expected_fields: ['query', 'src_ip', 'ComputerName', '_count'],
    });

    return queries;
  }

  // ─── DNS Threat Hunting ──────────────────────────────────
  // Query DNS logs from Infoblox, Umbrella, Route53, etc.

  buildDNSHuntQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const domains = entities.filter(e => e.type === 'domain').map(e => e.value);
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);

    // Domain resolution lookup
    if (domains.length > 0) {
      queries.push({
        cql: [
          `query = in(values=[${domains.map(d => `"${d}"`).join(', ')}]) OR query = /(?i)(${domains.map(d => d.replace(/\./g, '\\.')).join('|')})/`,
          `| groupBy([query, answer, src_ip, ComputerName, #repo], function=count())`,
          `| sort(_count, order=desc)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `DNS resolution lookup for: ${domains.join(', ')}`,
        expected_fields: ['query', 'answer', 'src_ip', 'ComputerName', '_count'],
      });
    }

    // Newly observed domains (DGA detection)
    queries.push({
      cql: [
        `#event_simpleName = "DnsRequest" OR #repo = /dns/`,
        `| query = /^[a-z0-9]{15,}\\./`,  // Random-looking domain names
        `| groupBy([query], function=[count(), collect(src_ip)])`,
        `| _count < 5`,  // Rarely queried = suspicious
        `| sort(_count)`,
        `| head(100)`,
      ].join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'DGA detection: newly observed random-looking domains with low query count',
      expected_fields: ['query', 'src_ip', '_count'],
    });

    return queries;
  }

  // ─── Cloud Audit Trail Analysis ──────────────────────────
  // Query AWS CloudTrail, Azure Activity, GCP Audit logs ingested into NGSIEM

  buildCloudAuditQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const users = entities.filter(e => ['email', 'username'].includes(e.type)).map(e => e.value);
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);

    // AWS CloudTrail — high-risk API calls
    queries.push({
      cql: [
        `#repo = /cloudtrail/ OR eventSource = /.amazonaws.com/`,
        `| eventName = in(values=["CreateUser", "AttachUserPolicy", "CreateAccessKey", "PutBucketPolicy", "PutBucketAcl", "AuthorizeSecurityGroupIngress", "CreateKeyPair", "RunInstances", "AssumeRole", "GetSecretValue", "CreateLoginProfile"])`,
        users.length > 0 ? `| userIdentity.arn = /(?i)(${users.join('|')})/` : '',
        ips.length > 0 ? `| sourceIPAddress = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : '',
        `| select([eventName, eventSource, sourceIPAddress, userIdentity.arn, userAgent, awsRegion, errorCode, @timestamp])`,
        `| sort(@timestamp, order=desc)`,
        `| head(200)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `High-risk AWS API calls${users.length > 0 ? ` by: ${users.join(', ')}` : ''}`,
      expected_fields: ['eventName', 'sourceIPAddress', 'userIdentity.arn', 'awsRegion', 'errorCode'],
    });

    // Azure Activity — privilege escalation / resource modification
    queries.push({
      cql: [
        `#repo = /azure/ OR #repo = /entra/`,
        `| operationName = /(?i)(roleAssignment|password|credential|key|secret|policy)/`,
        users.length > 0 ? `| caller = /(?i)(${users.join('|')})/ OR identity.claims.upn = /(?i)(${users.join('|')})/` : '',
        `| select([operationName, caller, resultType, resourceId, @timestamp])`,
        `| sort(@timestamp, order=desc)`,
        `| head(200)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `Azure privilege/credential changes${users.length > 0 ? ` by: ${users.join(', ')}` : ''}`,
      expected_fields: ['operationName', 'caller', 'resultType', 'resourceId'],
    });

    return queries;
  }

  // ─── Firewall / Proxy Log Analysis ───────────────────────
  // Query Palo Alto, Fortinet, Zscaler, etc.

  buildFirewallQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);

    // Blocked/denied connections
    queries.push({
      cql: [
        `action = in(values=["deny", "block", "drop", "reject", "blocked"]) OR EventResult = "Denied"`,
        ips.length > 0 ? `| src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}]) OR dest_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : '',
        `| groupBy([src_ip, dest_ip, dest_port, action, #repo], function=count())`,
        `| sort(_count, order=desc)`,
        `| head(100)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `Firewall blocked connections${ips.length > 0 ? ` involving: ${ips.join(', ')}` : ''}`,
      expected_fields: ['src_ip', 'dest_ip', 'dest_port', 'action', '_count'],
    });

    // Connections to known bad ports (C2 common ports)
    queries.push({
      cql: [
        `action != "deny" AND action != "block" AND action != "drop"`,
        `| dest_port = in(values=["4444", "5555", "6666", "8443", "8888", "9001", "1337", "31337", "4443", "8080"])`,
        ips.length > 0 ? `| src_ip = in(values=[${ips.map(ip => `"${ip}"`).join(', ')}])` : '',
        `| groupBy([src_ip, dest_ip, dest_port], function=count())`,
        `| sort(_count, order=desc)`,
        `| head(50)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: 'Connections to common C2 ports (allowed through firewall)',
      expected_fields: ['src_ip', 'dest_ip', 'dest_port', '_count'],
    });

    return queries;
  }

  // ─── Process / Endpoint Telemetry ────────────────────────
  // Deep dive into Falcon endpoint data via NGSIEM

  buildProcessHuntQuery(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const hostnames = entities.filter(e => e.type === 'hostname').map(e => e.value);
    const hashes = entities.filter(e => e.type === 'hash').map(e => e.value);

    // Suspicious process execution patterns
    queries.push({
      cql: [
        `#event_simpleName = "ProcessRollup2"`,
        hostnames.length > 0 ? `| ComputerName = in(values=[${hostnames.map(h => `"${h}"`).join(', ')}])` : '',
        `| ImageFileName = /(?i)(powershell|cmd|wscript|cscript|mshta|regsvr32|rundll32|certutil|bitsadmin)/`,
        `| CommandLine = /(?i)(encodedcommand|bypass|hidden|downloadstring|invoke-expression|iex|certutil.*urlcache|bitsadmin.*transfer)/`,
        `| select([ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName, SHA256HashData, @timestamp])`,
        `| sort(@timestamp, order=desc)`,
        `| head(100)`,
      ].filter(Boolean).join('\n'),
      repository: '*',
      time_range: timeRange,
      description: `Suspicious process execution (LOLBins)${hostnames.length > 0 ? ` on: ${hostnames.join(', ')}` : ''}`,
      expected_fields: ['ComputerName', 'UserName', 'ImageFileName', 'CommandLine', 'ParentBaseFileName', 'SHA256HashData'],
    });

    // Process tree for specific hashes
    if (hashes.length > 0) {
      queries.push({
        cql: [
          `#event_simpleName = "ProcessRollup2"`,
          `| SHA256HashData = in(values=[${hashes.map(h => `"${h}"`).join(', ')}])`,
          `| select([ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName, SHA256HashData, @timestamp])`,
          `| sort(@timestamp, order=desc)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `Process execution for hashes: ${hashes.join(', ')}`,
        expected_fields: ['ComputerName', 'ImageFileName', 'CommandLine', 'SHA256HashData'],
      });
    }

    return queries;
  }

  // ─── Threat Intelligence Correlation ─────────────────────
  // Cross-reference NGSIEM data with Falcon Intel indicators

  buildThreatIntelCorrelation(entities: { value: string; type: string }[], timeRange: { start: string; end: string }): CQLQuery[] {
    const queries: CQLQuery[] = [];
    const ips = entities.filter(e => e.type === 'ip').map(e => e.value);
    const domains = entities.filter(e => e.type === 'domain').map(e => e.value);

    // Known threat actor infrastructure correlation
    if (ips.length > 0 || domains.length > 0) {
      const indicators = [
        ...ips.map(ip => `"${ip}"`),
        ...domains.map(d => `"${d}"`),
      ].join(' OR ');

      queries.push({
        cql: [
          `${indicators}`,
          `| case {`,
          `    dest_port = in(values=["4444", "5555", "8443", "8888"]) | threat_indicator := "c2_port";`,
          `    duration > 3600 | threat_indicator := "long_lived_connection";`,
          `    orig_bytes > 10000000 | threat_indicator := "large_transfer";`,
          `    * | threat_indicator := "observed"`,
          `  }`,
          `| groupBy([threat_indicator, src_ip, dest_ip, dest_port, #repo], function=count())`,
          `| sort(_count, order=desc)`,
        ].join('\n'),
        repository: '*',
        time_range: timeRange,
        description: `Threat intel correlation for IOCs across all NGSIEM data`,
        expected_fields: ['threat_indicator', 'src_ip', 'dest_ip', 'dest_port', '_count'],
      });
    }

    return queries;
  }

  // ─── Master Query Dispatcher ─────────────────────────────
  // Given an operation_id and parameters, generate the appropriate CQL queries

  buildQueries(operationId: string, parameters: Record<string, unknown>): CQLQuery[] {
    const entities = (parameters.entities || []) as { value: string; type: string }[];
    const indicators = (parameters.indicators || entities.filter(e => ['ip', 'domain', 'hash'].includes(e.type))) as { value: string; type: string }[];
    const timeRange = (parameters.time_range || {
      start: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString(),
      end: new Date().toISOString(),
    }) as { start: string; end: string };

    switch (operationId) {
      case 'ngsiem_ioc_sweep':
      case 'sweep_indicators':
        return this.buildIOCSweep(indicators, timeRange);

      case 'ngsiem_auth_anomalies':
      case 'search_identity_anomalies':
        return this.buildAuthAnomalyQuery(entities, timeRange);

      case 'ngsiem_lateral_movement':
      case 'detect_lateral_movement':
        return this.buildLateralMovementQuery(entities, timeRange);

      case 'ngsiem_data_exfil':
        return this.buildDataExfilQuery(entities, timeRange);

      case 'ngsiem_dns_hunt':
      case 'query_network_telemetry':
        return this.buildDNSHuntQuery(entities, timeRange);

      case 'ngsiem_cloud_audit':
        return this.buildCloudAuditQuery(entities, timeRange);

      case 'ngsiem_firewall':
        return this.buildFirewallQuery(entities, timeRange);

      case 'ngsiem_process_hunt':
      case 'search_detections':
        return this.buildProcessHuntQuery(entities, timeRange);

      case 'ngsiem_threat_intel':
      case 'check_indicators':
        return this.buildThreatIntelCorrelation(entities, timeRange);

      case 'ngsiem_full_hunt':
      default:
        // Comprehensive hunt — run all relevant query types
        return [
          ...this.buildIOCSweep(indicators, timeRange),
          ...this.buildAuthAnomalyQuery(entities, timeRange),
          ...this.buildLateralMovementQuery(entities, timeRange),
          ...this.buildDataExfilQuery(entities, timeRange),
          ...this.buildDNSHuntQuery(entities, timeRange),
          ...this.buildFirewallQuery(entities, timeRange),
          ...this.buildProcessHuntQuery(entities, timeRange),
        ];
    }
  }
}


// ─── NGSIEM Connector ─────────────────────────────────────────

export class NGSIEMConnector extends BaseConnector {
  readonly sourceId = 'falcon-ngsiem';
  private cqlBuilder = new CQLQueryBuilder();

  readonly registration: DataSourceRegistration = {
    source_id: 'falcon-ngsiem',
    source_name: 'CrowdStrike Falcon NGSIEM (LogScale)',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['detection', 'session', 'network_indicator', 'host', 'identity', 'application', 'data_asset'],
      operations: [
        {
          operation_id: 'ngsiem_ioc_sweep',
          description: 'Sweep IOCs (IPs, domains, hashes) across ALL third-party logs ingested into Falcon NGSIEM',
          input_schema: { type: 'object', properties: { indicators: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['network_indicator', 'detection', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 8000,
        },
        {
          operation_id: 'ngsiem_auth_anomalies',
          description: 'Detect authentication anomalies across Okta, Entra, PingIdentity, and other IdP logs in NGSIEM',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['identity', 'session'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 6000,
        },
        {
          operation_id: 'ngsiem_lateral_movement',
          description: 'Hunt for lateral movement (RDP, SMB, WinRM, SSH, PsExec) across endpoint and network logs in NGSIEM',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['session', 'host', 'identity'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 10000,
        },
        {
          operation_id: 'ngsiem_data_exfil',
          description: 'Detect data exfiltration via large outbound transfers, DNS tunneling across firewall/proxy/endpoint logs',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['network_indicator', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 8000,
        },
        {
          operation_id: 'ngsiem_dns_hunt',
          description: 'Hunt for DNS threats (DGA, tunneling, resolution of IOC domains) across DNS logs in NGSIEM',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['network_indicator', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 5000,
        },
        {
          operation_id: 'ngsiem_cloud_audit',
          description: 'Analyze AWS CloudTrail, Azure Activity, GCP Audit logs for privilege escalation and resource modification',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['identity', 'application', 'data_asset'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 7000,
        },
        {
          operation_id: 'ngsiem_firewall',
          description: 'Query firewall/proxy logs (Palo Alto, Fortinet, Zscaler) for blocked connections and C2 port activity',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['network_indicator', 'session'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 5000,
        },
        {
          operation_id: 'ngsiem_process_hunt',
          description: 'Hunt for suspicious process execution (LOLBins, encoded commands) in Falcon endpoint telemetry via NGSIEM',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 6000,
        },
        {
          operation_id: 'ngsiem_threat_intel',
          description: 'Correlate IOCs against NGSIEM data with threat-level categorization (C2, large transfers, long-lived connections)',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['network_indicator', 'detection'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 8000,
        },
        {
          operation_id: 'ngsiem_full_hunt',
          description: 'Comprehensive NGSIEM hunt — runs IOC sweep, auth anomalies, lateral movement, exfil, DNS, firewall, and process queries in parallel',
          input_schema: { type: 'object', properties: { entities: { type: 'array' }, time_range: { type: 'object' } } },
          output_entity_types: ['detection', 'session', 'network_indicator', 'host', 'identity'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 15000,
        },
      ],
      query_patterns: [
        { pattern_id: 'cql-ioc', description: 'IOC sweep via CQL', entity_input_type: 'ip|domain|hash', entity_output_types: ['network_indicator', 'detection', 'host'], example: '{ "indicators": [{ "value": "1.2.3.4", "type": "ip" }] }' },
        { pattern_id: 'cql-auth', description: 'Auth anomaly via CQL', entity_input_type: 'email|username', entity_output_types: ['identity', 'session'], example: '{ "entities": [{ "value": "user@co.com", "type": "email" }] }' },
        { pattern_id: 'cql-lateral', description: 'Lateral movement via CQL', entity_input_type: 'ip|hostname', entity_output_types: ['session', 'host'], example: '{ "entities": [{ "value": "10.0.1.50", "type": "ip" }] }' },
      ],
      data_retention_days: 365,
      real_time: false,
      batch_delay_seconds: 60,
      rate_limit_per_minute: 30,
      max_result_size: 50000,
    },
    connection: {
      mcp_server_url: 'stdio://falcon-mcp',
      mcp_transport: 'stdio',
      mcp_auth: { type: 'api_key', token_env_var: 'FALCON_CLIENT_ID' },
      timeout_ms: 120000,
      retry_count: 2,
      circuit_breaker_threshold: 3,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 5000,
      latency_p99_ms: 20000,
      error_rate_percent: 1.5,
      circuit_breaker_state: 'closed',
      available_operations: [
        'ngsiem_ioc_sweep', 'ngsiem_auth_anomalies', 'ngsiem_lateral_movement',
        'ngsiem_data_exfil', 'ngsiem_dns_hunt', 'ngsiem_cloud_audit',
        'ngsiem_firewall', 'ngsiem_process_hunt', 'ngsiem_threat_intel', 'ngsiem_full_hunt',
      ],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'security-engineering',
    sla_response_ms: 30000,
    registered_at: new Date().toISOString(),
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();

    try {
      // Build CQL queries from investigation parameters
      const cqlQueries = this.cqlBuilder.buildQueries(request.operation_id, request.parameters);

      // In production: Send each CQL query to falcon-mcp's search_ngsiem tool
      // const mcpClient = new MCPClient('stdio://falcon-mcp');
      // const results = await Promise.all(cqlQueries.map(q =>
      //   mcpClient.callTool('search_ngsiem', { query: q.cql, repository: q.repository, start: q.time_range.start, end: q.time_range.end })
      // ));

      // For reference architecture: return the generated CQL queries as metadata
      const rawData: Record<string, unknown> = {
        cql_queries: cqlQueries.map(q => ({
          cql: q.cql,
          repository: q.repository,
          time_range: q.time_range,
          description: q.description,
          expected_fields: q.expected_fields,
        })),
        query_count: cqlQueries.length,
        results: [],
      };

      const entities = this.normalize(rawData, request.operation_id);

      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(
        request,
        `NGSIEM query failed: ${err instanceof Error ? err.message : String(err)}`,
        true
      );
    }
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];
    const results = (rawData.results || []) as any[];

    for (const row of results) {
      // Normalize based on available fields (same as KQL connector pattern)
      if (row.src_ip || row.dest_ip) {
        entities.push(this.normalizeNetworkEvent(row));
      }
      if (row.ComputerName || row.hostname) {
        entities.push(this.normalizeHostEvent(row));
      }
      if (row['actor.displayName'] || row['actor.alternateId'] || row.UserName) {
        entities.push(this.normalizeIdentityEvent(row));
      }
      if (row.ImageFileName || row.CommandLine || row['#event_simpleName']) {
        entities.push(this.normalizeDetectionEvent(row));
      }
    }

    return entities;
  }

  private normalizeNetworkEvent(row: any): NetworkIndicator {
    return {
      entity_type: 'network_indicator',
      id: `ngsiem:net:${row.src_ip || row.dest_ip}:${row['@timestamp'] || Date.now()}`,
      indicator_type: 'ip',
      value: row.dest_ip || row.src_ip,
      reputation: row.threat_indicator ? 'malicious' : 'unknown',
      first_seen: row['@timestamp'],
      source: 'falcon-ngsiem',
      raw_ids: { ngsiem_repo: row['#repo'] },
    };
  }

  private normalizeHostEvent(row: any): HostEntity {
    return {
      entity_type: 'host',
      id: `ngsiem:host:${row.ComputerName || row.hostname}`,
      hostname: row.ComputerName || row.hostname,
      ip_addresses: [row.src_ip, row.dest_ip, row.local_ip].filter(Boolean),
      os_type: 'other',
      agent_id: row.aid,
      asset_criticality: 'unknown',
      tags: [],
      source: 'falcon-ngsiem',
      raw_ids: { ngsiem_repo: row['#repo'] },
    };
  }

  private normalizeIdentityEvent(row: any): IdentityEntity {
    return {
      entity_type: 'identity',
      id: `ngsiem:identity:${row['actor.alternateId'] || row.UserName}`,
      username: row['actor.alternateId'] || row.UserName,
      display_name: row['actor.displayName'],
      account_type: 'user',
      risk_level: 'none',
      status: 'active',
      source: 'falcon-ngsiem',
      raw_ids: { ngsiem_repo: row['#repo'] },
    };
  }

  private normalizeDetectionEvent(row: any): DetectionEntity {
    return {
      entity_type: 'detection',
      id: `ngsiem:detection:${row['#event_simpleName'] || 'event'}:${row['@timestamp'] || Date.now()}`,
      title: `${row['#event_simpleName'] || 'NGSIEM Event'}: ${row.ImageFileName || row.FileName || 'unknown'}`,
      description: row.CommandLine,
      severity: 'medium',
      tactic: row.Tactic,
      technique: row.Technique,
      status: 'new',
      related_host_ids: row.ComputerName ? [`ngsiem:host:${row.ComputerName}`] : [],
      related_identity_ids: row.UserName ? [`ngsiem:identity:${row.UserName}`] : [],
      timestamp: { observed: row['@timestamp'] || new Date().toISOString() },
      source: 'falcon-ngsiem',
      raw_ids: { ngsiem_event: row['#event_simpleName'], ngsiem_repo: row['#repo'] },
    };
  }
}
