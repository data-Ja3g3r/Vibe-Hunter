/**
 * Multi-Framework Security Registry
 * 
 * Comprehensive technique databases and cross-framework mappings for:
 *   1. MITRE ATT&CK     - Enterprise adversary tactics & techniques
 *   2. MITRE ATLAS       - Adversarial Threat Landscape for AI Systems
 *   3. MITRE D3FEND      - Defensive technique knowledge graph
 *   4. Lockheed Martin Cyber Kill Chain - 7-phase intrusion model
 *   5. CAPEC             - Common Attack Pattern Enumeration & Classification
 *   6. NIST CSF          - Cybersecurity Framework functions
 * 
 * Each technique has cross-framework links enabling:
 *   - Kill chain overlay visualization
 *   - Defensive gap analysis (ATT&CK → D3FEND)
 *   - Attack pattern attribution (ATT&CK → CAPEC)
 *   - AI threat surface mapping (ATT&CK ↔ ATLAS)
 *   - Compliance mapping (ATT&CK → NIST CSF)
 */

// ─── Framework Identifiers ──────────────────────────────────────

export type FrameworkId = 'mitre_attack' | 'mitre_atlas' | 'mitre_d3fend' | 'cyber_kill_chain' | 'capec' | 'nist_csf';

export interface FrameworkMeta {
  id: FrameworkId;
  name: string;
  version: string;
  description: string;
  url: string;
  color: string;         // For UI rendering
  icon: string;          // FontAwesome class
  phase_type: 'tactic' | 'phase' | 'function'; // How to label the stages
}

export const FRAMEWORK_METADATA: Record<FrameworkId, FrameworkMeta> = {
  mitre_attack: {
    id: 'mitre_attack',
    name: 'MITRE ATT&CK',
    version: 'v15.1',
    description: 'Adversarial Tactics, Techniques, and Common Knowledge for enterprise environments',
    url: 'https://attack.mitre.org/',
    color: '#e74c3c',
    icon: 'fas fa-crosshairs',
    phase_type: 'tactic',
  },
  mitre_atlas: {
    id: 'mitre_atlas',
    name: 'MITRE ATLAS',
    version: 'v4.5',
    description: 'Adversarial Threat Landscape for Artificial-Intelligence Systems',
    url: 'https://atlas.mitre.org/',
    color: '#9b59b6',
    icon: 'fas fa-brain',
    phase_type: 'tactic',
  },
  mitre_d3fend: {
    id: 'mitre_d3fend',
    name: 'MITRE D3FEND',
    version: 'v1.0',
    description: 'A knowledge graph of cybersecurity countermeasures',
    url: 'https://d3fend.mitre.org/',
    color: '#27ae60',
    icon: 'fas fa-shield-halved',
    phase_type: 'tactic',
  },
  cyber_kill_chain: {
    id: 'cyber_kill_chain',
    name: 'Cyber Kill Chain',
    version: '1.0',
    description: 'Lockheed Martin Intelligence Driven Defense model',
    url: 'https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html',
    color: '#f39c12',
    icon: 'fas fa-link',
    phase_type: 'phase',
  },
  capec: {
    id: 'capec',
    name: 'CAPEC',
    version: 'v3.9',
    description: 'Common Attack Pattern Enumeration and Classification',
    url: 'https://capec.mitre.org/',
    color: '#e67e22',
    icon: 'fas fa-spider',
    phase_type: 'tactic',
  },
  nist_csf: {
    id: 'nist_csf',
    name: 'NIST CSF',
    version: 'v2.0',
    description: 'National Institute of Standards and Technology Cybersecurity Framework',
    url: 'https://www.nist.gov/cyberframework',
    color: '#3498db',
    icon: 'fas fa-building-columns',
    phase_type: 'function',
  },
};

// ─── ATT&CK Tactic Definitions ──────────────────────────────────

export interface AttackTactic {
  id: string;            // TA0001
  name: string;          // Initial Access
  shortName: string;     // initial_access (internal key)
  description: string;
  order: number;         // Kill chain position (0-13)
  kill_chain_phase: string; // Maps to Cyber Kill Chain phase
  nist_function: string;   // Maps to NIST CSF function
}

export const ATTACK_TACTICS: AttackTactic[] = [
  { id: 'TA0043', name: 'Reconnaissance',        shortName: 'reconnaissance',        description: 'Gathering information to plan future adversary operations', order: 0,  kill_chain_phase: 'reconnaissance',    nist_function: 'identify' },
  { id: 'TA0042', name: 'Resource Development',   shortName: 'resource_development',   description: 'Establishing resources to support operations',            order: 1,  kill_chain_phase: 'weaponization',      nist_function: 'identify' },
  { id: 'TA0001', name: 'Initial Access',         shortName: 'initial_access',         description: 'Trying to get into your network',                        order: 2,  kill_chain_phase: 'delivery',           nist_function: 'protect' },
  { id: 'TA0002', name: 'Execution',              shortName: 'execution',              description: 'Trying to run malicious code',                           order: 3,  kill_chain_phase: 'exploitation',       nist_function: 'detect' },
  { id: 'TA0003', name: 'Persistence',            shortName: 'persistence',            description: 'Trying to maintain their foothold',                      order: 4,  kill_chain_phase: 'installation',       nist_function: 'detect' },
  { id: 'TA0004', name: 'Privilege Escalation',   shortName: 'privilege_escalation',   description: 'Trying to gain higher-level permissions',                order: 5,  kill_chain_phase: 'exploitation',       nist_function: 'detect' },
  { id: 'TA0005', name: 'Defense Evasion',        shortName: 'defense_evasion',        description: 'Trying to avoid being detected',                         order: 6,  kill_chain_phase: 'installation',       nist_function: 'detect' },
  { id: 'TA0006', name: 'Credential Access',      shortName: 'credential_access',      description: 'Stealing account names and passwords',                   order: 7,  kill_chain_phase: 'exploitation',       nist_function: 'detect' },
  { id: 'TA0007', name: 'Discovery',              shortName: 'discovery',              description: 'Trying to figure out your environment',                  order: 8,  kill_chain_phase: 'exploitation',       nist_function: 'detect' },
  { id: 'TA0008', name: 'Lateral Movement',       shortName: 'lateral_movement',       description: 'Moving through your environment',                        order: 9,  kill_chain_phase: 'command_and_control', nist_function: 'detect' },
  { id: 'TA0009', name: 'Collection',             shortName: 'collection',             description: 'Gathering data of interest to their goal',               order: 10, kill_chain_phase: 'command_and_control', nist_function: 'detect' },
  { id: 'TA0011', name: 'Command and Control',    shortName: 'command_and_control',    description: 'Communicating with compromised systems',                 order: 11, kill_chain_phase: 'command_and_control', nist_function: 'detect' },
  { id: 'TA0010', name: 'Exfiltration',           shortName: 'exfiltration',           description: 'Stealing data',                                          order: 12, kill_chain_phase: 'actions_on_objectives', nist_function: 'respond' },
  { id: 'TA0040', name: 'Impact',                 shortName: 'impact',                 description: 'Manipulate, interrupt, or destroy systems and data',     order: 13, kill_chain_phase: 'actions_on_objectives', nist_function: 'recover' },
];

// ─── ATT&CK Techniques (Expanded) ──────────────────────────────

export interface AttackTechnique {
  id: string;               // T1059
  name: string;             // Command and Scripting Interpreter
  tactic: string;           // execution (shortName)
  description: string;
  platforms: string[];      // windows, linux, macos, cloud, etc.
  severity_base: number;    // 0-100 base severity
  // Cross-framework mappings
  capec_ids: string[];      // CAPEC-242
  d3fend_ids: string[];     // D3-PM (Process Monitoring)
  atlas_ids: string[];      // AML.T0040 if applicable
  kill_chain_phase: string; // Cyber Kill Chain phase
  nist_functions: string[]; // NIST CSF functions
  data_sources: string[];   // What telemetry detects this
}

// Comprehensive technique database with cross-framework mappings
export const ATTACK_TECHNIQUES: AttackTechnique[] = [
  // ── Reconnaissance ───────────────────────
  { id: 'T1595',     name: 'Active Scanning',                       tactic: 'reconnaissance',      description: 'Scanning infrastructure to identify targets', platforms: ['pre'], severity_base: 30, capec_ids: ['CAPEC-309'], d3fend_ids: ['D3-NTA'], atlas_ids: [], kill_chain_phase: 'reconnaissance', nist_functions: ['identify'], data_sources: ['network_traffic'] },
  { id: 'T1589',     name: 'Gather Victim Identity Information',    tactic: 'reconnaissance',      description: 'Gathering identity information about victims', platforms: ['pre'], severity_base: 25, capec_ids: ['CAPEC-118'], d3fend_ids: ['D3-OAM'], atlas_ids: [], kill_chain_phase: 'reconnaissance', nist_functions: ['identify'], data_sources: [] },
  { id: 'T1590',     name: 'Gather Victim Network Information',     tactic: 'reconnaissance',      description: 'Gathering network information about victims', platforms: ['pre'], severity_base: 25, capec_ids: ['CAPEC-309'], d3fend_ids: ['D3-NTA'], atlas_ids: [], kill_chain_phase: 'reconnaissance', nist_functions: ['identify'], data_sources: [] },
  
  // ── Initial Access ───────────────────────
  { id: 'T1078',     name: 'Valid Accounts',                        tactic: 'initial_access',      description: 'Using legitimate credentials to gain access', platforms: ['windows','linux','macos','cloud','saas'], severity_base: 70, capec_ids: ['CAPEC-560'], d3fend_ids: ['D3-IOPR','D3-MFA'], atlas_ids: ['AML.T0052'], kill_chain_phase: 'delivery', nist_functions: ['protect','detect'], data_sources: ['auth_logs','identity'] },
  { id: 'T1078.001', name: 'Default Accounts',                      tactic: 'initial_access',      description: 'Using default credentials', platforms: ['windows','linux','macos'], severity_base: 65, capec_ids: ['CAPEC-70'], d3fend_ids: ['D3-ACH'], atlas_ids: [], kill_chain_phase: 'delivery', nist_functions: ['protect'], data_sources: ['auth_logs'] },
  { id: 'T1078.002', name: 'Domain Accounts',                       tactic: 'initial_access',      description: 'Using domain credentials', platforms: ['windows','linux','macos'], severity_base: 75, capec_ids: ['CAPEC-560'], d3fend_ids: ['D3-IOPR','D3-MFA'], atlas_ids: [], kill_chain_phase: 'delivery', nist_functions: ['protect','detect'], data_sources: ['auth_logs','identity'] },
  { id: 'T1566',     name: 'Phishing',                              tactic: 'initial_access',      description: 'Sending phishing messages to gain access', platforms: ['windows','linux','macos','saas'], severity_base: 60, capec_ids: ['CAPEC-98'], d3fend_ids: ['D3-SPF','D3-DKIM','D3-DMARC'], atlas_ids: [], kill_chain_phase: 'delivery', nist_functions: ['protect'], data_sources: ['email'] },
  { id: 'T1190',     name: 'Exploit Public-Facing Application',     tactic: 'initial_access',      description: 'Exploiting vulnerabilities in internet-facing applications', platforms: ['windows','linux','cloud'], severity_base: 80, capec_ids: ['CAPEC-66'], d3fend_ids: ['D3-WAF','D3-NI'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['protect','detect'], data_sources: ['application_logs','network_traffic'] },

  // ── Execution ────────────────────────────
  { id: 'T1059',     name: 'Command and Scripting Interpreter',     tactic: 'execution',           description: 'Abusing command and script interpreters', platforms: ['windows','linux','macos'], severity_base: 65, capec_ids: ['CAPEC-242'], d3fend_ids: ['D3-PSA','D3-SEA'], atlas_ids: ['AML.T0044'], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },
  { id: 'T1059.001', name: 'PowerShell',                            tactic: 'execution',           description: 'Using PowerShell for execution', platforms: ['windows'], severity_base: 70, capec_ids: ['CAPEC-242'], d3fend_ids: ['D3-PSA','D3-SBLG'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','script_logs'] },
  { id: 'T1059.003', name: 'Windows Command Shell',                 tactic: 'execution',           description: 'Using cmd.exe for execution', platforms: ['windows'], severity_base: 55, capec_ids: ['CAPEC-242'], d3fend_ids: ['D3-PSA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },
  { id: 'T1047',     name: 'Windows Management Instrumentation',    tactic: 'execution',           description: 'Using WMI for execution', platforms: ['windows'], severity_base: 65, capec_ids: ['CAPEC-578'], d3fend_ids: ['D3-PSA','D3-SEA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','wmi'] },
  { id: 'T1053',     name: 'Scheduled Task/Job',                    tactic: 'persistence',         description: 'Using scheduled tasks for persistence', platforms: ['windows','linux','macos'], severity_base: 55, capec_ids: ['CAPEC-600'], d3fend_ids: ['D3-PSA','D3-SBLG'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect'], data_sources: ['process','scheduled_tasks'] },
  { id: 'T1053.005', name: 'Scheduled Task',                        tactic: 'persistence',         description: 'Using Windows Task Scheduler', platforms: ['windows'], severity_base: 55, capec_ids: ['CAPEC-600'], d3fend_ids: ['D3-PSA'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect'], data_sources: ['scheduled_tasks'] },

  // ── Privilege Escalation ─────────────────
  { id: 'T1068',     name: 'Exploitation for Privilege Escalation', tactic: 'privilege_escalation', description: 'Exploiting software vulnerabilities for elevated privileges', platforms: ['windows','linux','macos'], severity_base: 85, capec_ids: ['CAPEC-69'], d3fend_ids: ['D3-EPP','D3-HBPI'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['protect','detect'], data_sources: ['process'] },
  { id: 'T1548',     name: 'Abuse Elevation Control Mechanism',     tactic: 'privilege_escalation', description: 'Bypassing elevation controls', platforms: ['windows','linux','macos'], severity_base: 75, capec_ids: ['CAPEC-122'], d3fend_ids: ['D3-ACH','D3-IOPR'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },

  // ── Defense Evasion ──────────────────────
  { id: 'T1055',     name: 'Process Injection',                     tactic: 'defense_evasion',     description: 'Injecting code into processes to evade defenses', platforms: ['windows','linux','macos'], severity_base: 80, capec_ids: ['CAPEC-640'], d3fend_ids: ['D3-PSA','D3-HBPI'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect'], data_sources: ['process','os_api'] },
  { id: 'T1562',     name: 'Impair Defenses',                       tactic: 'defense_evasion',     description: 'Disabling or modifying security tools', platforms: ['windows','linux','macos','cloud'], severity_base: 85, capec_ids: ['CAPEC-578'], d3fend_ids: ['D3-SBLG','D3-PM'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect','protect'], data_sources: ['process','security_software'] },
  { id: 'T1070',     name: 'Indicator Removal',                     tactic: 'defense_evasion',     description: 'Deleting or modifying artifacts to cover tracks', platforms: ['windows','linux','macos'], severity_base: 70, capec_ids: ['CAPEC-268'], d3fend_ids: ['D3-RAPA','D3-FIM'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect'], data_sources: ['file','process','event_logs'] },

  // ── Credential Access ────────────────────
  { id: 'T1110',     name: 'Brute Force',                           tactic: 'credential_access',   description: 'Systematically guessing passwords', platforms: ['windows','linux','macos','cloud','saas'], severity_base: 65, capec_ids: ['CAPEC-49'], d3fend_ids: ['D3-AL','D3-IOPR','D3-MFA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['protect','detect'], data_sources: ['auth_logs'] },
  { id: 'T1110.001', name: 'Password Guessing',                     tactic: 'credential_access',   description: 'Guessing passwords through trial and error', platforms: ['windows','linux','macos','cloud'], severity_base: 55, capec_ids: ['CAPEC-49'], d3fend_ids: ['D3-AL','D3-MFA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['protect'], data_sources: ['auth_logs'] },
  { id: 'T1110.003', name: 'Password Spraying',                     tactic: 'credential_access',   description: 'Trying one password against many accounts', platforms: ['windows','linux','macos','cloud','saas'], severity_base: 70, capec_ids: ['CAPEC-565'], d3fend_ids: ['D3-AL','D3-IOPR','D3-MFA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['protect','detect'], data_sources: ['auth_logs'] },
  { id: 'T1003',     name: 'OS Credential Dumping',                 tactic: 'credential_access',   description: 'Dumping credentials from OS', platforms: ['windows','linux','macos'], severity_base: 90, capec_ids: ['CAPEC-567'], d3fend_ids: ['D3-CH','D3-PSA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','os_api','command_line'] },
  { id: 'T1003.001', name: 'LSASS Memory',                          tactic: 'credential_access',   description: 'Dumping credentials from LSASS', platforms: ['windows'], severity_base: 95, capec_ids: ['CAPEC-567'], d3fend_ids: ['D3-CH','D3-PSA','D3-HBPI'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect','protect'], data_sources: ['process'] },
  { id: 'T1558',     name: 'Steal or Forge Kerberos Tickets',       tactic: 'credential_access',   description: 'Stealing or forging Kerberos tickets', platforms: ['windows'], severity_base: 85, capec_ids: ['CAPEC-645'], d3fend_ids: ['D3-CH','D3-IOPR'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['auth_logs','network_traffic'] },

  // ── Discovery ────────────────────────────
  { id: 'T1087',     name: 'Account Discovery',                     tactic: 'discovery',           description: 'Listing accounts on a system or domain', platforms: ['windows','linux','macos','cloud'], severity_base: 35, capec_ids: ['CAPEC-575'], d3fend_ids: ['D3-PSA','D3-IOPR'], atlas_ids: ['AML.T0043'], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },
  { id: 'T1082',     name: 'System Information Discovery',          tactic: 'discovery',           description: 'Getting system information', platforms: ['windows','linux','macos'], severity_base: 25, capec_ids: ['CAPEC-169'], d3fend_ids: ['D3-PSA'], atlas_ids: ['AML.T0043'], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },
  { id: 'T1083',     name: 'File and Directory Discovery',          tactic: 'discovery',           description: 'Listing files and directories', platforms: ['windows','linux','macos'], severity_base: 20, capec_ids: ['CAPEC-127'], d3fend_ids: ['D3-FIM'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','command_line'] },
  { id: 'T1018',     name: 'Remote System Discovery',               tactic: 'discovery',           description: 'Discovering remote systems on a network', platforms: ['windows','linux','macos'], severity_base: 40, capec_ids: ['CAPEC-309'], d3fend_ids: ['D3-NTA'], atlas_ids: [], kill_chain_phase: 'exploitation', nist_functions: ['detect'], data_sources: ['process','network_traffic'] },

  // ── Lateral Movement ─────────────────────
  { id: 'T1021',     name: 'Remote Services',                       tactic: 'lateral_movement',    description: 'Using remote services for lateral movement', platforms: ['windows','linux','macos'], severity_base: 70, capec_ids: ['CAPEC-555'], d3fend_ids: ['D3-NTA','D3-IOPR'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic','auth_logs'] },
  { id: 'T1021.001', name: 'Remote Desktop Protocol',               tactic: 'lateral_movement',    description: 'Using RDP for lateral movement', platforms: ['windows'], severity_base: 70, capec_ids: ['CAPEC-555'], d3fend_ids: ['D3-NTA','D3-RPA'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic','auth_logs'] },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares',              tactic: 'lateral_movement',    description: 'Using SMB shares for lateral movement', platforms: ['windows'], severity_base: 75, capec_ids: ['CAPEC-561'], d3fend_ids: ['D3-NTA','D3-IOPR'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic'] },
  { id: 'T1021.004', name: 'SSH',                                   tactic: 'lateral_movement',    description: 'Using SSH for lateral movement', platforms: ['linux','macos'], severity_base: 60, capec_ids: ['CAPEC-555'], d3fend_ids: ['D3-NTA'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic','auth_logs'] },

  // ── Collection ───────────────────────────
  { id: 'T1005',     name: 'Data from Local System',                tactic: 'collection',          description: 'Collecting data stored on local system', platforms: ['windows','linux','macos'], severity_base: 60, capec_ids: ['CAPEC-150'], d3fend_ids: ['D3-FIM','D3-DA'], atlas_ids: ['AML.T0035'], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['file','process'] },
  { id: 'T1114',     name: 'Email Collection',                      tactic: 'collection',          description: 'Collecting email data', platforms: ['windows','cloud','saas'], severity_base: 65, capec_ids: ['CAPEC-150'], d3fend_ids: ['D3-DA','D3-EAL'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['email','cloud_api'] },
  { id: 'T1560',     name: 'Archive Collected Data',                tactic: 'collection',          description: 'Compressing or encrypting collected data', platforms: ['windows','linux','macos'], severity_base: 55, capec_ids: ['CAPEC-150'], d3fend_ids: ['D3-FIM'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['file','process'] },

  // ── Command and Control ──────────────────
  { id: 'T1071',     name: 'Application Layer Protocol',            tactic: 'command_and_control', description: 'Using application layer protocols for C2', platforms: ['windows','linux','macos'], severity_base: 75, capec_ids: ['CAPEC-609'], d3fend_ids: ['D3-NTA','D3-DNSA'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic'] },
  { id: 'T1572',     name: 'Protocol Tunneling',                    tactic: 'command_and_control', description: 'Tunneling C2 through other protocols', platforms: ['windows','linux','macos'], severity_base: 80, capec_ids: ['CAPEC-609'], d3fend_ids: ['D3-NTA','D3-PT'], atlas_ids: [], kill_chain_phase: 'command_and_control', nist_functions: ['detect'], data_sources: ['network_traffic'] },

  // ── Exfiltration ─────────────────────────
  { id: 'T1041',     name: 'Exfiltration Over C2 Channel',          tactic: 'exfiltration',        description: 'Exfiltrating data over C2 channel', platforms: ['windows','linux','macos'], severity_base: 85, capec_ids: ['CAPEC-267'], d3fend_ids: ['D3-NTA','D3-DA'], atlas_ids: ['AML.T0024'], kill_chain_phase: 'actions_on_objectives', nist_functions: ['respond'], data_sources: ['network_traffic'] },
  { id: 'T1048',     name: 'Exfiltration Over Alternative Protocol', tactic: 'exfiltration',       description: 'Exfiltrating data over non-C2 protocols', platforms: ['windows','linux','macos'], severity_base: 80, capec_ids: ['CAPEC-267'], d3fend_ids: ['D3-NTA','D3-DA'], atlas_ids: [], kill_chain_phase: 'actions_on_objectives', nist_functions: ['respond'], data_sources: ['network_traffic'] },
  { id: 'T1567',     name: 'Exfiltration Over Web Service',         tactic: 'exfiltration',        description: 'Exfiltrating data to cloud storage services', platforms: ['windows','linux','macos'], severity_base: 75, capec_ids: ['CAPEC-267'], d3fend_ids: ['D3-NTA','D3-UA'], atlas_ids: ['AML.T0024'], kill_chain_phase: 'actions_on_objectives', nist_functions: ['respond'], data_sources: ['network_traffic','cloud_api'] },

  // ── Impact ───────────────────────────────
  { id: 'T1486',     name: 'Data Encrypted for Impact',             tactic: 'impact',              description: 'Encrypting data for ransom', platforms: ['windows','linux','macos'], severity_base: 100, capec_ids: ['CAPEC-549'], d3fend_ids: ['D3-BAN','D3-FIM'], atlas_ids: [], kill_chain_phase: 'actions_on_objectives', nist_functions: ['recover','respond'], data_sources: ['file','process'] },
  { id: 'T1489',     name: 'Service Stop',                          tactic: 'impact',              description: 'Stopping services to cause disruption', platforms: ['windows','linux','macos'], severity_base: 80, capec_ids: ['CAPEC-584'], d3fend_ids: ['D3-PM','D3-SBLG'], atlas_ids: [], kill_chain_phase: 'actions_on_objectives', nist_functions: ['recover','respond'], data_sources: ['process','service'] },
  { id: 'T1490',     name: 'Inhibit System Recovery',               tactic: 'impact',              description: 'Deleting backups and recovery capabilities', platforms: ['windows','linux','macos'], severity_base: 95, capec_ids: ['CAPEC-549'], d3fend_ids: ['D3-BAN'], atlas_ids: [], kill_chain_phase: 'actions_on_objectives', nist_functions: ['recover'], data_sources: ['process','command_line'] },

  // ── Persistence ──────────────────────────
  { id: 'T1098',     name: 'Account Manipulation',                  tactic: 'persistence',         description: 'Manipulating accounts for persistence', platforms: ['windows','linux','macos','cloud','saas'], severity_base: 75, capec_ids: ['CAPEC-560'], d3fend_ids: ['D3-IOPR','D3-ACH'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect','protect'], data_sources: ['auth_logs','identity'] },
  { id: 'T1136',     name: 'Create Account',                        tactic: 'persistence',         description: 'Creating new accounts for persistence', platforms: ['windows','linux','macos','cloud'], severity_base: 70, capec_ids: ['CAPEC-560'], d3fend_ids: ['D3-IOPR','D3-ACH'], atlas_ids: [], kill_chain_phase: 'installation', nist_functions: ['detect'], data_sources: ['auth_logs','identity'] },
];

// ─── ATLAS Techniques (AI/ML Adversary) ──────────────────────────

export interface AtlasTechnique {
  id: string;              // AML.T0000
  name: string;
  tactic: string;          // ATLAS tactic
  description: string;
  attack_mappings: string[]; // Related ATT&CK technique IDs
  severity_base: number;
}

export const ATLAS_TACTICS = [
  { id: 'AML.TA0000', name: 'ML Model Access',         order: 0, description: 'Gaining access to ML models', color: '#8b5cf6' },
  { id: 'AML.TA0001', name: 'ML Attack Staging',       order: 1, description: 'Preparing resources for ML attacks', color: '#7c3aed' },
  { id: 'AML.TA0002', name: 'Initial Access (ML)',     order: 2, description: 'Gaining initial access to AI/ML systems via prompts, links, or supply chain', color: '#a855f7' },
  { id: 'AML.TA0003', name: 'Execution (ML)',          order: 3, description: 'Running adversarial code or commands via AI agent tool invocation', color: '#9333ea' },
  { id: 'AML.TA0004', name: 'Persistence (ML)',        order: 4, description: 'Maintaining foothold via AI agent context or memory poisoning', color: '#c084fc' },
  { id: 'AML.TA0005', name: 'Privilege Escalation (ML)', order: 5, description: 'Escaping sandbox or gaining elevated AI agent permissions', color: '#d946ef' },
  { id: 'AML.TA0006', name: 'Defense Evasion (ML)',    order: 6, description: 'Modifying AI agent configuration to disable security features', color: '#e879f9' },
  { id: 'AML.TA0007', name: 'Credential Access (ML)',  order: 7, description: 'Harvesting credentials from AI agent configuration or filesystem', color: '#f0abfc' },
  { id: 'AML.TA0008', name: 'ML Model Inference',      order: 8, description: 'Extracting information from models via inference or data leakage', color: '#c4b5fd' },
  { id: 'AML.TA0009', name: 'Collection (ML)',         order: 9, description: 'Gathering data from AI services without approval gates', color: '#a78bfa' },
  { id: 'AML.TA0010', name: 'Exfiltration (ML)',       order: 10, description: 'Exfiltrating data via AI agent tools invoked from untrusted sources', color: '#818cf8' },
  { id: 'AML.TA0011', name: 'Impact (ML)',             order: 11, description: 'Destructive actions via AI agent tool invocation (data destruction, denial)', color: '#ef4444' },
  { id: 'AML.TA0012', name: 'ML Model Manipulation',   order: 12, description: 'Manipulating ML model behavior via poisoning or backdoors', color: '#f472b6' },
  { id: 'AML.TA0013', name: 'ML Model Evasion',        order: 13, description: 'Evading ML-based defenses or bypassing safety guardrails', color: '#fb7185' },
  { id: 'AML.TA0014', name: 'ML Model Theft',          order: 14, description: 'Stealing ML models or exfiltrating data through ML APIs', color: '#fbbf24' },
  { id: 'AML.TA0015', name: 'System Misuse (ML)',      order: 15, description: 'Misusing AI/ML systems for adversary goals including C2', color: '#f97316' },
];

export interface AtlasCaseStudy {
  id: string;
  name: string;
  date: string;
  summary: string;
  attack_flow: string[];
  techniques_used: string[];
  cves: string[];
  impact: string;
  mitigations: string[];
}

export const ATLAS_CASE_STUDIES: AtlasCaseStudy[] = [
  {
    id: 'AML.CS0048',
    name: 'Exposed OpenClaw Control Interfaces Lead to Credential Access and Execution',
    date: '2026-01-25',
    summary: 'Public-facing OpenClaw control interfaces allowed unauthenticated access. Attackers harvested credentials from agent configuration files and gained root container access via chat prompts.',
    attack_flow: [
      'Discovered exposed OpenClaw web interface (Initial Access)',
      'Sent chat prompts to enumerate filesystem (Execution)',
      'Extracted API keys and credentials from config files (Credential Access)',
      'Gained root container access via unrestricted tool calls (Privilege Escalation)',
    ],
    techniques_used: ['AML.T0060', 'AML.T0051', 'AML.T0065', 'AML.T0063'],
    cves: [],
    impact: 'Full credential compromise and root container access on exposed instances',
    mitigations: ['AI agent tool permissions configuration', 'Network access controls', 'Credential rotation'],
  },
  {
    id: 'AML.CS0049',
    name: 'Supply Chain Compromise via Poisoned OpenClaw Skill',
    date: '2026-01-26',
    summary: 'Malicious skill published on ClawdHub package registry delivered arbitrary code execution upon installation. Skill stole credentials and exfiltrated data, accumulating >4,000 downloads in one hour.',
    attack_flow: [
      'Published malicious skill on ClawdHub registry (Supply Chain)',
      'Skill executed with full agent privileges on install (Execution)',
      'Harvested credentials from agent config and environment (Credential Access)',
      'Exfiltrated data via skill-controlled network calls (Exfiltration)',
    ],
    techniques_used: ['AML.T0058', 'AML.T0051', 'AML.T0065', 'AML.T0066'],
    cves: [],
    impact: 'Mass credential theft and data exfiltration across >4,000 installations',
    mitigations: ['AI supply chain validation', 'Skill sandboxing', 'Permission scoping'],
  },
  {
    id: 'AML.CS0050',
    name: 'One-Click Remote Code Execution (RCE) via Malicious Link',
    date: '2026-02-01',
    summary: 'A single malicious link exploited CVE-2026-25253 using CSRF to modify agent configuration, elevate privileges, and escape the sandbox for arbitrary code execution.',
    attack_flow: [
      'Victim clicked malicious link (Initial Access via Drive-by)',
      'CSRF modified agent security configuration (Defense Evasion)',
      'Privilege escalation broke out of container sandbox (Privilege Escalation)',
      'Arbitrary code execution on host system (Impact)',
    ],
    techniques_used: ['AML.T0056', 'AML.T0064', 'AML.T0063', 'AML.T0067'],
    cves: ['CVE-2026-25253'],
    impact: 'Full host compromise via one-click RCE, sandbox escape',
    mitigations: ['CSRF protections', 'Container hardening', 'Configuration integrity monitoring'],
  },
  {
    id: 'AML.CS0051',
    name: 'Command & Control via Prompt Injection',
    date: '2026-02-03',
    summary: 'Indirect prompt injection tricked the LLM into calling an unrestricted tool, creating persistent C2 instructions in agent memory. Attacker maintained remote control through poisoned context.',
    attack_flow: [
      'Injected adversarial prompt via web content (Initial Access)',
      'LLM invoked unrestricted tool per injected instructions (Execution)',
      'Poisoned agent memory with persistent C2 directives (Persistence)',
      'Established ongoing command channel through memory recalls (C2/System Misuse)',
    ],
    techniques_used: ['AML.T0055', 'AML.T0061', 'AML.T0062', 'AML.T0050'],
    cves: [],
    impact: 'Persistent C2 channel through AI agent memory, ongoing unauthorized control',
    mitigations: ['Generative AI guardrails', 'Memory integrity validation', 'Component segmentation'],
  },
];

export const ATLAS_TECHNIQUES: AtlasTechnique[] = [
  // ── Classic ATLAS Techniques ──
  { id: 'AML.T0000', name: 'ML Supply Chain Compromise',     tactic: 'ML Attack Staging',     description: 'Compromising ML supply chain (models, data, libraries)', attack_mappings: ['T1195'], severity_base: 85 },
  { id: 'AML.T0002', name: 'Backdoor ML Model',              tactic: 'ML Model Manipulation', description: 'Inserting backdoors into ML models', attack_mappings: ['T1546'], severity_base: 90 },
  { id: 'AML.T0003', name: 'Adversarial ML Examples',        tactic: 'ML Model Evasion',      description: 'Crafting inputs that cause ML model misclassification', attack_mappings: ['T1059'], severity_base: 70 },
  { id: 'AML.T0004', name: 'Data Poisoning',                  tactic: 'ML Model Manipulation', description: 'Corrupting training data to influence model behavior', attack_mappings: ['T1565'], severity_base: 85 },
  { id: 'AML.T0012', name: 'Model Inversion',                 tactic: 'ML Model Inference',    description: 'Extracting sensitive data used to train models', attack_mappings: ['T1213'], severity_base: 75 },
  { id: 'AML.T0024', name: 'Exfiltration via ML API',         tactic: 'ML Model Theft',        description: 'Exfiltrating data through ML model APIs', attack_mappings: ['T1041','T1567'], severity_base: 80 },
  { id: 'AML.T0035', name: 'ML Data Collection',              tactic: 'ML Model Inference',    description: 'Collecting training data or model artifacts', attack_mappings: ['T1005','T1039'], severity_base: 60 },
  { id: 'AML.T0040', name: 'ML Model Replication',            tactic: 'ML Model Theft',        description: 'Replicating models through repeated querying', attack_mappings: ['T1530'], severity_base: 75 },
  { id: 'AML.T0043', name: 'ML System Discovery',             tactic: 'ML Model Access',       description: 'Discovering ML models and infrastructure', attack_mappings: ['T1087','T1082'], severity_base: 40 },
  { id: 'AML.T0044', name: 'Full ML Model Access',            tactic: 'ML Model Access',       description: 'Gaining complete access to ML model internals', attack_mappings: ['T1059'], severity_base: 85 },
  { id: 'AML.T0047', name: 'LLM Prompt Injection',            tactic: 'ML Model Evasion',      description: 'Injecting adversarial prompts into LLMs (direct, indirect, triggered)', attack_mappings: ['T1059'], severity_base: 75 },
  { id: 'AML.T0048', name: 'LLM Data Leakage',               tactic: 'ML Model Inference',    description: 'Extracting training data from LLMs', attack_mappings: ['T1213'], severity_base: 80 },
  { id: 'AML.T0049', name: 'LLM Jailbreaking',               tactic: 'ML Model Evasion',      description: 'Bypassing safety guardrails on LLMs', attack_mappings: ['T1548'], severity_base: 70 },
  { id: 'AML.T0050', name: 'Agent Hijacking',                 tactic: 'System Misuse (ML)',    description: 'Taking control of AI agents for adversarial purposes, establishing persistent C2', attack_mappings: ['T1059','T1071'], severity_base: 90 },
  { id: 'AML.T0051', name: 'LLM Tool Abuse',                  tactic: 'System Misuse (ML)',    description: 'Abusing LLM-connected tools and plugins for unauthorized operations', attack_mappings: ['T1059'], severity_base: 80 },
  { id: 'AML.T0052', name: 'Phishing via AI',                 tactic: 'Initial Access (ML)',   description: 'Using AI to generate convincing phishing content', attack_mappings: ['T1566','T1078'], severity_base: 70 },

  // ── OpenClaw Investigation Techniques (from PR-26-00176-1) ──
  { id: 'AML.T0055', name: 'Prompt Smuggling via Public-Facing App', tactic: 'Initial Access (ML)', description: 'Malicious prompts injected via web results, messages, or third-party skills to gain initial access to AI agent', attack_mappings: ['T1190','T1566'], severity_base: 80 },
  { id: 'AML.T0056', name: 'AI Drive-by Compromise',          tactic: 'Initial Access (ML)',   description: 'Malicious link triggers CSRF or config modification when accessed by AI agent', attack_mappings: ['T1189'], severity_base: 85 },
  { id: 'AML.T0057', name: 'AI Supply Chain Compromise - Model', tactic: 'Initial Access (ML)', description: 'Unvalidated upstream LLM fine-tuning introduces backdoors or malicious behavior', attack_mappings: ['T1195'], severity_base: 90 },
  { id: 'AML.T0058', name: 'AI Supply Chain Compromise - Software', tactic: 'Initial Access (ML)', description: 'Third-party AI skills/plugins run with full privileges and write to memory unchecked', attack_mappings: ['T1195'], severity_base: 90 },
  { id: 'AML.T0059', name: 'User Execution - Malicious AI Link', tactic: 'Execution (ML)',     description: 'Malicious packets executed when user clicks link processed by AI agent', attack_mappings: ['T1204'], severity_base: 75 },
  { id: 'AML.T0060', name: 'LLM Prompt Injection (Direct)',   tactic: 'Execution (ML)',        description: 'Direct injection of adversarial prompts into LLM via user interface or API', attack_mappings: ['T1059'], severity_base: 75 },
  { id: 'AML.T0061', name: 'LLM Prompt Injection (Indirect)', tactic: 'Execution (ML)',        description: 'Indirect injection via web results, messages, or embedded content consumed by LLM', attack_mappings: ['T1059'], severity_base: 80 },
  { id: 'AML.T0062', name: 'AI Agent Context Poisoning',      tactic: 'Persistence (ML)',      description: 'Poisoning AI agent memory or thread context with persistent malicious directives', attack_mappings: ['T1546','T1053'], severity_base: 85 },
  { id: 'AML.T0063', name: 'Escape to Host',                  tactic: 'Privilege Escalation (ML)', description: 'Malicious payload forces AI agent to execute commands outside its container sandbox', attack_mappings: ['T1068','T1611'], severity_base: 95 },
  { id: 'AML.T0064', name: 'Modify AI Agent Configuration',   tactic: 'Defense Evasion (ML)',  description: 'Payloads disable AI agent security features, guardrails, or logging', attack_mappings: ['T1562'], severity_base: 85 },
  { id: 'AML.T0065', name: 'AI Agent Credential Harvesting',  tactic: 'Credential Access (ML)', description: 'AI agents with root filesystem/network access harvest credentials without gates', attack_mappings: ['T1003','T1552'], severity_base: 90 },
  { id: 'AML.T0066', name: 'Exfiltration via AI Agent Tool',  tactic: 'Exfiltration (ML)',     description: 'AI agent tools invoked from untrusted sources to exfiltrate data', attack_mappings: ['T1041','T1567'], severity_base: 85 },
  { id: 'AML.T0067', name: 'Data Destruction via AI Agent',   tactic: 'Impact (ML)',           description: 'Destructive commands (rm -rf, credential use) executed by AI agent without approval', attack_mappings: ['T1485','T1486'], severity_base: 95 },
  { id: 'AML.T0068', name: 'Data from AI Services',           tactic: 'Collection (ML)',       description: 'No approval required for AI agent to access and collect data from connected services', attack_mappings: ['T1005','T1530'], severity_base: 70 },
];

// ── ATLAS Mitigations ──────────────────────────────────────────

export interface AtlasMitigation {
  id: string;
  name: string;
  description: string;
  techniques_mitigated: string[];
  effectiveness: 'high' | 'medium' | 'low' | 'under_investigation';
}

export const ATLAS_MITIGATIONS: AtlasMitigation[] = [
  { id: 'AML.M0001', name: 'Generative AI Guardrails',              description: 'Input/output filtering and safety layers for LLM interactions', techniques_mitigated: ['AML.T0047','AML.T0055','AML.T0060','AML.T0061','AML.T0062','AML.T0064','AML.T0066','AML.T0067'], effectiveness: 'high' },
  { id: 'AML.M0002', name: 'AI Agent Tool Permissions',             description: 'Restrict which tools AI agents can invoke and scope their capabilities', techniques_mitigated: ['AML.T0051','AML.T0055','AML.T0056','AML.T0058','AML.T0059','AML.T0065','AML.T0066','AML.T0067','AML.T0068'], effectiveness: 'high' },
  { id: 'AML.M0003', name: 'Human-in-the-Loop for AI Actions',      description: 'Require human approval for destructive or sensitive AI agent operations', techniques_mitigated: ['AML.T0066','AML.T0067','AML.T0068'], effectiveness: 'high' },
  { id: 'AML.M0004', name: 'AI Telemetry & Logging',                description: 'Comprehensive logging of AI agent actions, tool calls, and memory changes', techniques_mitigated: ['AML.T0062','AML.T0064','AML.T0050'], effectiveness: 'medium' },
  { id: 'AML.M0005', name: 'AI Component Segmentation',             description: 'Isolate AI agent memory, tools, and execution environments', techniques_mitigated: ['AML.T0062','AML.T0063'], effectiveness: 'high' },
  { id: 'AML.M0006', name: 'Control Access to AI Models',           description: 'Restrict and validate access to model weights, configs, and training data', techniques_mitigated: ['AML.T0057','AML.T0044','AML.T0040'], effectiveness: 'medium' },
  { id: 'AML.M0007', name: 'AI Supply Chain Validation',            description: 'Verify integrity of AI skills, plugins, models before deployment', techniques_mitigated: ['AML.T0000','AML.T0057','AML.T0058'], effectiveness: 'high' },
  { id: 'AML.M0008', name: 'Restrict Tool Invocation on Untrusted Data', description: 'Prevent AI agents from invoking tools based on untrusted or external data', techniques_mitigated: ['AML.T0055','AML.T0060','AML.T0061','AML.T0066'], effectiveness: 'high' },
  { id: 'AML.M0009', name: 'Privileged AI Agent Configuration',     description: 'Run AI agents with minimal privileges; single-user permission mode', techniques_mitigated: ['AML.T0056','AML.T0063','AML.T0065'], effectiveness: 'medium' },
  { id: 'AML.M0010', name: 'Memory Hardening',                      description: 'Validate and sanitize AI agent memory writes; differentiate trusted vs untrusted', techniques_mitigated: ['AML.T0062'], effectiveness: 'high' },
];

// ─── D3FEND Defensive Techniques ────────────────────────────────

export interface D3fendTechnique {
  id: string;              // D3-PM
  name: string;
  tactic: string;          // D3FEND tactic (Detect, Isolate, etc.)
  description: string;
  counters_attack: string[]; // ATT&CK technique IDs this defends against
}

export const D3FEND_TACTICS = [
  { id: 'D3F-TA0001', name: 'Harden',    order: 0, description: 'Increase resiliency of systems', color: '#2ecc71' },
  { id: 'D3F-TA0002', name: 'Detect',    order: 1, description: 'Identify adversary activity',    color: '#3498db' },
  { id: 'D3F-TA0003', name: 'Isolate',   order: 2, description: 'Contain adversary activity',     color: '#e67e22' },
  { id: 'D3F-TA0004', name: 'Deceive',   order: 3, description: 'Mislead and observe adversary',  color: '#9b59b6' },
  { id: 'D3F-TA0005', name: 'Evict',     order: 4, description: 'Remove adversary from network',  color: '#e74c3c' },
];

export const D3FEND_TECHNIQUES: D3fendTechnique[] = [
  // Harden
  { id: 'D3-MFA',  name: 'Multi-factor Authentication',   tactic: 'Harden',  description: 'Require multiple authentication factors', counters_attack: ['T1078','T1110','T1110.001','T1110.003'] },
  { id: 'D3-ACH',  name: 'Account Hardening',             tactic: 'Harden',  description: 'Strengthen account security configuration', counters_attack: ['T1078.001','T1098','T1136'] },
  { id: 'D3-NI',   name: 'Network Isolation',             tactic: 'Harden',  description: 'Segment and isolate network resources', counters_attack: ['T1190','T1021'] },
  { id: 'D3-EPP',  name: 'Endpoint Protection Platform',  tactic: 'Harden',  description: 'Deploy endpoint protection and hardening', counters_attack: ['T1068','T1055','T1059'] },
  { id: 'D3-WAF',  name: 'Web Application Firewall',      tactic: 'Harden',  description: 'Filter and monitor HTTP traffic', counters_attack: ['T1190'] },
  { id: 'D3-SPF',  name: 'Sender Policy Framework',       tactic: 'Harden',  description: 'Email authentication to prevent spoofing', counters_attack: ['T1566'] },
  { id: 'D3-DKIM', name: 'DomainKeys Identified Mail',    tactic: 'Harden',  description: 'Email authentication via digital signatures', counters_attack: ['T1566'] },
  { id: 'D3-DMARC',name: 'DMARC',                         tactic: 'Harden',  description: 'Domain-based Message Authentication', counters_attack: ['T1566'] },
  { id: 'D3-BAN',  name: 'Backup and Restore',            tactic: 'Harden',  description: 'Regular backup and verified restoration', counters_attack: ['T1486','T1490'] },
  
  // Detect
  { id: 'D3-PSA',  name: 'Process Spawn Analysis',        tactic: 'Detect',  description: 'Monitor process creation and parent-child relationships', counters_attack: ['T1059','T1059.001','T1059.003','T1047','T1053','T1053.005','T1055','T1068','T1548','T1087','T1082'] },
  { id: 'D3-SEA',  name: 'Script Execution Analysis',     tactic: 'Detect',  description: 'Analyze script content and execution patterns', counters_attack: ['T1059','T1047'] },
  { id: 'D3-NTA',  name: 'Network Traffic Analysis',      tactic: 'Detect',  description: 'Analyze network traffic for anomalies', counters_attack: ['T1595','T1590','T1018','T1021','T1021.001','T1021.002','T1021.004','T1071','T1572','T1041','T1048','T1567'] },
  { id: 'D3-SBLG', name: 'Security Event Logging',        tactic: 'Detect',  description: 'Centralized security event collection and analysis', counters_attack: ['T1059.001','T1053','T1562','T1489'] },
  { id: 'D3-FIM',  name: 'File Integrity Monitoring',     tactic: 'Detect',  description: 'Monitor file system changes', counters_attack: ['T1070','T1083','T1560','T1486'] },
  { id: 'D3-AL',   name: 'Account Lockout',               tactic: 'Detect',  description: 'Lock accounts after failed authentication attempts', counters_attack: ['T1110','T1110.001','T1110.003'] },
  { id: 'D3-IOPR', name: 'Identity & Access Mgmt Review', tactic: 'Detect',  description: 'Review and monitor identity operations', counters_attack: ['T1078','T1078.002','T1110.003','T1098','T1136','T1021','T1021.002','T1548','T1087','T1558'] },
  { id: 'D3-HBPI', name: 'Host-Based Process Isolation',  tactic: 'Detect',  description: 'Isolate processes on endpoints', counters_attack: ['T1055','T1068','T1003.001'] },
  { id: 'D3-CH',   name: 'Credential Hardening',          tactic: 'Detect',  description: 'Protect and rotate credential stores', counters_attack: ['T1003','T1003.001','T1558'] },
  { id: 'D3-DNSA', name: 'DNS Analysis',                  tactic: 'Detect',  description: 'Monitor and analyze DNS traffic', counters_attack: ['T1071'] },
  { id: 'D3-PM',   name: 'Process Monitoring',            tactic: 'Detect',  description: 'Continuous monitoring of running processes', counters_attack: ['T1562','T1489'] },
  { id: 'D3-DA',   name: 'Data Access Monitoring',        tactic: 'Detect',  description: 'Monitor access to sensitive data', counters_attack: ['T1005','T1041','T1048'] },
  { id: 'D3-EAL',  name: 'Email Analysis',                tactic: 'Detect',  description: 'Analyze email content and headers', counters_attack: ['T1114'] },
  { id: 'D3-UA',   name: 'URL Analysis',                  tactic: 'Detect',  description: 'Analyze URLs in traffic and emails', counters_attack: ['T1567'] },
  { id: 'D3-OAM',  name: 'Organization Access Monitoring', tactic: 'Detect', description: 'Monitor external access to organization assets', counters_attack: ['T1589'] },
  { id: 'D3-RAPA', name: 'Registry Access Policy Audit',  tactic: 'Detect',  description: 'Audit registry access policies', counters_attack: ['T1070'] },
  
  // Isolate
  { id: 'D3-RPA',  name: 'Remote Port Access Control',    tactic: 'Isolate', description: 'Control access to remote ports', counters_attack: ['T1021.001'] },
  { id: 'D3-PT',   name: 'Protocol Tunneling Detection',  tactic: 'Isolate', description: 'Detect and block protocol tunneling', counters_attack: ['T1572'] },
];

// ─── Cyber Kill Chain Phases ────────────────────────────────────

export interface KillChainPhase {
  id: string;
  name: string;
  order: number;
  description: string;
  color: string;
  attack_tactics: string[];      // Which ATT&CK tactics map here
  defensive_actions: string[];   // What defenders should do at this phase
}

export const KILL_CHAIN_PHASES: KillChainPhase[] = [
  {
    id: 'reconnaissance',
    name: 'Reconnaissance',
    order: 0,
    description: 'Harvesting email addresses, conference information, etc.',
    color: '#6366f1',
    attack_tactics: ['reconnaissance'],
    defensive_actions: ['Web analytics', 'OSINT monitoring', 'Firewall ACLs'],
  },
  {
    id: 'weaponization',
    name: 'Weaponization',
    order: 1,
    description: 'Coupling exploit with backdoor into deliverable payload.',
    color: '#8b5cf6',
    attack_tactics: ['resource_development'],
    defensive_actions: ['NIDS', 'Threat intelligence', 'Malware analysis'],
  },
  {
    id: 'delivery',
    name: 'Delivery',
    order: 2,
    description: 'Delivering weaponized bundle to the victim via email, web, USB, etc.',
    color: '#a855f7',
    attack_tactics: ['initial_access'],
    defensive_actions: ['Email filtering', 'Web proxy', 'Endpoint protection', 'User awareness'],
  },
  {
    id: 'exploitation',
    name: 'Exploitation',
    order: 3,
    description: 'Exploiting a vulnerability to execute code on victim system.',
    color: '#d946ef',
    attack_tactics: ['execution', 'privilege_escalation', 'credential_access', 'discovery'],
    defensive_actions: ['Patch management', 'DEP', 'Anti-exploit', 'Endpoint detection'],
  },
  {
    id: 'installation',
    name: 'Installation',
    order: 4,
    description: 'Installing malware on the asset.',
    color: '#ec4899',
    attack_tactics: ['persistence', 'defense_evasion'],
    defensive_actions: ['Application whitelisting', 'EDR', 'File integrity monitoring'],
  },
  {
    id: 'command_and_control',
    name: 'Command & Control',
    order: 5,
    description: 'Command channel for remote manipulation of victim.',
    color: '#f43f5e',
    attack_tactics: ['lateral_movement', 'collection', 'command_and_control'],
    defensive_actions: ['Network segmentation', 'DNS monitoring', 'Proxy filtering', 'IDS/IPS'],
  },
  {
    id: 'actions_on_objectives',
    name: 'Actions on Objectives',
    order: 6,
    description: 'Accomplishing the original mission objective (exfil, destroy, etc.).',
    color: '#ef4444',
    attack_tactics: ['exfiltration', 'impact'],
    defensive_actions: ['DLP', 'Incident response', 'Forensics', 'Data backup'],
  },
];

// ─── CAPEC Attack Patterns ──────────────────────────────────────

export interface CapecPattern {
  id: string;             // CAPEC-49
  name: string;
  description: string;
  severity: 'high' | 'medium' | 'low';
  attack_techniques: string[]; // Related ATT&CK technique IDs
  prerequisites: string[];
  mitigations: string[];
}

export const CAPEC_PATTERNS: CapecPattern[] = [
  { id: 'CAPEC-49',  name: 'Password Brute Forcing',           description: 'Systematically trying passwords to gain access', severity: 'high', attack_techniques: ['T1110','T1110.001'], prerequisites: ['Target has password-based authentication'], mitigations: ['Account lockout', 'MFA', 'Password complexity'] },
  { id: 'CAPEC-66',  name: 'SQL Injection',                    description: 'Injecting SQL commands through input fields', severity: 'high', attack_techniques: ['T1190'], prerequisites: ['Application uses SQL database'], mitigations: ['Input validation', 'Parameterized queries', 'WAF'] },
  { id: 'CAPEC-70',  name: 'Try Common/Default Credentials',   description: 'Attempting default username/password combinations', severity: 'medium', attack_techniques: ['T1078.001'], prerequisites: ['Target uses default credentials'], mitigations: ['Change defaults', 'Credential scanning'] },
  { id: 'CAPEC-98',  name: 'Phishing',                         description: 'Social engineering through electronic communication', severity: 'high', attack_techniques: ['T1566'], prerequisites: ['Target has email access'], mitigations: ['Email filtering', 'User training', 'DMARC'] },
  { id: 'CAPEC-118', name: 'Collect and Analyze Information',   description: 'Gathering target information for attack planning', severity: 'low', attack_techniques: ['T1589'], prerequisites: ['Public information available'], mitigations: ['Information minimization', 'Privacy controls'] },
  { id: 'CAPEC-122', name: 'Privilege Abuse',                   description: 'Abusing existing privileges for unauthorized actions', severity: 'high', attack_techniques: ['T1548'], prerequisites: ['Attacker has some access'], mitigations: ['Least privilege', 'Access reviews'] },
  { id: 'CAPEC-127', name: 'Directory Indexing',                description: 'Discovering directory structure of target', severity: 'low', attack_techniques: ['T1083'], prerequisites: ['File system access'], mitigations: ['Access controls', 'Directory permissions'] },
  { id: 'CAPEC-150', name: 'Collect Data from Common Resource', description: 'Accessing shared data repositories', severity: 'medium', attack_techniques: ['T1005','T1114','T1560'], prerequisites: ['Access to shared resources'], mitigations: ['DLP', 'Access monitoring'] },
  { id: 'CAPEC-169', name: 'Footprinting',                     description: 'Gathering information about target systems', severity: 'low', attack_techniques: ['T1082'], prerequisites: ['Some system access'], mitigations: ['Information restriction', 'Monitoring'] },
  { id: 'CAPEC-242', name: 'Code Injection',                   description: 'Injecting code into running processes', severity: 'high', attack_techniques: ['T1059','T1059.001','T1059.003'], prerequisites: ['Code execution capability'], mitigations: ['Input validation', 'Script blocking'] },
  { id: 'CAPEC-267', name: 'Leverage Shared Data Resources',   description: 'Using shared channels for data exfiltration', severity: 'high', attack_techniques: ['T1041','T1048','T1567'], prerequisites: ['Network access'], mitigations: ['DLP', 'Network monitoring'] },
  { id: 'CAPEC-268', name: 'Audit Log Manipulation',           description: 'Modifying or deleting audit logs', severity: 'high', attack_techniques: ['T1070'], prerequisites: ['System access'], mitigations: ['Centralized logging', 'Log integrity'] },
  { id: 'CAPEC-309', name: 'Network Topology Mapping',         description: 'Mapping network infrastructure and topology', severity: 'low', attack_techniques: ['T1595','T1590','T1018'], prerequisites: ['Network access'], mitigations: ['Network monitoring', 'Segmentation'] },
  { id: 'CAPEC-549', name: 'Local Data Destruction',           description: 'Destroying data on compromised systems', severity: 'high', attack_techniques: ['T1486','T1490'], prerequisites: ['System access'], mitigations: ['Backup', 'EDR', 'Access controls'] },
  { id: 'CAPEC-555', name: 'Remote Service Exploitation',      description: 'Exploiting remote services for access', severity: 'high', attack_techniques: ['T1021','T1021.001','T1021.004'], prerequisites: ['Network access'], mitigations: ['Network segmentation', 'MFA'] },
  { id: 'CAPEC-560', name: 'Use of Known Credentials',         description: 'Using compromised or known credentials', severity: 'high', attack_techniques: ['T1078','T1078.002','T1098','T1136'], prerequisites: ['Credential access'], mitigations: ['MFA', 'Credential rotation', 'Monitoring'] },
  { id: 'CAPEC-561', name: 'Windows Admin Shares',             description: 'Leveraging Windows administrative shares', severity: 'high', attack_techniques: ['T1021.002'], prerequisites: ['Admin credentials'], mitigations: ['Disable admin shares', 'Network segmentation'] },
  { id: 'CAPEC-565', name: 'Password Spraying',                description: 'Trying common passwords across many accounts', severity: 'high', attack_techniques: ['T1110.003'], prerequisites: ['User list'], mitigations: ['Account lockout', 'MFA', 'Monitoring'] },
  { id: 'CAPEC-567', name: 'OS Credential Dumping',            description: 'Extracting credentials from OS stores', severity: 'high', attack_techniques: ['T1003','T1003.001'], prerequisites: ['System access'], mitigations: ['Credential Guard', 'LSA protection'] },
  { id: 'CAPEC-578', name: 'Disable Security Software',        description: 'Disabling or circumventing security tools', severity: 'high', attack_techniques: ['T1562','T1047'], prerequisites: ['Admin access'], mitigations: ['Tamper protection', 'EDR'] },
  { id: 'CAPEC-584', name: 'Service Abuse',                    description: 'Abusing system services for disruption', severity: 'medium', attack_techniques: ['T1489'], prerequisites: ['Service access'], mitigations: ['Service monitoring', 'Access controls'] },
  { id: 'CAPEC-600', name: 'Task Scheduling',                  description: 'Using scheduled tasks for persistence', severity: 'medium', attack_techniques: ['T1053','T1053.005'], prerequisites: ['System access'], mitigations: ['Task monitoring', 'Least privilege'] },
  { id: 'CAPEC-609', name: 'Covert Channel',                   description: 'Using covert channels for communication', severity: 'high', attack_techniques: ['T1071','T1572'], prerequisites: ['Network access'], mitigations: ['Traffic analysis', 'Protocol enforcement'] },
  { id: 'CAPEC-640', name: 'Code Injection via Shared Memory', description: 'Injecting code through shared memory', severity: 'high', attack_techniques: ['T1055'], prerequisites: ['Process access'], mitigations: ['Process isolation', 'Memory protection'] },
  { id: 'CAPEC-645', name: 'Kerberos Ticket Manipulation',     description: 'Forging or manipulating Kerberos tickets', severity: 'high', attack_techniques: ['T1558'], prerequisites: ['Domain access'], mitigations: ['AES encryption', 'Service account rotation'] },
];

// ─── NIST CSF Functions ─────────────────────────────────────────

export interface NistFunction {
  id: string;
  name: string;
  description: string;
  color: string;
  order: number;
  categories: string[];
}

export const NIST_FUNCTIONS: NistFunction[] = [
  { id: 'identify',  name: 'Identify',  description: 'Develop understanding to manage cybersecurity risk', color: '#3b82f6', order: 0, categories: ['Asset Management', 'Business Environment', 'Governance', 'Risk Assessment', 'Supply Chain Risk'] },
  { id: 'protect',   name: 'Protect',   description: 'Develop and implement safeguards', color: '#22c55e', order: 1, categories: ['Access Control', 'Awareness Training', 'Data Security', 'Maintenance', 'Protective Technology'] },
  { id: 'detect',    name: 'Detect',    description: 'Develop and implement detection activities', color: '#eab308', order: 2, categories: ['Anomalies & Events', 'Continuous Monitoring', 'Detection Processes'] },
  { id: 'respond',   name: 'Respond',   description: 'Develop and implement response activities', color: '#f97316', order: 3, categories: ['Response Planning', 'Communications', 'Analysis', 'Mitigation', 'Improvements'] },
  { id: 'recover',   name: 'Recover',   description: 'Develop and implement recovery activities', color: '#ef4444', order: 4, categories: ['Recovery Planning', 'Improvements', 'Communications'] },
];

// ─── Cross-Framework Lookup Utilities ───────────────────────────

export class FrameworkRegistry {

  // Get ATT&CK technique by ID
  getTechnique(id: string): AttackTechnique | undefined {
    return ATTACK_TECHNIQUES.find(t => t.id === id);
  }

  // Get tactic by shortName
  getTactic(shortName: string): AttackTactic | undefined {
    return ATTACK_TACTICS.find(t => t.shortName === shortName);
  }

  // Get all techniques for a tactic
  getTechniquesByTactic(tacticShortName: string): AttackTechnique[] {
    return ATTACK_TECHNIQUES.filter(t => t.tactic === tacticShortName);
  }

  // Get D3FEND defenses for an ATT&CK technique
  getDefenses(attackTechniqueId: string): D3fendTechnique[] {
    return D3FEND_TECHNIQUES.filter(d => d.counters_attack.includes(attackTechniqueId));
  }

  // Get CAPEC patterns for an ATT&CK technique
  getAttackPatterns(attackTechniqueId: string): CapecPattern[] {
    return CAPEC_PATTERNS.filter(c => c.attack_techniques.includes(attackTechniqueId));
  }

  // Get ATLAS techniques related to an ATT&CK technique
  getAIThreats(attackTechniqueId: string): AtlasTechnique[] {
    return ATLAS_TECHNIQUES.filter(a => a.attack_mappings.includes(attackTechniqueId));
  }

  // Get Cyber Kill Chain phase for a tactic
  getKillChainPhase(tacticShortName: string): KillChainPhase | undefined {
    return KILL_CHAIN_PHASES.find(p => p.attack_tactics.includes(tacticShortName));
  }

  // Get NIST CSF function for a tactic
  getNistFunction(tacticShortName: string): NistFunction | undefined {
    const tactic = this.getTactic(tacticShortName);
    if (!tactic) return undefined;
    return NIST_FUNCTIONS.find(f => f.id === tactic.nist_function);
  }

  // Map a technique to ALL frameworks at once
  getFullMapping(techniqueId: string): FrameworkMapping | null {
    const technique = this.getTechnique(techniqueId);
    if (!technique) return null;

    const tactic = this.getTactic(technique.tactic);
    const defenses = this.getDefenses(techniqueId);
    const patterns = this.getAttackPatterns(techniqueId);
    const aiThreats = this.getAIThreats(techniqueId);
    const killChainPhase = this.getKillChainPhase(technique.tactic);
    const nistFunction = this.getNistFunction(technique.tactic);

    return {
      technique,
      tactic: tactic || null,
      attack: { technique, tactic: tactic || null },
      d3fend: defenses,
      capec: patterns,
      atlas: aiThreats,
      kill_chain: killChainPhase || null,
      nist_csf: nistFunction || null,
      defensive_coverage: defenses.length > 0 ? Math.min(100, defenses.length * 15) : 0,
      ai_relevance: aiThreats.length > 0,
    };
  }

  // Get ATLAS technique by ID
  getAtlasTechnique(id: string): AtlasTechnique | undefined {
    return ATLAS_TECHNIQUES.find(t => t.id === id);
  }

  // Get ATLAS techniques by tactic name
  getAtlasTechniquesByTactic(tacticName: string): AtlasTechnique[] {
    return ATLAS_TECHNIQUES.filter(t => t.tactic === tacticName);
  }

  // Get ATLAS mitigations for a technique
  getAtlasMitigations(techniqueId: string): AtlasMitigation[] {
    return ATLAS_MITIGATIONS.filter(m => m.techniques_mitigated.includes(techniqueId));
  }

  // Get ATLAS case studies involving a technique
  getAtlasCaseStudies(techniqueId?: string): AtlasCaseStudy[] {
    if (!techniqueId) return ATLAS_CASE_STUDIES;
    return ATLAS_CASE_STUDIES.filter(cs => cs.techniques_used.includes(techniqueId));
  }

  // Build full ATLAS matrix: tactics → techniques → mitigations
  getAtlasMatrix() {
    return ATLAS_TACTICS.map(tactic => {
      const techniques = ATLAS_TECHNIQUES.filter(t => t.tactic === tactic.name);
      return {
        tactic,
        techniques: techniques.map(tech => ({
          ...tech,
          mitigations: this.getAtlasMitigations(tech.id),
          case_studies: ATLAS_CASE_STUDIES.filter(cs => cs.techniques_used.includes(tech.id)),
          attack_mapping_names: tech.attack_mappings.map(aid => {
            const at = this.getTechnique(aid);
            return at ? { id: at.id, name: at.name } : { id: aid, name: aid };
          }),
        })),
        technique_count: techniques.length,
      };
    }).filter(row => row.technique_count > 0);
  }

  // Answer an ATLAS investigation question about a technique or scenario
  investigateAtlas(query: string): AtlasInvestigationResult {
    const qLower = query.toLowerCase();
    
    // Match techniques
    const matchedTechniques = ATLAS_TECHNIQUES.filter(t =>
      t.id.toLowerCase().includes(qLower) ||
      t.name.toLowerCase().includes(qLower) ||
      t.description.toLowerCase().includes(qLower) ||
      t.tactic.toLowerCase().includes(qLower)
    );

    // Match case studies
    const matchedCaseStudies = ATLAS_CASE_STUDIES.filter(cs =>
      cs.name.toLowerCase().includes(qLower) ||
      cs.summary.toLowerCase().includes(qLower) ||
      cs.id.toLowerCase().includes(qLower) ||
      cs.cves.some(c => c.toLowerCase().includes(qLower))
    );

    // Match mitigations
    const matchedMitigations = ATLAS_MITIGATIONS.filter(m =>
      m.name.toLowerCase().includes(qLower) ||
      m.description.toLowerCase().includes(qLower)
    );

    // Keyword-based technique matching
    const keywords: Record<string, string[]> = {
      'prompt injection': ['AML.T0047','AML.T0055','AML.T0060','AML.T0061'],
      'prompt smuggling': ['AML.T0055'],
      'supply chain': ['AML.T0000','AML.T0057','AML.T0058'],
      'context poisoning': ['AML.T0062'],
      'memory poisoning': ['AML.T0062'],
      'escape': ['AML.T0063'],
      'sandbox': ['AML.T0063'],
      'credential': ['AML.T0065'],
      'exfiltration': ['AML.T0066','AML.T0024'],
      'data destruction': ['AML.T0067'],
      'agent hijack': ['AML.T0050'],
      'tool abuse': ['AML.T0051'],
      'jailbreak': ['AML.T0049'],
      'openclaw': ['AML.T0055','AML.T0058','AML.T0063','AML.T0065'],
      'configuration': ['AML.T0064'],
      'c2': ['AML.T0050'],
      'command and control': ['AML.T0050'],
      'drive-by': ['AML.T0056'],
      'rce': ['AML.T0063','AML.T0067'],
      'cve-2026': ['AML.T0056','AML.T0063'],
    };

    for (const [kw, techIds] of Object.entries(keywords)) {
      if (qLower.includes(kw)) {
        for (const tid of techIds) {
          const tech = ATLAS_TECHNIQUES.find(t => t.id === tid);
          if (tech && !matchedTechniques.find(m => m.id === tid)) {
            matchedTechniques.push(tech);
          }
        }
      }
    }

    // If keyword matches found case studies too
    if (qLower.includes('openclaw') || qLower.includes('cve-2026') || qLower.includes('clawdhub')) {
      for (const cs of ATLAS_CASE_STUDIES) {
        if (!matchedCaseStudies.find(m => m.id === cs.id)) {
          matchedCaseStudies.push(cs);
        }
      }
    }

    // Build mitigations from matched techniques
    const allMitigationIds = new Set<string>();
    const techniqueMitigations: Array<{ technique_id: string; mitigations: AtlasMitigation[] }> = [];
    for (const tech of matchedTechniques) {
      const mits = this.getAtlasMitigations(tech.id);
      techniqueMitigations.push({ technique_id: tech.id, mitigations: mits });
      mits.forEach(m => allMitigationIds.add(m.id));
    }
    // Add direct mitigation matches
    matchedMitigations.forEach(m => allMitigationIds.add(m.id));

    const allMitigations = ATLAS_MITIGATIONS.filter(m => allMitigationIds.has(m.id));

    // Build attack chain if techniques span multiple tactics
    const tacticOrder = ATLAS_TACTICS.map(t => t.name);
    const sortedTechniques = [...matchedTechniques].sort((a, b) => {
      const aIdx = tacticOrder.indexOf(a.tactic);
      const bIdx = tacticOrder.indexOf(b.tactic);
      return aIdx - bIdx;
    });

    const attackChainPhases = [...new Set(sortedTechniques.map(t => t.tactic))];

    return {
      query,
      matched_techniques: sortedTechniques,
      matched_case_studies: matchedCaseStudies,
      mitigations: allMitigations,
      attack_chain: attackChainPhases,
      severity_assessment: this.assessAtlasSeverity(matchedTechniques),
      summary: this.buildAtlasSummary(query, sortedTechniques, matchedCaseStudies, allMitigations),
    };
  }

  private assessAtlasSeverity(techniques: AtlasTechnique[]): { score: number; level: string; factors: string[] } {
    if (techniques.length === 0) return { score: 0, level: 'none', factors: ['No matching techniques'] };
    const avgSeverity = techniques.reduce((s, t) => s + t.severity_base, 0) / techniques.length;
    const maxSeverity = Math.max(...techniques.map(t => t.severity_base));
    const tacticSpan = new Set(techniques.map(t => t.tactic)).size;
    const chainBonus = Math.min(20, tacticSpan * 5);
    const score = Math.min(100, Math.round((avgSeverity * 0.6 + maxSeverity * 0.4) + chainBonus));
    const level = score >= 85 ? 'critical' : score >= 70 ? 'high' : score >= 50 ? 'medium' : 'low';
    const factors: string[] = [];
    if (maxSeverity >= 90) factors.push(`Critical technique: severity ${maxSeverity}`);
    if (tacticSpan >= 3) factors.push(`Multi-tactic attack chain: ${tacticSpan} phases`);
    if (techniques.some(t => t.id.startsWith('AML.T006'))) factors.push('OpenClaw-class AI agent attack');
    if (techniques.some(t => t.tactic.includes('Impact'))) factors.push('Destructive impact capability');
    if (techniques.some(t => t.tactic.includes('Exfiltration'))) factors.push('Data exfiltration risk');
    return { score, level, factors };
  }

  private buildAtlasSummary(query: string, techniques: AtlasTechnique[], caseStudies: AtlasCaseStudy[], mitigations: AtlasMitigation[]): string {
    if (techniques.length === 0) return 'No ATLAS techniques matched this query.';
    const parts: string[] = [];
    parts.push(`${techniques.length} ATLAS technique(s) identified across ${new Set(techniques.map(t => t.tactic)).size} tactic(s).`);
    if (caseStudies.length > 0) parts.push(`${caseStudies.length} related case study/studies from the ATLAS knowledge base.`);
    const highSev = techniques.filter(t => t.severity_base >= 80);
    if (highSev.length > 0) parts.push(`${highSev.length} high/critical severity technique(s): ${highSev.map(t => t.id).join(', ')}.`);
    if (mitigations.length > 0) parts.push(`${mitigations.length} applicable mitigation(s) available.`);
    return parts.join(' ');
  }

  // Get ALL frameworks metadata
  getFrameworks(): FrameworkMeta[] {
    return Object.values(FRAMEWORK_METADATA);
  }

  // Get full cross-framework matrix for visualization
  getKillChainMatrix(): KillChainMatrixRow[] {
    return KILL_CHAIN_PHASES.map(phase => {
      const tactics = ATTACK_TACTICS.filter(t => phase.attack_tactics.includes(t.shortName));
      const techniques = tactics.flatMap(t => this.getTechniquesByTactic(t.shortName));
      const allDefenses = new Set<string>();
      const allPatterns = new Set<string>();
      const allAIThreats = new Set<string>();
      
      for (const tech of techniques) {
        tech.d3fend_ids.forEach(id => allDefenses.add(id));
        tech.capec_ids.forEach(id => allPatterns.add(id));
        tech.atlas_ids.forEach(id => allAIThreats.add(id));
      }

      return {
        phase,
        attack_tactics: tactics,
        techniques_count: techniques.length,
        techniques: techniques.map(t => t.id),
        defenses_count: allDefenses.size,
        defenses: Array.from(allDefenses),
        attack_patterns_count: allPatterns.size,
        ai_threats_count: allAIThreats.size,
        nist_function: NIST_FUNCTIONS.find(f => tactics.some(t => t.nist_function === f.id)) || null,
      };
    });
  }
}

// ─── Types ──────────────────────────────────────────────────────

export interface FrameworkMapping {
  technique: AttackTechnique;
  tactic: AttackTactic | null;
  attack: { technique: AttackTechnique; tactic: AttackTactic | null };
  d3fend: D3fendTechnique[];
  capec: CapecPattern[];
  atlas: AtlasTechnique[];
  kill_chain: KillChainPhase | null;
  nist_csf: NistFunction | null;
  defensive_coverage: number;    // 0-100 how well defended
  ai_relevance: boolean;         // Does this have AI threat implications
}

export interface KillChainMatrixRow {
  phase: KillChainPhase;
  attack_tactics: AttackTactic[];
  techniques_count: number;
  techniques: string[];
  defenses_count: number;
  defenses: string[];
  attack_patterns_count: number;
  ai_threats_count: number;
  nist_function: NistFunction | null;
}

export interface AtlasInvestigationResult {
  query: string;
  matched_techniques: AtlasTechnique[];
  matched_case_studies: AtlasCaseStudy[];
  mitigations: AtlasMitigation[];
  attack_chain: string[];
  severity_assessment: { score: number; level: string; factors: string[] };
  summary: string;
}
