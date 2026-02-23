// Enterprise Hunting MCP - Interactive Dashboard
const API = '';
let currentTab = 'hunt';
let lastPlanId = null;
let lastExecutionId = null;

// ─── Initialize ──────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  renderApp();
  loadHealth();
  loadSources();
});

function renderApp() {
  document.getElementById('app').innerHTML = `
    <div class="max-w-7xl mx-auto px-4 py-6">
      <!-- Header -->
      <header class="mb-8">
        <div class="flex items-center justify-between">
          <div>
            <h1 class="text-3xl font-bold flex items-center gap-3">
              <i class="fas fa-shield-halved text-cyan-400"></i>
              Enterprise Hunting MCP
            </h1>
            <p class="text-slate-400 mt-1">Reasoning-First Security Investigation Engine</p>
          </div>
          <div id="health-badge" class="flex items-center gap-2">
            <span class="badge badge-healthy pulse">Loading...</span>
          </div>
        </div>
      </header>

      <!-- Tabs -->
      <nav class="flex gap-6 border-b border-slate-700 mb-6">
        <button onclick="switchTab('hunt')" id="tab-hunt" class="pb-3 px-1 text-sm font-medium tab-active">
          <i class="fas fa-crosshairs mr-2"></i>Hunt
        </button>
        <button onclick="switchTab('sources')" id="tab-sources" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white">
          <i class="fas fa-plug mr-2"></i>Sources
        </button>
        <button onclick="switchTab('tools')" id="tab-tools" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white">
          <i class="fas fa-wrench mr-2"></i>Tool Schema
        </button>
        <button onclick="switchTab('architecture')" id="tab-architecture" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white">
          <i class="fas fa-sitemap mr-2"></i>Architecture
        </button>
        <button onclick="switchTab('audit')" id="tab-audit" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white">
          <i class="fas fa-scroll mr-2"></i>Audit
        </button>
      </nav>

      <!-- Content -->
      <div id="tab-content"></div>
    </div>
  `;
  renderTabContent();
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll('nav button').forEach(b => { b.className = 'pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white'; });
  document.getElementById('tab-' + tab).className = 'pb-3 px-1 text-sm font-medium tab-active';
  renderTabContent();
}

function renderTabContent() {
  const el = document.getElementById('tab-content');
  switch (currentTab) {
    case 'hunt': el.innerHTML = renderHuntTab(); break;
    case 'sources': el.innerHTML = renderSourcesTab(); break;
    case 'tools': el.innerHTML = renderToolsTab(); break;
    case 'architecture': el.innerHTML = renderArchitectureTab(); break;
    case 'audit': el.innerHTML = renderAuditTab(); break;
  }
}

// ─── Hunt Tab ────────────────────────────────────────────────
function renderHuntTab() {
  return `
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <!-- Input Panel -->
      <div class="lg:col-span-1">
        <div class="card glow-cyan">
          <h3 class="text-lg font-semibold text-cyan-400 mb-4"><i class="fas fa-magnifying-glass mr-2"></i>Investigation Query</h3>
          <textarea id="hunt-query" rows="4" class="w-full bg-slate-900 border border-slate-600 rounded-lg p-3 text-sm text-white resize-none" placeholder="Ask a security question...&#10;&#10;Examples:&#10;- Is this credential access part of a larger attack?&#10;- Hunt for lateral movement from 10.0.1.50&#10;- What happened with user jsmith@corp.com?"></textarea>
          <div class="flex gap-2 mt-3">
            <button onclick="runHuntPlan()" class="flex-1 bg-cyan-600 hover:bg-cyan-500 text-white font-medium py-2 px-4 rounded-lg text-sm transition">
              <i class="fas fa-map mr-1"></i> Plan
            </button>
            <button onclick="runHuntExecute()" class="flex-1 bg-purple-600 hover:bg-purple-500 text-white font-medium py-2 px-4 rounded-lg text-sm transition">
              <i class="fas fa-play mr-1"></i> Execute
            </button>
            <button onclick="runHuntExplain()" class="flex-1 bg-emerald-600 hover:bg-emerald-500 text-white font-medium py-2 px-4 rounded-lg text-sm transition">
              <i class="fas fa-book-open mr-1"></i> Explain
            </button>
          </div>
          <div class="mt-3 text-xs text-slate-500">
            <strong>Plan</strong>: Preview investigation steps &bull; <strong>Execute</strong>: Run full pipeline &bull; <strong>Explain</strong>: Get narrative report
          </div>
        </div>

        <!-- Quick Examples -->
        <div class="card mt-4">
          <h4 class="text-sm font-semibold text-slate-300 mb-3">Quick Examples</h4>
          <div class="space-y-2">
            ${['Is user jsmith@corp.com compromised?', 'Hunt for T1110 password spraying in last 24h', 'What is the blast radius of host SRV-DC-01?', 'Sweep for hash a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4a1b2c3d4'].map(q => `
              <button onclick="setQuery('${q}')" class="block w-full text-left text-xs bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg p-2 text-slate-300 transition truncate">
                ${q}
              </button>
            `).join('')}
          </div>
        </div>
      </div>

      <!-- Results Panel -->
      <div class="lg:col-span-2">
        <div id="hunt-results" class="card min-h-[400px]">
          <div class="flex items-center justify-center h-64 text-slate-500">
            <div class="text-center">
              <i class="fas fa-shield-halved text-4xl mb-3 text-slate-600"></i>
              <p>Enter a security question and click Plan, Execute, or Explain</p>
              <p class="text-xs mt-2">The investigation engine will analyze your query and orchestrate across all connected sources</p>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;
}

function setQuery(q) { document.getElementById('hunt-query').value = q; }

async function runHuntPlan() {
  const query = document.getElementById('hunt-query').value.trim();
  if (!query) return;
  showLoading('Creating investigation plan...');
  try {
    const res = await axios.post(API + '/api/tools/hunt_plan', { query });
    lastPlanId = res.data.plan_id;
    renderPlanResult(res.data);
  } catch (e) { showError(e); }
}

async function runHuntExecute() {
  const query = document.getElementById('hunt-query').value.trim();
  if (!query) return;
  showLoading('Executing investigation across all sources...');
  try {
    const params = lastPlanId ? { plan_id: lastPlanId } : { query };
    const res = await axios.post(API + '/api/tools/hunt_execute', params);
    lastExecutionId = res.data.execution_id;
    renderExecuteResult(res.data);
  } catch (e) { showError(e); }
}

async function runHuntExplain() {
  const query = document.getElementById('hunt-query').value.trim();
  if (!query) return;
  showLoading('Generating investigation narrative...');
  try {
    const params = lastExecutionId ? { execution_id: lastExecutionId } : { query };
    const res = await axios.post(API + '/api/tools/hunt_explain', params);
    renderExplainResult(res.data);
  } catch (e) { showError(e); }
}

function showLoading(msg) {
  document.getElementById('hunt-results').innerHTML = `
    <div class="flex items-center justify-center h-64">
      <div class="text-center">
        <i class="fas fa-spinner fa-spin text-3xl text-cyan-400 mb-3"></i>
        <p class="text-slate-400">${msg}</p>
      </div>
    </div>`;
}

function showError(e) {
  document.getElementById('hunt-results').innerHTML = `
    <div class="bg-red-900/20 border border-red-800 rounded-lg p-4">
      <h4 class="text-red-400 font-semibold"><i class="fas fa-exclamation-triangle mr-2"></i>Error</h4>
      <p class="text-sm text-red-300 mt-2">${e.response?.data?.error || e.message}</p>
    </div>`;
}

function renderPlanResult(data) {
  const p = data.plan;
  document.getElementById('hunt-results').innerHTML = `
    <div>
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold text-cyan-400"><i class="fas fa-map mr-2"></i>Investigation Plan</h3>
        <span class="text-xs text-slate-500">ID: ${data.plan_id}</span>
      </div>
      
      <div class="grid grid-cols-3 gap-3 mb-4">
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-xs text-slate-400">Type</div>
          <div class="text-sm font-semibold text-white mt-1">${p.intent.investigation_type.replace(/_/g, ' ')}</div>
        </div>
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-xs text-slate-400">Urgency</div>
          <div class="text-sm font-semibold mt-1 badge badge-${p.intent.urgency}">${p.intent.urgency}</div>
        </div>
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-xs text-slate-400">Est. Duration</div>
          <div class="text-sm font-semibold text-white mt-1">${p.estimated_duration_seconds}s</div>
        </div>
      </div>

      ${p.intent.parsed_entities.length > 0 ? `
        <div class="mb-4">
          <h4 class="text-sm font-medium text-slate-300 mb-2">Extracted Entities</h4>
          <div class="flex flex-wrap gap-2">
            ${p.intent.parsed_entities.map(e => `<span class="badge badge-mcp">${e.type}: ${e.value} (${e.confidence}%)</span>`).join('')}
          </div>
        </div>
      ` : ''}

      <h4 class="text-sm font-medium text-slate-300 mb-2">Investigation Steps</h4>
      <div class="space-y-1">
        ${p.steps.map(s => `
          <div class="timeline-step">
            <div class="flex items-center justify-between">
              <div>
                <span class="text-xs text-slate-500 mr-2">#${s.sequence}</span>
                <span class="text-sm text-white">${s.description}</span>
              </div>
              <span class="badge ${s.source_id.includes('mcp') ? 'badge-mcp' : 'badge-api'} text-xs">${s.source_id}</span>
            </div>
          </div>
        `).join('')}
      </div>

      <div class="mt-4 flex gap-2">
        <div class="text-xs text-slate-500"><strong>Required:</strong> ${p.required_sources.join(', ') || 'None'}</div>
        <div class="text-xs text-slate-500"><strong>Optional:</strong> ${p.optional_sources.join(', ') || 'None'}</div>
      </div>
    </div>
  `;
}

function renderExecuteResult(data) {
  const r = data.risk_assessment;
  const riskColor = { critical: 'red', high: 'orange', medium: 'yellow', low: 'green', informational: 'blue' }[r.risk_level] || 'gray';
  
  document.getElementById('hunt-results').innerHTML = `
    <div>
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold text-purple-400"><i class="fas fa-bolt mr-2"></i>Execution Results</h3>
        <span class="badge badge-${r.risk_level}">${r.risk_level.toUpperCase()} RISK</span>
      </div>

      <!-- Risk Meter -->
      <div class="bg-slate-800 rounded-lg p-4 mb-4">
        <div class="flex justify-between text-sm mb-2">
          <span class="text-slate-400">Risk Score</span>
          <span class="font-bold text-white">${r.risk_score}/100 (${r.confidence}% confidence)</span>
        </div>
        <div class="risk-meter">
          <div class="risk-meter-fill bg-${riskColor}-500" style="width: ${r.risk_score}%"></div>
        </div>
        ${r.attack_stage ? `<div class="mt-2 text-xs text-slate-400">Attack Stage: <span class="text-white font-medium">${r.attack_stage.replace(/_/g, ' ')}</span></div>` : ''}
      </div>

      <!-- Stats Grid -->
      <div class="grid grid-cols-4 gap-3 mb-4">
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-2xl font-bold text-cyan-400">${data.results.total_entities}</div>
          <div class="text-xs text-slate-400">Entities</div>
        </div>
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-2xl font-bold text-purple-400">${data.results.total_relationships}</div>
          <div class="text-xs text-slate-400">Relationships</div>
        </div>
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-2xl font-bold text-orange-400">${data.results.total_anomalies}</div>
          <div class="text-xs text-slate-400">Anomalies</div>
        </div>
        <div class="bg-slate-800 rounded-lg p-3 text-center">
          <div class="text-2xl font-bold text-emerald-400">${data.results.temporal_chains}</div>
          <div class="text-xs text-slate-400">Temporal Chains</div>
        </div>
      </div>

      <!-- Blast Radius -->
      <div class="bg-slate-800 rounded-lg p-3 mb-4">
        <h4 class="text-sm font-medium text-slate-300 mb-2">Blast Radius</h4>
        <div class="flex gap-4 text-xs">
          <span><i class="fas fa-server text-cyan-400 mr-1"></i>${r.blast_radius.affected_hosts} hosts</span>
          <span><i class="fas fa-user text-purple-400 mr-1"></i>${r.blast_radius.affected_identities} identities</span>
          <span><i class="fas fa-window-maximize text-orange-400 mr-1"></i>${r.blast_radius.affected_applications} apps</span>
          <span class="text-slate-400">Scope: ${r.blast_radius.estimated_scope.replace(/_/g, ' ')}</span>
        </div>
      </div>

      <!-- Actions -->
      ${r.recommended_actions.length > 0 ? `
        <div class="mb-4">
          <h4 class="text-sm font-medium text-slate-300 mb-2">Recommended Actions</h4>
          <ul class="space-y-1">
            ${r.recommended_actions.map(a => `<li class="text-xs text-slate-300 flex items-start gap-2"><i class="fas fa-chevron-right text-cyan-400 mt-0.5"></i>${a}</li>`).join('')}
          </ul>
        </div>
      ` : ''}

      <!-- Sources -->
      <div class="flex gap-2 flex-wrap">
        ${data.results.sources_succeeded.map(s => `<span class="badge badge-healthy text-xs">${s}</span>`).join('')}
        ${data.results.sources_failed.map(s => `<span class="badge badge-unhealthy text-xs">${s}</span>`).join('')}
      </div>
    </div>
  `;
}

function renderExplainResult(data) {
  document.getElementById('hunt-results').innerHTML = `
    <div>
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold text-emerald-400"><i class="fas fa-book-open mr-2"></i>Investigation Narrative</h3>
        <span class="text-xs text-slate-500">ID: ${data.explanation_id}</span>
      </div>

      <div class="bg-slate-800 rounded-lg p-4 mb-4 border-l-4 border-cyan-500">
        <p class="text-sm text-white leading-relaxed">${data.summary}</p>
      </div>

      ${data.key_findings.length > 0 ? `
        <h4 class="text-sm font-medium text-slate-300 mb-2">Key Findings</h4>
        <div class="space-y-2 mb-4">
          ${data.key_findings.map(f => `
            <div class="bg-slate-800 rounded-lg p-3">
              <div class="flex items-center gap-2 mb-1">
                <span class="badge badge-${f.severity}">${f.severity}</span>
                <span class="text-sm font-medium text-white">${f.title}</span>
              </div>
              <p class="text-xs text-slate-400">${f.description}</p>
            </div>
          `).join('')}
        </div>
      ` : ''}

      ${data.reasoning_steps.length > 0 ? `
        <h4 class="text-sm font-medium text-slate-300 mb-2">Reasoning Chain</h4>
        <div class="space-y-1 mb-4">
          ${data.reasoning_steps.map(s => `
            <div class="timeline-step">
              <div class="text-sm text-white">${s.action}</div>
              <div class="text-xs text-slate-400 mt-1">${s.result_summary}</div>
            </div>
          `).join('')}
        </div>
      ` : ''}

      ${data.data_gaps.length > 0 ? `
        <h4 class="text-sm font-medium text-orange-400 mb-2"><i class="fas fa-exclamation-triangle mr-1"></i>Data Gaps</h4>
        <div class="space-y-1 mb-4">
          ${data.data_gaps.map(g => `
            <div class="text-xs text-slate-400 flex items-start gap-2">
              <i class="fas fa-minus text-orange-400 mt-0.5"></i>
              <div>${g.gap_description}<br><span class="text-slate-500">Mitigation: ${g.mitigation}</span></div>
            </div>
          `).join('')}
        </div>
      ` : ''}

      ${data.sources_consulted.length > 0 ? `
        <h4 class="text-sm font-medium text-slate-300 mb-2">Source Provenance</h4>
        <div class="flex gap-2 flex-wrap">
          ${data.sources_consulted.map(s => `
            <span class="badge badge-mcp text-xs">${s.source_name} (${s.query_count} queries, ${s.entities_returned} entities, ${s.latency_ms}ms)</span>
          `).join('')}
        </div>
      ` : ''}
    </div>
  `;
}

// ─── Sources Tab ─────────────────────────────────────────────
function renderSourcesTab() {
  return `<div id="sources-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading sources...</div></div>`;
}

async function loadSources() {
  try {
    const res = await axios.get(API + '/api/tools/mcp_discover');
    if (currentTab === 'sources') {
      document.getElementById('sources-content').innerHTML = `
        <div class="mb-4 flex items-center justify-between">
          <h3 class="text-lg font-semibold"><i class="fas fa-plug text-cyan-400 mr-2"></i>${res.data.total_sources} Registered Sources</h3>
        </div>
        <div class="source-grid">
          ${res.data.sources.map(s => `
            <div class="card ${s.health.status === 'healthy' ? 'glow-green' : s.health.status === 'degraded' ? 'glow-purple' : 'glow-red'}">
              <div class="flex items-center justify-between mb-3">
                <h4 class="font-semibold text-white">${s.source_name}</h4>
                <span class="badge badge-${s.health.status}">${s.health.status}</span>
              </div>
              <div class="flex gap-2 mb-3">
                <span class="badge badge-${s.connector_type === 'mcp' ? 'mcp' : 'api'}">${s.connector_type}</span>
                <span class="text-xs text-slate-400">${s.data_classification}</span>
              </div>
              <div class="text-xs text-slate-400 space-y-1">
                <div><strong>Entity Types:</strong> ${s.capabilities.entity_types.join(', ')}</div>
                <div><strong>Operations:</strong> ${s.capabilities.operations.length}</div>
                <div><strong>Latency:</strong> p50=${s.health.latency_p50_ms}ms</div>
                <div><strong>Retention:</strong> ${s.capabilities.data_retention_days}d</div>
                <div><strong>Real-time:</strong> ${s.capabilities.real_time ? 'Yes' : 'No'}</div>
              </div>
            </div>
          `).join('')}
        </div>
        <div class="mt-6 card">
          <h4 class="font-semibold text-white mb-3">Capability Matrix</h4>
          <div class="overflow-x-auto"><pre><code>${JSON.stringify(res.data.capability_matrix, null, 2)}</code></pre></div>
        </div>
      `;
    }
  } catch (e) { console.error('Failed to load sources', e); }
}

// ─── Tools Tab ───────────────────────────────────────────────
function renderToolsTab() {
  loadTools(); return `<div id="tools-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading tool schemas...</div></div>`;
}

async function loadTools() {
  try {
    const res = await axios.get(API + '/api/tools');
    document.getElementById('tools-content').innerHTML = `
      <h3 class="text-lg font-semibold mb-4"><i class="fas fa-wrench text-cyan-400 mr-2"></i>MCP Tool Interfaces</h3>
      <div class="space-y-4">
        ${res.data.tools.map(t => `
          <div class="card">
            <h4 class="font-semibold text-cyan-400 text-lg mb-2">${t.name}</h4>
            <p class="text-sm text-slate-300 mb-3">${t.description}</p>
            <details>
              <summary class="text-xs text-slate-400 cursor-pointer hover:text-white">View JSON Schema</summary>
              <pre class="mt-2"><code>${JSON.stringify(t.inputSchema, null, 2)}</code></pre>
            </details>
          </div>
        `).join('')}
      </div>
    `;
  } catch (e) { console.error(e); }
}

// ─── Architecture Tab ────────────────────────────────────────
function renderArchitectureTab() {
  return `
    <div class="space-y-6">
      <div class="card">
        <h3 class="text-lg font-semibold text-cyan-400 mb-4"><i class="fas fa-sitemap mr-2"></i>System Architecture</h3>
        <pre class="text-xs leading-relaxed"><code>
+─────────────────────────────────────────────────────────────────────────+
|                    ENTERPRISE INTERNAL HUNTING MCP                      |
|                    (Reasoning & Orchestration Layer)                    |
+─────────────────────────────────────────────────────────────────────────+
|                                                                         |
|  +──────────────────────────────────────────────────────────────────+   |
|  |                      MCP TOOL INTERFACE                          |   |
|  |  hunt_plan | hunt_execute | hunt_explain | mcp_discover          |   |
|  |  source_select | entity_context                                  |   |
|  +──────────────────────────────────────────────────────────────────+   |
|                              |                                          |
|  +───────────────+  +────────────────+  +──────────────────────────+   |
|  | INVESTIGATION |  | ORCHESTRATION  |  |    EXPLANATION ENGINE    |   |
|  |   PLANNER     |  |   ENGINE       |  |                          |   |
|  |               |  |                |  |  Reasoning steps         |   |
|  | Intent parse  |  | Step execution |  |  Evidence provenance     |   |
|  | Entity extract|  | Parallel groups|  |  Data gap analysis       |   |
|  | Type classify |  | Failure handle |  |  Narrative generation    |   |
|  | Source select |  | Timeout/retry  |  |                          |   |
|  +───────────────+  +────────────────+  +──────────────────────────+   |
|                              |                                          |
|  +───────────────+  +────────────────+  +──────────────────────────+   |
|  | CORRELATION   |  |  RISK ENGINE   |  |    SOURCE REGISTRY       |   |
|  |   ENGINE      |  |                |  |                          |   |
|  |               |  | Signal fusion  |  |  Dynamic discovery       |   |
|  | Deduplication |  | MITRE mapping  |  |  Capability matrix       |   |
|  | Cross-source  |  | Attack stage   |  |  Health monitoring       |   |
|  | Temporal chain|  | Blast radius   |  |  Circuit breakers        |   |
|  | Anomaly detect|  | Confidence     |  |  Selection scoring       |   |
|  +───────────────+  +────────────────+  +──────────────────────────+   |
|                              |                                          |
|  +──────────────────────────────────────────────────────────────────+   |
|  |                 ENTITY NORMALIZATION LAYER                       |   |
|  |  Host | Identity | Detection | Session | Indicator | App | Data |   |
|  |  Vendor-neutral canonical model with cross-source merging        |   |
|  +──────────────────────────────────────────────────────────────────+   |
|                              |                                          |
|  +──────────────────────────────────────────────────────────────────+   |
|  |               CONNECTOR ABSTRACTION LAYER                        |   |
|  |  IConnector interface: execute() + normalize() + healthCheck()   |   |
|  +──────────────────────────────────────────────────────────────────+   |
|                              |                                          |
|  +──────────────────────────────────────────────────────────────────+   |
|  |                    AUDIT & GOVERNANCE                            |   |
|  |  Immutable audit trail | RBAC | Data lineage | Rate limiting     |   |
|  +──────────────────────────────────────────────────────────────────+   |
|                                                                         |
+─────────────────────────────────────────────────────────────────────────+
                               |
        +──────────────────────+──────────────────────+
        |                      |                      |
+───────────────+  +───────────────+  +───────────────+  +──────────+
|  FALCON MCP   |  |   OKTA MCP    |  |   KQL MCP     |  | REST API |
|  (stdio/SSE)  |  |  (stdio/SSE)  |  |  (stdio/SSE)  |  | (HTTP)   |
|               |  |               |  |               |  |          |
| Detections    |  | Identity      |  | Security logs |  | Threat   |
| Hosts         |  | Sessions      |  | Sign-in logs  |  | Intel    |
| Incidents     |  | Applications  |  | Network flows |  | Custom   |
+───────────────+  +───────────────+  +───────────────+  +──────────+
        |                      |                      |
+───────────────+  +───────────────+  +───────────────+
| DATABRICKS    |  |  CLOUD MCP    |  |  EMAIL MCP    |
|    MCP        |  |  (AWS/GCP)    |  | (M365/Google) |
|               |  |               |  |               |
| Data lake     |  | Cloud trail   |  | Phishing      |
| Baselines     |  | IAM events    |  | DLP events    |
| Analytics     |  | Resource logs |  | Mail flow     |
+───────────────+  +───────────────+  +───────────────+</code></pre>
      </div>

      <div class="card">
        <h3 class="text-lg font-semibold text-purple-400 mb-4"><i class="fas fa-arrows-spin mr-2"></i>Data Flow: End-to-End Investigation</h3>
        <pre class="text-xs leading-relaxed"><code>
Analyst Query                     "Is this credential access part of a larger attack?"
    |
    v
[1. INTENT PARSING]               Extract: entities, type=attack_chain_analysis, urgency=high
    |
    v
[2. SOURCE SELECTION]             Score sources -> Select: Falcon(P1), Okta(P1), KQL(P1), Databricks(P2)
    |
    v
[3. PLAN GENERATION]              Generate 6 steps with dependency DAG:
    |                               Parallel: [falcon_detections, okta_auth, kql_baseline]
    |                               Then: [ioc_check]
    |                               Then: [correlate] -> [risk_assess]
    v
[4. PARALLEL EXECUTION]           Execute steps 1-4 in parallel across connectors
    |                               Falcon: 3 detections, 2 hosts
    |                               Okta: 1 identity, 5 sessions  
    |                               KQL: 12 auth events, 2 alerts
    |                               ThreatIntel: 1 malicious IP
    v
[5. ENTITY NORMALIZATION]         Normalize all results to canonical model
    |                               Total: 26 entities across 4 sources
    v
[6. CORRELATION]                  Deduplicate -> Cross-source links -> Temporal chains
    |                               Found: 3 cross-source links, 2 temporal chains
    |                               Anomaly: geographic (3 countries), behavioral (fail->success)
    v
[7. RISK ASSESSMENT]              Fuse signals -> Score: 78/100 (HIGH)
    |                               Attack stage: lateral_movement
    |                               Blast radius: 4 hosts, 2 identities, limited scope
    v
[8. EXPLANATION]                  Generate narrative with full evidence chain
    |                               Summary + Findings + Reasoning + Provenance + Gaps + Actions
    v
Analyst Receives                  Explainable, auditable investigation result</code></pre>
      </div>

      <div class="card">
        <h3 class="text-lg font-semibold text-emerald-400 mb-4"><i class="fas fa-shield-halved mr-2"></i>Design Principles</h3>
        <div class="grid grid-cols-2 gap-4">
          ${[
            ['Reasoning-First', 'All intelligence lives in the Hunting MCP. Downstream systems provide data only.'],
            ['Vendor-Agnostic', '7 canonical entity types. Every vendor maps to the same model.'],
            ['Read-Only Default', 'No destructive actions. Data access is deterministic and auditable.'],
            ['Explainable Output', 'Every result includes reasoning steps, evidence sources, and confidence.'],
            ['Modular Connectors', 'MCPs and REST APIs are interchangeable via IConnector interface.'],
            ['Resilient Design', 'Circuit breakers, timeouts, retries, fallbacks, and graceful degradation.'],
          ].map(([title, desc]) => `
            <div class="bg-slate-800 rounded-lg p-3">
              <h4 class="text-sm font-semibold text-white mb-1">${title}</h4>
              <p class="text-xs text-slate-400">${desc}</p>
            </div>
          `).join('')}
        </div>
      </div>
    </div>
  `;
}

// ─── Audit Tab ───────────────────────────────────────────────
function renderAuditTab() {
  loadAudit(); return `<div id="audit-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading audit trail...</div></div>`;
}

async function loadAudit() {
  try {
    const res = await axios.get(API + '/api/audit?limit=20');
    document.getElementById('audit-content').innerHTML = `
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold"><i class="fas fa-scroll text-cyan-400 mr-2"></i>Audit Trail</h3>
        <span class="text-xs text-slate-400">Total: ${res.data.stats.total} entries</span>
      </div>
      ${res.data.entries.length === 0 ? '<p class="text-slate-500 text-sm">No audit entries yet. Run an investigation to generate audit data.</p>' : `
        <div class="space-y-2">
          ${res.data.entries.reverse().map(e => `
            <div class="card py-2 px-3">
              <div class="flex items-center justify-between">
                <div class="flex items-center gap-3">
                  <span class="badge badge-mcp text-xs">${e.event_type}</span>
                  <span class="text-sm text-white">${e.action.tool_name} / ${e.action.operation}</span>
                </div>
                <div class="flex items-center gap-3">
                  <span class="badge badge-${e.result.status === 'success' ? 'healthy' : 'unhealthy'} text-xs">${e.result.status}</span>
                  <span class="text-xs text-slate-500">${new Date(e.timestamp).toLocaleTimeString()}</span>
                </div>
              </div>
            </div>
          `).join('')}
        </div>
      `}
    `;
  } catch (e) { console.error(e); }
}

// ─── Health ──────────────────────────────────────────────────
async function loadHealth() {
  try {
    const res = await axios.get(API + '/api/health');
    const d = res.data;
    document.getElementById('health-badge').innerHTML = `
      <span class="badge badge-healthy">${d.sources_healthy} healthy</span>
      ${d.sources_degraded > 0 ? `<span class="badge badge-degraded">${d.sources_degraded} degraded</span>` : ''}
      ${d.sources_unhealthy > 0 ? `<span class="badge badge-unhealthy">${d.sources_unhealthy} down</span>` : ''}
      <span class="text-xs text-slate-500">${d.sources_registered} sources</span>
    `;
  } catch (e) { console.error(e); }
}
