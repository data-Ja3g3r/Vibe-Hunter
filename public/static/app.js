// Enterprise Hunting MCP - Interactive Dashboard with Multi-Framework Kill Chain
// v2.0 - ATT&CK Navigator Matrix, Technique Explorer, Enhanced Kill Chain
const API = '';
let currentTab = 'hunt';
let lastPlanId = null;
let lastExecutionId = null;
let killChainData = null;
let frameworkData = null;
let matrixData = null;
let selectedFrameworkLayers = { mitre_attack: true, cyber_kill_chain: true, mitre_d3fend: true, mitre_atlas: false, capec: false, nist_csf: true };
let activeSubTab = 'killchain-viz';
let atlasMatrixData = null;

// ─── Initialize ──────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  renderApp();
  loadHealth();
  loadSources();
});

function renderApp() {
  document.getElementById('app').innerHTML = `
    <div class="max-w-7xl mx-auto px-4 py-6">
      <header class="mb-8">
        <div class="flex items-center justify-between">
          <div>
            <h1 class="text-3xl font-bold flex items-center gap-3">
              <i class="fas fa-shield-halved text-cyan-400"></i>
              Enterprise Hunting MCP
            </h1>
            <p class="text-slate-400 mt-1">Multi-Framework Kill Chain Analysis & Investigation Engine</p>
          </div>
          <div id="health-badge" class="flex items-center gap-2">
            <span class="badge badge-healthy pulse">Loading...</span>
          </div>
        </div>
      </header>
      <nav class="flex gap-6 border-b border-slate-700 mb-6 overflow-x-auto">
        <button onclick="switchTab('hunt')" id="tab-hunt" class="pb-3 px-1 text-sm font-medium tab-active whitespace-nowrap">
          <i class="fas fa-crosshairs mr-2"></i>Hunt
        </button>
        <button onclick="switchTab('killchain')" id="tab-killchain" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-link mr-2"></i>Kill Chain
        </button>
        <button onclick="switchTab('matrix')" id="tab-matrix" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-th mr-2"></i>ATT&CK Matrix
        </button>
        <button onclick="switchTab('atlas')" id="tab-atlas" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-brain mr-2"></i>ATLAS Matrix
        </button>
        <button onclick="switchTab('explorer')" id="tab-explorer" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-search mr-2"></i>Technique Explorer
        </button>
        <button onclick="switchTab('sources')" id="tab-sources" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-plug mr-2"></i>Sources
        </button>
        <button onclick="switchTab('tools')" id="tab-tools" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-wrench mr-2"></i>Tool Schema
        </button>
        <button onclick="switchTab('architecture')" id="tab-architecture" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-sitemap mr-2"></i>Architecture
        </button>
        <button onclick="switchTab('audit')" id="tab-audit" class="pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap">
          <i class="fas fa-scroll mr-2"></i>Audit
        </button>
      </nav>
      <div id="tab-content"></div>
    </div>
  `;
  renderTabContent();
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll('nav button').forEach(b => { b.className = 'pb-3 px-1 text-sm font-medium text-slate-400 hover:text-white whitespace-nowrap'; });
  const tabBtn = document.getElementById('tab-' + tab);
  if (tabBtn) tabBtn.className = 'pb-3 px-1 text-sm font-medium tab-active whitespace-nowrap';
  renderTabContent();
}

function renderTabContent() {
  const el = document.getElementById('tab-content');
  switch (currentTab) {
    case 'hunt': el.innerHTML = renderHuntTab(); break;
    case 'killchain': el.innerHTML = renderKillChainTab(); initKillChain(); break;
    case 'matrix': el.innerHTML = renderMatrixTab(); loadMatrix(); break;
    case 'atlas': el.innerHTML = renderAtlasTab(); loadAtlasMatrix(); break;
    case 'explorer': el.innerHTML = renderExplorerTab(); break;
    case 'sources': el.innerHTML = renderSourcesTab(); loadSources(); break;
    case 'tools': el.innerHTML = renderToolsTab(); break;
    case 'architecture': el.innerHTML = renderArchitectureTab(); break;
    case 'audit': el.innerHTML = renderAuditTab(); break;
  }
}

// ─── Hunt Tab ────────────────────────────────────────────────
function renderHuntTab() {
  return `
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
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
        <div class="card mt-4">
          <h4 class="text-sm font-semibold text-slate-300 mb-3">Quick Examples</h4>
          <div class="space-y-2">
            ${['Is user jsmith@corp.com compromised?', 'Hunt for T1110 password spraying in last 24h', 'What is the blast radius of host SRV-DC-01?', 'Sweep for hash a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4a1b2c3d4'].map(q => `
              <button onclick="setQuery('${q}')" class="block w-full text-left text-xs bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg p-2 text-slate-300 transition truncate">${q}</button>
            `).join('')}
          </div>
        </div>
      </div>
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
      <div class="text-center"><i class="fas fa-spinner fa-spin text-3xl text-cyan-400 mb-3"></i><p class="text-slate-400">${msg}</p></div>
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
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-xs text-slate-400">Type</div><div class="text-sm font-semibold text-white mt-1">${p.intent.investigation_type.replace(/_/g, ' ')}</div></div>
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-xs text-slate-400">Urgency</div><div class="text-sm font-semibold mt-1 badge badge-${p.intent.urgency}">${p.intent.urgency}</div></div>
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-xs text-slate-400">Est. Duration</div><div class="text-sm font-semibold text-white mt-1">${p.estimated_duration_seconds}s</div></div>
      </div>
      ${p.intent.parsed_entities.length > 0 ? `<div class="mb-4"><h4 class="text-sm font-medium text-slate-300 mb-2">Extracted Entities</h4><div class="flex flex-wrap gap-2">${p.intent.parsed_entities.map(e => `<span class="badge badge-mcp">${e.type}: ${e.value} (${e.confidence}%)</span>`).join('')}</div></div>` : ''}
      <h4 class="text-sm font-medium text-slate-300 mb-2">Investigation Steps</h4>
      <div class="space-y-1">${p.steps.map(s => `<div class="timeline-step"><div class="flex items-center justify-between"><div><span class="text-xs text-slate-500 mr-2">#${s.sequence}</span><span class="text-sm text-white">${s.description}</span></div><span class="badge ${s.source_id.includes('mcp') ? 'badge-mcp' : 'badge-api'} text-xs">${s.source_id}</span></div></div>`).join('')}</div>
    </div>`;
}

function renderExecuteResult(data) {
  const r = data.risk_assessment;
  const kc = data.kill_chain;

  let kcHtml = '';
  if (kc) {
    kcHtml = `
      <div class="mt-4 pt-4 border-t border-slate-700">
        <h4 class="text-sm font-semibold text-orange-400 mb-3"><i class="fas fa-link mr-1"></i>Kill Chain Summary</h4>
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-2 mb-3">
          <div class="bg-slate-800/60 rounded-lg p-2 text-center"><div class="text-lg font-bold text-orange-400">${kc.total_techniques}</div><div class="text-xs text-slate-400">Techniques</div></div>
          <div class="bg-slate-800/60 rounded-lg p-2 text-center"><div class="text-lg font-bold text-red-400">${kc.total_phases_active}</div><div class="text-xs text-slate-400">Phases Active</div></div>
          <div class="bg-slate-800/60 rounded-lg p-2 text-center"><div class="text-lg font-bold text-purple-400">${kc.progression_score}%</div><div class="text-xs text-slate-400">Progression</div></div>
          <div class="bg-slate-800/60 rounded-lg p-2 text-center"><div class="text-xs text-slate-400">Furthest</div><div class="text-sm font-semibold text-white">${kc.furthest_phase}</div></div>
        </div>
        <div class="flex flex-wrap gap-1 mb-2">
          <span class="badge badge-api text-xs">${kc.attack_sophistication}</span>
          <span class="badge ${kc.velocity === 'rapid' || kc.velocity === 'fast' ? 'badge-critical' : 'badge-medium'} text-xs">${kc.velocity} velocity</span>
          ${kc.ai_relevant ? '<span class="badge badge-mcp text-xs"><i class="fas fa-brain mr-1"></i>AI Surface</span>' : ''}
          <span class="badge ${kc.defensive_gap_pct > 50 ? 'badge-critical' : kc.defensive_gap_pct > 25 ? 'badge-high' : 'badge-healthy'} text-xs">${100 - kc.defensive_gap_pct}% defended</span>
          <span class="text-xs text-slate-500 ml-2">Risk amplifier: ${kc.risk_amplifier}x</span>
        </div>
        ${kc.top_countermeasures.length > 0 ? `
          <div class="mt-2">
            <div class="text-xs text-slate-400 mb-1">Top Countermeasures:</div>
            ${kc.top_countermeasures.map(cm => `<div class="text-xs text-slate-300 mb-1 flex items-start gap-2"><span class="badge badge-${cm.priority} text-xs flex-shrink-0">${cm.priority}</span><span>${cm.action}</span></div>`).join('')}
          </div>
        ` : ''}
        <div class="flex flex-wrap gap-1 mt-2">
          ${kc.frameworks_used.map(f => `<span class="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">${f}</span>`).join('')}
        </div>
      </div>
    `;
  }

  document.getElementById('hunt-results').innerHTML = `
    <div>
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold text-purple-400"><i class="fas fa-bolt mr-2"></i>Execution Results</h3>
        <span class="badge badge-${r.risk_level}">${r.risk_level.toUpperCase()} RISK</span>
      </div>
      <div class="bg-slate-800 rounded-lg p-4 mb-4">
        <div class="flex justify-between text-sm mb-2"><span class="text-slate-400">Risk Score</span><span class="font-bold text-white">${r.risk_score}/100 (${r.confidence}% confidence)</span></div>
        <div class="risk-meter"><div class="risk-meter-fill" style="width: ${r.risk_score}%; background: ${r.risk_score >= 80 ? '#ef4444' : r.risk_score >= 60 ? '#f97316' : r.risk_score >= 40 ? '#eab308' : '#22c55e'}"></div></div>
        ${r.attack_stage ? `<div class="mt-2 text-xs text-slate-400">Attack Stage: <span class="text-white font-medium">${r.attack_stage.replace(/_/g, ' ')}</span></div>` : ''}
      </div>
      <div class="grid grid-cols-4 gap-3 mb-4">
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-2xl font-bold text-cyan-400">${data.results.total_entities}</div><div class="text-xs text-slate-400">Entities</div></div>
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-2xl font-bold text-purple-400">${data.results.total_relationships}</div><div class="text-xs text-slate-400">Relationships</div></div>
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-2xl font-bold text-orange-400">${data.results.total_anomalies}</div><div class="text-xs text-slate-400">Anomalies</div></div>
        <div class="bg-slate-800 rounded-lg p-3 text-center"><div class="text-2xl font-bold text-emerald-400">${data.results.temporal_chains}</div><div class="text-xs text-slate-400">Chains</div></div>
      </div>
      ${r.recommended_actions.length > 0 ? `<div class="mb-4"><h4 class="text-sm font-medium text-slate-300 mb-2">Recommended Actions</h4><ul class="space-y-1">${r.recommended_actions.map(a => `<li class="text-xs text-slate-300 flex items-start gap-2"><i class="fas fa-chevron-right text-cyan-400 mt-0.5"></i>${a}</li>`).join('')}</ul></div>` : ''}
      <div class="flex gap-2 flex-wrap">
        ${data.results.sources_succeeded.map(s => `<span class="badge badge-healthy text-xs">${s}</span>`).join('')}
        ${data.results.sources_failed.map(s => `<span class="badge badge-unhealthy text-xs">${s}</span>`).join('')}
      </div>
      ${kcHtml}
    </div>`;
}

function renderExplainResult(data) {
  document.getElementById('hunt-results').innerHTML = `
    <div>
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold text-emerald-400"><i class="fas fa-book-open mr-2"></i>Investigation Narrative</h3>
        <span class="text-xs text-slate-500">ID: ${data.explanation_id}</span>
      </div>
      <div class="bg-slate-800 rounded-lg p-4 mb-4 border-l-4 border-cyan-500"><p class="text-sm text-white leading-relaxed">${data.summary}</p></div>
      ${data.key_findings.length > 0 ? `<h4 class="text-sm font-medium text-slate-300 mb-2">Key Findings</h4><div class="space-y-2 mb-4">${data.key_findings.map(f => `<div class="bg-slate-800 rounded-lg p-3"><div class="flex items-center gap-2 mb-1"><span class="badge badge-${f.severity}">${f.severity}</span><span class="text-sm font-medium text-white">${f.title}</span></div><p class="text-xs text-slate-400">${f.description}</p></div>`).join('')}</div>` : ''}
      ${data.data_gaps.length > 0 ? `<h4 class="text-sm font-medium text-orange-400 mb-2"><i class="fas fa-exclamation-triangle mr-1"></i>Data Gaps</h4><div class="space-y-1 mb-4">${data.data_gaps.map(g => `<div class="text-xs text-slate-400 flex items-start gap-2"><i class="fas fa-minus text-orange-400 mt-0.5"></i><div>${g.gap_description}<br><span class="text-slate-500">Mitigation: ${g.mitigation}</span></div></div>`).join('')}</div>` : ''}
    </div>`;
}

// ═══════════════════════════════════════════════════════════════
// KILL CHAIN TAB - Multi-Framework Visualization
// ═══════════════════════════════════════════════════════════════

function renderKillChainTab() {
  return `
    <div id="kc-container">
      <div class="card mb-6">
        <div class="flex items-center justify-between mb-4">
          <h3 class="text-lg font-semibold"><i class="fas fa-link text-orange-400 mr-2"></i>Multi-Framework Kill Chain Analysis</h3>
          <div class="flex gap-2">
            <button onclick="runKillChainDemo()" class="bg-orange-600 hover:bg-orange-500 text-white font-medium py-1.5 px-4 rounded-lg text-sm transition">
              <i class="fas fa-play mr-1"></i> Run Demo Analysis
            </button>
            <button onclick="runKillChainCustom()" class="bg-purple-600 hover:bg-purple-500 text-white font-medium py-1.5 px-4 rounded-lg text-sm transition">
              <i class="fas fa-sliders mr-1"></i> Custom Techniques
            </button>
          </div>
        </div>
        <div class="flex flex-wrap gap-3" id="framework-toggles">
          ${Object.entries({
            mitre_attack: { name: 'MITRE ATT&CK', icon: 'fa-crosshairs', color: '#e74c3c' },
            cyber_kill_chain: { name: 'Cyber Kill Chain', icon: 'fa-link', color: '#f39c12' },
            mitre_d3fend: { name: 'MITRE D3FEND', icon: 'fa-shield-halved', color: '#27ae60' },
            mitre_atlas: { name: 'MITRE ATLAS', icon: 'fa-brain', color: '#9b59b6' },
            capec: { name: 'CAPEC', icon: 'fa-spider', color: '#e67e22' },
            nist_csf: { name: 'NIST CSF', icon: 'fa-building-columns', color: '#3498db' },
          }).map(([id, fw]) => `
            <label class="kc-toggle ${selectedFrameworkLayers[id] ? 'kc-toggle-active' : ''}" style="--toggle-color: ${fw.color}" data-fw="${id}">
              <input type="checkbox" ${selectedFrameworkLayers[id] ? 'checked' : ''} onchange="toggleFramework('${id}', this.checked)" class="hidden">
              <i class="fas ${fw.icon} mr-1" style="color: ${fw.color}"></i>
              <span class="text-xs">${fw.name}</span>
            </label>
          `).join('')}
        </div>
      </div>
      <div id="kc-viz" class="mb-6">
        <div class="card" style="min-height: 300px">
          <div class="flex items-center justify-center h-64 text-slate-500">
            <div class="text-center">
              <i class="fas fa-link text-4xl mb-3 text-slate-600"></i>
              <p>Click "Run Demo Analysis" to visualize a multi-framework kill chain</p>
              <p class="text-xs mt-2 max-w-lg mx-auto">Analyzes a simulated attack scenario across MITRE ATT&CK, ATLAS, D3FEND, Cyber Kill Chain, CAPEC, and NIST CSF</p>
            </div>
          </div>
        </div>
      </div>
      <div id="kc-details"></div>
    </div>
  `;
}

function toggleFramework(id, checked) {
  selectedFrameworkLayers[id] = checked;
  const label = document.querySelector(`[data-fw="${id}"]`);
  if (label) label.className = `kc-toggle ${checked ? 'kc-toggle-active' : ''}`;
  if (killChainData) renderKillChainViz(killChainData);
}

async function initKillChain() {
  try {
    const res = await axios.get(API + '/api/frameworks');
    frameworkData = res.data;
  } catch (e) { console.error('Failed to load frameworks', e); }
}

async function runKillChainDemo() {
  document.getElementById('kc-viz').innerHTML = '<div class="card" style="min-height:300px"><div class="flex items-center justify-center h-64"><i class="fas fa-spinner fa-spin text-3xl text-orange-400 mr-3"></i><span class="text-slate-400">Analyzing attack chain across 6 frameworks...</span></div></div>';
  
  try {
    const demoTechniques = ['T1595','T1566','T1059.001','T1078','T1110.003','T1003.001','T1053.005','T1055','T1087','T1021.002','T1021.001','T1005','T1071','T1041','T1486'];
    const res = await axios.post(API + '/api/killchain/analyze', { techniques: demoTechniques });
    killChainData = res.data;
    renderKillChainViz(res.data);
    renderKillChainDetails(res.data);
  } catch (e) {
    document.getElementById('kc-viz').innerHTML = `<div class="card bg-red-900/20 border-red-800 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}

async function runKillChainCustom() {
  const techniques = prompt('Enter technique IDs (comma-separated):\nExample: T1078,T1110.003,T1003.001,T1021.002,T1486');
  if (!techniques) return;
  
  const techList = techniques.split(',').map(t => t.trim()).filter(Boolean);
  document.getElementById('kc-viz').innerHTML = '<div class="card" style="min-height:300px"><div class="flex items-center justify-center h-64"><i class="fas fa-spinner fa-spin text-3xl text-orange-400 mr-3"></i><span class="text-slate-400">Analyzing custom techniques...</span></div></div>';
  
  try {
    const res = await axios.post(API + '/api/killchain/analyze', { techniques: techList });
    killChainData = res.data;
    renderKillChainViz(res.data);
    renderKillChainDetails(res.data);
  } catch (e) {
    document.getElementById('kc-viz').innerHTML = `<div class="card bg-red-900/20 border-red-800 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}

function renderKillChainViz(data) {
  const overlay = data.kill_chain_overlay;
  const summary = data.summary;
  const progression = data.attack_progression;
  const phaseColors = ['#6366f1','#8b5cf6','#a855f7','#d946ef','#ec4899','#f43f5e','#ef4444'];

  let html = `<div class="card">`;
  
  html += `
    <div class="flex items-center justify-between mb-6">
      <div>
        <h3 class="text-lg font-semibold"><i class="fas fa-link text-orange-400 mr-2"></i>Kill Chain Overlay</h3>
        <p class="text-xs text-slate-400 mt-1">${summary.frameworks_used.join(' + ')}</p>
      </div>
      <div class="flex gap-4 text-sm">
        <div class="text-center"><div class="text-xl font-bold text-orange-400">${summary.total_techniques}</div><div class="text-xs text-slate-400">Techniques</div></div>
        <div class="text-center"><div class="text-xl font-bold text-red-400">${summary.total_phases_active}/${overlay.phases.length}</div><div class="text-xs text-slate-400">Phases Active</div></div>
        <div class="text-center"><div class="text-xl font-bold text-purple-400">${progression.progression_score}%</div><div class="text-xs text-slate-400">Progression</div></div>
        <div class="text-center"><div class="text-xl font-bold ${summary.ai_relevant ? 'text-fuchsia-400' : 'text-slate-600'}">${summary.ai_relevant ? 'YES' : 'NO'}</div><div class="text-xs text-slate-400">AI Surface</div></div>
      </div>
    </div>
  `;

  html += `
    <div class="mb-6">
      <div class="flex items-center justify-between text-xs text-slate-400 mb-1">
        <span>Attack Progression</span>
        <span class="font-medium text-white">${progression.velocity.toUpperCase()} velocity &bull; Furthest: ${overlay.furthest_phase.name}</span>
      </div>
      <div class="kc-progression-bar">
        <div class="kc-progression-fill" style="width: ${progression.progression_score}%; background: linear-gradient(90deg, #6366f1, #ef4444);"></div>
      </div>
    </div>
  `;

  // Kill Chain Phases
  html += `<div class="kc-chain-container">`;
  overlay.phases.forEach((phase, i) => {
    const active = phase.active;
    const color = phaseColors[i];
    const techCount = phase.techniques_observed.length;
    const maxSev = phase.severity_max;

    html += `
      <div class="kc-phase ${active ? 'kc-phase-active' : 'kc-phase-inactive'}" style="--phase-color: ${color}" onclick="showPhaseDetail(${i})">
        <div class="kc-phase-header">
          <div class="kc-phase-number">${i + 1}</div>
          <div class="kc-phase-name">${phase.phase.name}</div>
        </div>
        <div class="kc-phase-body">
          ${active ? `
            <div class="kc-phase-stat"><span class="text-lg font-bold" style="color: ${color}">${techCount}</span><span class="text-xs text-slate-400">techniques</span></div>
            <div class="kc-phase-sev">
              <div class="kc-sev-bar"><div class="kc-sev-fill" style="width: ${maxSev}%; background: ${maxSev >= 80 ? '#ef4444' : maxSev >= 60 ? '#f97316' : '#eab308'}"></div></div>
              <span class="text-xs text-slate-500">${maxSev}</span>
            </div>
          ` : `<div class="text-xs text-slate-600 italic">No activity</div>`}
        </div>
        ${active ? `<div class="kc-phase-techniques">${phase.techniques_observed.slice(0, 3).map(t => `<span class="kc-tech-pill" title="${t.technique.name}">${t.technique.id}</span>`).join('')}${techCount > 3 ? `<span class="kc-tech-more">+${techCount - 3}</span>` : ''}</div>` : ''}
      </div>
      ${i < overlay.phases.length - 1 ? `<div class="kc-chain-arrow ${active ? 'kc-arrow-active' : ''}"><i class="fas fa-chevron-right"></i></div>` : ''}
    `;
  });
  html += `</div>`;

  // Framework overlays
  if (selectedFrameworkLayers.mitre_d3fend) html += renderD3fendLayer(data.defensive_gaps);
  if (selectedFrameworkLayers.nist_csf) html += renderNistLayer(data.nist_mapping);
  if (selectedFrameworkLayers.mitre_atlas && data.ai_threat_surface.relevant) html += renderAtlasLayer(data.ai_threat_surface);

  html += `</div>`;
  document.getElementById('kc-viz').innerHTML = html;
}

function renderD3fendLayer(gaps) {
  return `
    <div class="mt-6 pt-4 border-t border-slate-700">
      <div class="flex items-center gap-2 mb-3">
        <i class="fas fa-shield-halved text-green-400"></i>
        <span class="text-sm font-semibold text-green-400">D3FEND Defensive Coverage</span>
        <span class="badge ${gaps.gap_percentage > 50 ? 'badge-critical' : gaps.gap_percentage > 25 ? 'badge-high' : 'badge-healthy'} text-xs ml-auto">${100 - gaps.gap_percentage}% covered</span>
      </div>
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div class="bg-slate-800/60 rounded-lg p-3 text-center">
          <div class="text-xl font-bold text-green-400">${gaps.techniques_with_defense}</div>
          <div class="text-xs text-slate-400">Defended</div>
        </div>
        <div class="bg-slate-800/60 rounded-lg p-3 text-center">
          <div class="text-xl font-bold text-red-400">${gaps.techniques_without_defense}</div>
          <div class="text-xs text-slate-400">Undefended</div>
        </div>
        <div class="bg-slate-800/60 rounded-lg p-3 text-center col-span-2">
          <div class="text-xs text-slate-400 mb-1">Top Recommended D3FEND Controls</div>
          <div class="flex flex-wrap gap-1">${gaps.recommended_d3fend.slice(0, 5).map(d => `<span class="kc-d3fend-pill">${d.id}: ${d.name}</span>`).join('')}</div>
        </div>
      </div>
    </div>
  `;
}

function renderNistLayer(nist) {
  const funcs = nist.functions_activated;
  return `
    <div class="mt-6 pt-4 border-t border-slate-700">
      <div class="flex items-center gap-2 mb-3">
        <i class="fas fa-building-columns text-blue-400"></i>
        <span class="text-sm font-semibold text-blue-400">NIST CSF Mapping</span>
        <span class="badge badge-mcp text-xs ml-auto">Posture: ${nist.overall_posture.toUpperCase()}</span>
      </div>
      <div class="flex gap-2">
        ${funcs.map(f => `
          <div class="flex-1 bg-slate-800/60 rounded-lg p-2 text-center border ${f.techniques_count > 0 ? 'border-blue-600/40' : 'border-slate-700'}">
            <div class="text-xs font-semibold" style="color: ${f.func.color}">${f.func.name}</div>
            <div class="text-lg font-bold text-white">${f.techniques_count}</div>
            <div class="text-xs text-slate-500">${f.coverage_percent}%</div>
          </div>
        `).join('')}
      </div>
    </div>
  `;
}

function renderAtlasLayer(aiSurface) {
  return `
    <div class="mt-6 pt-4 border-t border-slate-700">
      <div class="flex items-center gap-2 mb-3">
        <i class="fas fa-brain text-fuchsia-400"></i>
        <span class="text-sm font-semibold text-fuchsia-400">ATLAS AI/ML Threat Surface</span>
        <span class="badge badge-api text-xs ml-auto">Score: ${aiSurface.ai_surface_score}/100</span>
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div>
          <div class="text-xs text-slate-400 mb-2">AI Techniques Detected</div>
          ${aiSurface.atlas_techniques.map(a => `
            <div class="flex items-center gap-2 mb-1">
              <span class="kc-atlas-pill">${a.technique.id}</span>
              <span class="text-xs text-white">${a.technique.name}</span>
            </div>
          `).join('') || '<span class="text-xs text-slate-500">None directly observed</span>'}
        </div>
        <div>
          <div class="text-xs text-slate-400 mb-2">Recommendations</div>
          ${aiSurface.recommendations.map(r => `<div class="text-xs text-slate-300 mb-1"><i class="fas fa-chevron-right text-fuchsia-400 mr-1"></i>${r}</div>`).join('')}
        </div>
      </div>
    </div>
  `;
}

function renderKillChainDetails(data) {
  const cm = data.countermeasures;
  const capec = data.capec_attribution;
  const coverage = data.attack_coverage;

  let html = `<div class="grid grid-cols-1 lg:grid-cols-2 gap-6">`;

  html += `
    <div class="card">
      <h4 class="text-sm font-semibold text-orange-400 mb-3"><i class="fas fa-shield-halved mr-1"></i>Countermeasure Recommendations (${cm.length})</h4>
      <div class="space-y-2 max-h-96 overflow-y-auto">
        ${cm.slice(0, 12).map(c => `
          <div class="bg-slate-800/60 rounded-lg p-3">
            <div class="flex items-center gap-2 mb-1">
              <span class="badge badge-${c.priority} text-xs">${c.priority}</span>
              <span class="badge ${c.category === 'immediate' ? 'badge-unhealthy' : c.category === 'short_term' ? 'badge-degraded' : 'badge-mcp'} text-xs">${c.category.replace('_',' ')}</span>
              <span class="text-xs text-slate-500 ml-auto">${c.framework_source}</span>
            </div>
            <p class="text-xs text-slate-300">${c.action}</p>
            ${c.d3fend_reference ? `<span class="kc-d3fend-pill mt-1">${c.d3fend_reference}</span>` : ''}
          </div>
        `).join('')}
      </div>
    </div>
  `;

  html += `
    <div class="card">
      <h4 class="text-sm font-semibold text-red-400 mb-3"><i class="fas fa-crosshairs mr-1"></i>ATT&CK Technique Heatmap</h4>
      <div class="space-y-1 mb-4 max-h-48 overflow-y-auto">
        ${coverage.technique_heatmap.map(t => `
          <div class="flex items-center gap-2">
            <span class="text-xs font-mono text-slate-400 w-20">${t.id}</span>
            <div class="flex-1">
              <div class="kc-heatmap-bar"><div class="kc-heatmap-fill" style="width: ${t.severity}%; background: ${t.severity >= 80 ? '#ef4444' : t.severity >= 60 ? '#f97316' : t.severity >= 40 ? '#eab308' : '#22c55e'}"></div></div>
            </div>
            <span class="text-xs text-slate-300 w-32 truncate">${t.name}</span>
            <span class="text-xs text-slate-500">${t.severity}</span>
          </div>
        `).join('')}
      </div>

      <h4 class="text-sm font-semibold text-amber-400 mb-3 mt-4 pt-3 border-t border-slate-700"><i class="fas fa-spider mr-1"></i>CAPEC Attack Patterns</h4>
      <div class="text-xs text-slate-400 mb-2">Complexity: <span class="font-semibold text-white">${capec.attack_complexity.toUpperCase()}</span></div>
      <div class="space-y-1 max-h-32 overflow-y-auto">
        ${capec.patterns_matched.slice(0, 8).map(p => `
          <div class="flex items-center gap-2">
            <span class="badge badge-api text-xs">${p.pattern.id}</span>
            <span class="text-xs text-slate-300">${p.pattern.name}</span>
            <span class="text-xs text-slate-500 ml-auto">${p.confidence}%</span>
          </div>
        `).join('')}
      </div>
    </div>
  `;

  html += `</div>`;
  document.getElementById('kc-details').innerHTML = html;
}

function showPhaseDetail(phaseIndex) {
  if (!killChainData) return;
  const phase = killChainData.kill_chain_overlay.phases[phaseIndex];
  if (!phase.active) return;

  const modal = document.createElement('div');
  modal.className = 'fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4';
  modal.onclick = (e) => { if (e.target === modal) modal.remove(); };
  
  modal.innerHTML = `
    <div class="card max-w-2xl w-full max-h-[80vh] overflow-y-auto" style="box-shadow: 0 0 30px ${phase.phase.color}33">
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold" style="color: ${phase.phase.color}">
          <i class="fas fa-link mr-2"></i>${phase.phase.name} Phase
        </h3>
        <button onclick="this.closest('.fixed').remove()" class="text-slate-400 hover:text-white"><i class="fas fa-times"></i></button>
      </div>
      <p class="text-xs text-slate-400 mb-4">${phase.phase.description}</p>
      
      <h4 class="text-sm font-semibold text-white mb-2">Observed Techniques (${phase.techniques_observed.length})</h4>
      <div class="space-y-2 mb-4">
        ${phase.techniques_observed.map(t => `
          <div class="bg-slate-800 rounded-lg p-3">
            <div class="flex items-center gap-2 mb-1">
              <span class="font-mono text-xs text-cyan-400">${t.technique.id}</span>
              <span class="text-sm text-white font-medium">${t.technique.name}</span>
              <span class="badge badge-${t.severity_adjusted >= 80 ? 'critical' : t.severity_adjusted >= 60 ? 'high' : 'medium'} text-xs ml-auto">${t.severity_adjusted}</span>
            </div>
            <p class="text-xs text-slate-400 mb-2">${t.technique.description}</p>
            <div class="flex flex-wrap gap-1">
              ${t.defenses.map(d => `<span class="kc-d3fend-pill">${d.id}: ${d.name}</span>`).join('')}
              ${t.attack_patterns.map(p => `<span class="badge badge-api text-xs">${p.id}</span>`).join('')}
              ${t.ai_threats.map(a => `<span class="kc-atlas-pill">${a.id}</span>`).join('')}
              ${t.nist_function ? `<span class="badge badge-mcp text-xs">NIST: ${t.nist_function.name}</span>` : ''}
            </div>
          </div>
        `).join('')}
      </div>

      <h4 class="text-sm font-semibold text-white mb-2">Defensive Actions</h4>
      <div class="flex flex-wrap gap-2">
        ${phase.phase.defensive_actions.map(a => `<span class="badge badge-healthy text-xs">${a}</span>`).join('')}
      </div>
    </div>
  `;
  
  document.body.appendChild(modal);
}


// ═══════════════════════════════════════════════════════════════
// ATT&CK MATRIX TAB - Navigator-Style Matrix View
// ═══════════════════════════════════════════════════════════════

function renderMatrixTab() {
  return `
    <div id="matrix-container">
      <div class="card mb-4">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-lg font-semibold"><i class="fas fa-th text-red-400 mr-2"></i>MITRE ATT&CK Matrix Navigator</h3>
          <div class="flex items-center gap-3">
            <label class="text-xs text-slate-400 flex items-center gap-2">
              <span>Color by:</span>
              <select id="matrix-color-mode" onchange="recolorMatrix()" class="bg-slate-800 border border-slate-600 rounded px-2 py-1 text-xs text-white">
                <option value="severity">Severity</option>
                <option value="defense">Defensive Coverage</option>
                <option value="ai">AI Relevance</option>
                <option value="platform">Platform Count</option>
              </select>
            </label>
            <button onclick="runMatrixAnalysis()" class="bg-red-600 hover:bg-red-500 text-white font-medium py-1.5 px-3 rounded-lg text-xs transition">
              <i class="fas fa-crosshairs mr-1"></i> Overlay Analysis
            </button>
          </div>
        </div>
        <div class="flex items-center gap-3 text-xs text-slate-400">
          <span>Severity:</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#22c55e"></span>Low</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#eab308"></span>Medium</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#f97316"></span>High</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#ef4444"></span>Critical</span>
          <span class="ml-4">Click a technique for details</span>
        </div>
      </div>
      <div id="matrix-content">
        <div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-red-400 mr-2"></i>Loading matrix...</div>
      </div>
    </div>
  `;
}

let activeMatrixOverlay = null;

async function loadMatrix() {
  try {
    const res = await axios.get(API + '/api/frameworks/matrix');
    matrixData = res.data;
    renderMatrix(res.data);
  } catch (e) {
    document.getElementById('matrix-content').innerHTML = `<div class="card bg-red-900/20 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}

async function runMatrixAnalysis() {
  const demoTechniques = ['T1595','T1566','T1059.001','T1078','T1110.003','T1003.001','T1053.005','T1055','T1087','T1021.002','T1021.001','T1005','T1071','T1041','T1486'];
  try {
    const res = await axios.post(API + '/api/killchain/analyze', { techniques: demoTechniques });
    activeMatrixOverlay = new Set(res.data.kill_chain_overlay.phases.flatMap(p => p.techniques_observed.map(t => t.technique.id)));
    if (matrixData) renderMatrix(matrixData);
  } catch (e) { console.error(e); }
}

function renderMatrix(data) {
  const colorMode = document.getElementById('matrix-color-mode')?.value || 'severity';
  
  let html = `<div class="matrix-grid" style="display: grid; grid-template-columns: repeat(${data.total_tactics}, minmax(100px, 1fr)); gap: 4px; overflow-x: auto;">`;
  
  // Tactic headers
  data.matrix.forEach(col => {
    const kcPhase = col.tactic.kill_chain_phase.replace(/_/g, ' ');
    html += `
      <div class="matrix-tactic-header">
        <div class="text-xs font-bold text-white leading-tight">${col.tactic.name}</div>
        <div class="text-xs text-slate-500 mt-0.5">${col.tactic.id}</div>
        <div class="text-xs text-slate-600 mt-0.5">${kcPhase}</div>
        <div class="text-xs text-cyan-500 font-semibold mt-1">${col.technique_count}</div>
      </div>
    `;
  });
  
  // Technique cells - find max rows
  const maxTechs = Math.max(...data.matrix.map(m => m.techniques.length));
  
  for (let row = 0; row < maxTechs; row++) {
    data.matrix.forEach(col => {
      const tech = col.techniques[row];
      if (!tech) {
        html += `<div class="matrix-cell-empty"></div>`;
        return;
      }

      let bgColor;
      let opacity = 1;
      switch (colorMode) {
        case 'severity':
          bgColor = tech.severity_base >= 80 ? '#ef4444' : tech.severity_base >= 60 ? '#f97316' : tech.severity_base >= 40 ? '#eab308' : '#22c55e';
          opacity = 0.15 + (tech.severity_base / 100) * 0.6;
          break;
        case 'defense':
          bgColor = tech.d3fend_count >= 3 ? '#22c55e' : tech.d3fend_count >= 1 ? '#eab308' : '#ef4444';
          opacity = 0.2 + (tech.d3fend_count / 4) * 0.5;
          break;
        case 'ai':
          bgColor = tech.has_ai_threat ? '#9b59b6' : '#334155';
          opacity = tech.has_ai_threat ? 0.5 : 0.15;
          break;
        case 'platform':
          bgColor = tech.platforms.length >= 4 ? '#ef4444' : tech.platforms.length >= 2 ? '#f97316' : '#22c55e';
          opacity = 0.15 + (tech.platforms.length / 5) * 0.5;
          break;
      }

      const isHighlighted = activeMatrixOverlay?.has(tech.id);
      
      html += `
        <div class="matrix-cell ${isHighlighted ? 'matrix-cell-highlighted' : ''}" 
             style="background: ${bgColor}; opacity: ${isHighlighted ? 1 : opacity}; ${isHighlighted ? 'box-shadow: 0 0 8px ' + bgColor + '80; border: 1px solid ' + bgColor : ''}"
             onclick="showTechniqueModal('${tech.id}')"
             title="${tech.id}: ${tech.name} (Severity: ${tech.severity_base})">
          <div class="text-xs font-mono leading-tight ${isHighlighted ? 'text-white font-bold' : 'text-white/80'}">${tech.id}</div>
          <div class="text-xs leading-tight truncate ${isHighlighted ? 'text-white/90' : 'text-white/60'}">${tech.name}</div>
          <div class="flex gap-0.5 mt-0.5">
            ${tech.d3fend_count > 0 ? `<span class="w-1.5 h-1.5 rounded-full bg-green-400" title="${tech.d3fend_count} D3FEND"></span>` : ''}
            ${tech.capec_count > 0 ? `<span class="w-1.5 h-1.5 rounded-full bg-orange-400" title="${tech.capec_count} CAPEC"></span>` : ''}
            ${tech.has_ai_threat ? `<span class="w-1.5 h-1.5 rounded-full bg-purple-400" title="AI Threat"></span>` : ''}
          </div>
        </div>
      `;
    });
  }

  html += `</div>`;
  
  // Stats bar
  html += `
    <div class="card mt-4">
      <div class="flex items-center justify-between text-xs text-slate-400">
        <span>${data.total_tactics} Tactics &bull; ${data.total_techniques} Techniques</span>
        ${activeMatrixOverlay ? `<span class="text-orange-400 font-semibold"><i class="fas fa-crosshairs mr-1"></i>${activeMatrixOverlay.size} techniques highlighted from analysis</span>` : ''}
        <span>Color: ${colorMode.charAt(0).toUpperCase() + colorMode.slice(1)}</span>
      </div>
    </div>
  `;

  document.getElementById('matrix-content').innerHTML = html;
}

function recolorMatrix() {
  if (matrixData) renderMatrix(matrixData);
}

async function showTechniqueModal(techId) {
  try {
    const res = await axios.get(API + '/api/frameworks/technique/' + techId);
    const m = res.data.mapping;
    
    const modal = document.createElement('div');
    modal.className = 'fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4';
    modal.onclick = (e) => { if (e.target === modal) modal.remove(); };
    
    modal.innerHTML = `
      <div class="card max-w-3xl w-full max-h-[85vh] overflow-y-auto" style="box-shadow: 0 0 40px rgba(0, 217, 255, 0.15);">
        <div class="flex items-center justify-between mb-4">
          <div>
            <h3 class="text-lg font-semibold text-cyan-400"><span class="font-mono">${m.technique.id}</span> - ${m.technique.name}</h3>
            <p class="text-xs text-slate-400 mt-1">${m.technique.description}</p>
          </div>
          <button onclick="this.closest('.fixed').remove()" class="text-slate-400 hover:text-white text-xl"><i class="fas fa-times"></i></button>
        </div>
        
        <!-- Technique Overview -->
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
          <div class="bg-slate-800 rounded-lg p-3 text-center">
            <div class="text-xs text-slate-400">Severity</div>
            <div class="text-xl font-bold mt-1" style="color: ${m.technique.severity_base >= 80 ? '#ef4444' : m.technique.severity_base >= 60 ? '#f97316' : m.technique.severity_base >= 40 ? '#eab308' : '#22c55e'}">${m.technique.severity_base}</div>
          </div>
          <div class="bg-slate-800 rounded-lg p-3 text-center">
            <div class="text-xs text-slate-400">Defense Coverage</div>
            <div class="text-xl font-bold mt-1" style="color: ${m.defensive_coverage >= 60 ? '#22c55e' : m.defensive_coverage >= 30 ? '#eab308' : '#ef4444'}">${m.defensive_coverage}%</div>
          </div>
          <div class="bg-slate-800 rounded-lg p-3 text-center">
            <div class="text-xs text-slate-400">Kill Chain Phase</div>
            <div class="text-sm font-semibold text-white mt-1">${m.kill_chain_phase?.name || 'N/A'}</div>
          </div>
          <div class="bg-slate-800 rounded-lg p-3 text-center">
            <div class="text-xs text-slate-400">NIST Function</div>
            <div class="text-sm font-semibold mt-1" style="color: ${m.nist_csf?.color || '#fff'}">${m.nist_csf?.name || 'N/A'}</div>
          </div>
        </div>

        <!-- Platforms & Data Sources -->
        <div class="mb-4">
          <div class="flex flex-wrap gap-2 mb-2">
            <span class="text-xs text-slate-400">Platforms:</span>
            ${m.technique.platforms.map(p => `<span class="badge badge-mcp text-xs">${p}</span>`).join('')}
          </div>
          ${m.technique.data_sources.length > 0 ? `
            <div class="flex flex-wrap gap-2">
              <span class="text-xs text-slate-400">Data Sources:</span>
              ${m.technique.data_sources.map(ds => `<span class="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">${ds}</span>`).join('')}
            </div>
          ` : ''}
        </div>

        <!-- Cross-Framework Mappings -->
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <!-- ATT&CK Tactic -->
          ${m.tactic ? `
            <div class="bg-red-900/10 border border-red-800/30 rounded-lg p-3">
              <h5 class="text-xs font-semibold text-red-400 mb-2"><i class="fas fa-crosshairs mr-1"></i>ATT&CK Tactic</h5>
              <div class="text-sm text-white font-medium">${m.tactic.name}</div>
              <div class="text-xs text-slate-400">${m.tactic.id} &bull; Order: ${m.tactic.order}</div>
            </div>
          ` : ''}

          <!-- Kill Chain Phase -->
          ${m.kill_chain_phase ? `
            <div class="bg-orange-900/10 border border-orange-800/30 rounded-lg p-3">
              <h5 class="text-xs font-semibold text-orange-400 mb-2"><i class="fas fa-link mr-1"></i>Cyber Kill Chain</h5>
              <div class="text-sm text-white font-medium">${m.kill_chain_phase.name}</div>
              <div class="text-xs text-slate-400 mt-1">${m.kill_chain_phase.defensive_actions.join(', ')}</div>
            </div>
          ` : ''}

          <!-- D3FEND Defenses -->
          <div class="bg-green-900/10 border border-green-800/30 rounded-lg p-3">
            <h5 class="text-xs font-semibold text-green-400 mb-2"><i class="fas fa-shield-halved mr-1"></i>D3FEND Countermeasures (${m.d3fend.length})</h5>
            ${m.d3fend.length > 0 ? `<div class="space-y-1">${m.d3fend.map(d => `
              <div class="flex items-center gap-2">
                <span class="kc-d3fend-pill">${d.id}</span>
                <span class="text-xs text-slate-300">${d.name}</span>
              </div>
            `).join('')}</div>` : '<div class="text-xs text-red-400"><i class="fas fa-exclamation-triangle mr-1"></i>No D3FEND countermeasures mapped - defensive gap!</div>'}
          </div>

          <!-- CAPEC Patterns -->
          <div class="bg-amber-900/10 border border-amber-800/30 rounded-lg p-3">
            <h5 class="text-xs font-semibold text-amber-400 mb-2"><i class="fas fa-spider mr-1"></i>CAPEC Attack Patterns (${m.capec.length})</h5>
            ${m.capec.length > 0 ? `<div class="space-y-1">${m.capec.map(c => `
              <div>
                <div class="flex items-center gap-2"><span class="badge badge-api text-xs">${c.id}</span><span class="text-xs text-white">${c.name}</span></div>
                ${c.mitigations ? `<div class="text-xs text-slate-500 ml-4 mt-0.5">${c.mitigations.slice(0, 3).join(', ')}</div>` : ''}
              </div>
            `).join('')}</div>` : '<div class="text-xs text-slate-500">No CAPEC patterns mapped</div>'}
          </div>

          <!-- ATLAS AI Threats -->
          ${m.ai_relevance ? `
            <div class="bg-purple-900/10 border border-purple-800/30 rounded-lg p-3 lg:col-span-2">
              <h5 class="text-xs font-semibold text-purple-400 mb-2"><i class="fas fa-brain mr-1"></i>ATLAS AI/ML Threats (${m.atlas.length})</h5>
              <div class="space-y-1">
                ${m.atlas.map(a => `
                  <div class="flex items-center gap-2">
                    <span class="kc-atlas-pill">${a.id}</span>
                    <span class="text-xs text-white">${a.name}</span>
                    <span class="text-xs text-slate-500">${a.description}</span>
                  </div>
                `).join('')}
              </div>
            </div>
          ` : ''}

          <!-- NIST CSF -->
          ${m.nist_csf ? `
            <div class="bg-blue-900/10 border border-blue-800/30 rounded-lg p-3">
              <h5 class="text-xs font-semibold text-blue-400 mb-2"><i class="fas fa-building-columns mr-1"></i>NIST CSF</h5>
              <div class="text-sm text-white font-medium">${m.nist_csf.name}</div>
              <div class="text-xs text-slate-400">${m.nist_csf.id}</div>
            </div>
          ` : ''}
        </div>
      </div>
    `;
    
    document.body.appendChild(modal);
  } catch (e) {
    console.error('Failed to load technique', e);
  }
}


// ═══════════════════════════════════════════════════════════════
// TECHNIQUE EXPLORER TAB - Search & Browse
// ═══════════════════════════════════════════════════════════════

function renderExplorerTab() {
  return `
    <div id="explorer-container">
      <div class="card mb-4">
        <div class="flex items-center justify-between mb-4">
          <h3 class="text-lg font-semibold"><i class="fas fa-search text-cyan-400 mr-2"></i>Technique Explorer</h3>
        </div>
        <div class="grid grid-cols-1 lg:grid-cols-4 gap-3">
          <div class="lg:col-span-2">
            <input type="text" id="explorer-search" placeholder="Search techniques by ID, name, or description..." 
                   class="w-full bg-slate-900 border border-slate-600 rounded-lg p-2.5 text-sm text-white"
                   oninput="debounceSearch()">
          </div>
          <div>
            <select id="explorer-tactic" onchange="searchTechniques()" class="w-full bg-slate-900 border border-slate-600 rounded-lg p-2.5 text-sm text-white">
              <option value="">All Tactics</option>
              <option value="reconnaissance">Reconnaissance</option>
              <option value="resource_development">Resource Development</option>
              <option value="initial_access">Initial Access</option>
              <option value="execution">Execution</option>
              <option value="persistence">Persistence</option>
              <option value="privilege_escalation">Privilege Escalation</option>
              <option value="defense_evasion">Defense Evasion</option>
              <option value="credential_access">Credential Access</option>
              <option value="discovery">Discovery</option>
              <option value="lateral_movement">Lateral Movement</option>
              <option value="collection">Collection</option>
              <option value="command_and_control">Command and Control</option>
              <option value="exfiltration">Exfiltration</option>
              <option value="impact">Impact</option>
            </select>
          </div>
          <div>
            <select id="explorer-severity" onchange="searchTechniques()" class="w-full bg-slate-900 border border-slate-600 rounded-lg p-2.5 text-sm text-white">
              <option value="0">All Severities</option>
              <option value="80">Critical (80+)</option>
              <option value="60">High (60+)</option>
              <option value="40">Medium (40+)</option>
            </select>
          </div>
        </div>
      </div>
      <div id="explorer-results">
        <div class="text-center text-slate-500 py-8">
          <i class="fas fa-search text-3xl text-slate-600 mb-3"></i>
          <p>Search for techniques or use the filters above</p>
          <p class="text-xs mt-1">Showing all techniques by default</p>
        </div>
      </div>
    </div>
  `;
  setTimeout(() => searchTechniques(), 100);
}

let searchTimeout;
function debounceSearch() {
  clearTimeout(searchTimeout);
  searchTimeout = setTimeout(searchTechniques, 300);
}

async function searchTechniques() {
  const q = document.getElementById('explorer-search')?.value || '';
  const tactic = document.getElementById('explorer-tactic')?.value || '';
  const minSev = document.getElementById('explorer-severity')?.value || '0';
  
  const resultsEl = document.getElementById('explorer-results');
  if (!resultsEl) return;

  try {
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (tactic) params.set('tactic', tactic);
    if (minSev !== '0') params.set('min_severity', minSev);
    params.set('limit', '50');

    const res = await axios.get(API + '/api/frameworks/search?' + params.toString());
    const data = res.data;

    if (data.results.length === 0) {
      resultsEl.innerHTML = '<div class="text-center text-slate-500 py-8">No techniques found matching your criteria</div>';
      return;
    }

    resultsEl.innerHTML = `
      <div class="text-xs text-slate-400 mb-3">${data.total} technique(s) found</div>
      <div class="space-y-2">
        ${data.results.map(t => `
          <div class="card py-3 px-4 cursor-pointer hover:border-cyan-500 transition" onclick="showTechniqueModal('${t.id}')">
            <div class="flex items-center justify-between">
              <div class="flex-1 min-w-0">
                <div class="flex items-center gap-3 mb-1">
                  <span class="font-mono text-sm text-cyan-400 font-semibold">${t.id}</span>
                  <span class="text-sm text-white font-medium">${t.name}</span>
                  <span class="badge badge-${t.severity_base >= 80 ? 'critical' : t.severity_base >= 60 ? 'high' : t.severity_base >= 40 ? 'medium' : 'low'} text-xs">${t.severity_base}</span>
                </div>
                <p class="text-xs text-slate-400 truncate">${t.description}</p>
                <div class="flex items-center gap-2 mt-2">
                  <span class="text-xs px-2 py-0.5 rounded bg-red-900/30 text-red-400 border border-red-800/30">${t.tactic.replace(/_/g, ' ')}</span>
                  ${t.kill_chain_phase ? `<span class="text-xs px-2 py-0.5 rounded bg-orange-900/30 text-orange-400 border border-orange-800/30">${t.kill_chain_phase}</span>` : ''}
                  ${t.nist_function ? `<span class="text-xs px-2 py-0.5 rounded bg-blue-900/30 text-blue-400 border border-blue-800/30">NIST: ${t.nist_function}</span>` : ''}
                  ${t.ai_relevance ? `<span class="text-xs px-2 py-0.5 rounded bg-purple-900/30 text-purple-400 border border-purple-800/30"><i class="fas fa-brain mr-1"></i>AI</span>` : ''}
                </div>
              </div>
              <div class="flex flex-col items-end gap-1 ml-4 flex-shrink-0">
                <div class="flex items-center gap-1">
                  <span class="w-2 h-2 rounded-full bg-green-400" title="D3FEND"></span>
                  <span class="text-xs text-slate-400">${t.d3fend.length}</span>
                </div>
                <div class="flex items-center gap-1">
                  <span class="w-2 h-2 rounded-full bg-orange-400" title="CAPEC"></span>
                  <span class="text-xs text-slate-400">${t.capec.length}</span>
                </div>
                <div class="flex items-center gap-1">
                  <span class="w-2 h-2 rounded-full bg-purple-400" title="ATLAS"></span>
                  <span class="text-xs text-slate-400">${t.atlas.length}</span>
                </div>
                <div class="text-xs text-slate-500">${t.defensive_coverage}% def</div>
              </div>
            </div>
          </div>
        `).join('')}
      </div>
    `;
  } catch (e) {
    resultsEl.innerHTML = `<div class="card bg-red-900/20 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}


// ─── Sources Tab ─────────────────────────────────────────────

// ═══════════════════════════════════════════════════════════════
// ATLAS MATRIX TAB - AI/ML Threat Landscape
// ═══════════════════════════════════════════════════════════════

function renderAtlasTab() {
  return `
    <div id="atlas-container">
      <div class="card mb-4">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-lg font-semibold"><i class="fas fa-brain text-purple-400 mr-2"></i>MITRE ATLAS Matrix</h3>
            <p class="text-xs text-slate-400 mt-1">Adversarial Threat Landscape for AI Systems &bull; OpenClaw Investigation Data</p>
          </div>
          <div class="flex gap-2">
            <button onclick="switchAtlasView('matrix')" id="atlas-view-matrix" class="atlas-view-btn atlas-view-active text-xs py-1.5 px-3 rounded-lg transition">Matrix</button>
            <button onclick="switchAtlasView('cases')" id="atlas-view-cases" class="atlas-view-btn text-xs py-1.5 px-3 rounded-lg transition">Case Studies</button>
            <button onclick="switchAtlasView('investigate')" id="atlas-view-investigate" class="atlas-view-btn text-xs py-1.5 px-3 rounded-lg transition">Investigate</button>
          </div>
        </div>
        <div class="flex items-center gap-3 text-xs text-slate-400">
          <span>Severity:</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#ef4444"></span>Critical (85+)</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#f97316"></span>High (70+)</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#eab308"></span>Medium (50+)</span>
          <span class="flex items-center gap-1"><span class="w-3 h-3 rounded" style="background:#22c55e"></span>Low</span>
          <span class="ml-3 text-purple-400">Source: MITRE ATLAS + OpenClaw Investigation PR-26-00176-1</span>
        </div>
      </div>
      <div id="atlas-content">
        <div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-purple-400 mr-2"></i>Loading ATLAS matrix...</div>
      </div>
    </div>
  `;
}

let currentAtlasView = 'matrix';

function switchAtlasView(view) {
  currentAtlasView = view;
  document.querySelectorAll('.atlas-view-btn').forEach(b => b.classList.remove('atlas-view-active'));
  const btn = document.getElementById('atlas-view-' + view);
  if (btn) btn.classList.add('atlas-view-active');
  
  if (view === 'matrix' && atlasMatrixData) renderAtlasMatrixView(atlasMatrixData);
  else if (view === 'cases') loadAtlasCaseStudies();
  else if (view === 'investigate') renderAtlasInvestigateView();
}

async function loadAtlasMatrix() {
  try {
    const res = await axios.get(API + '/api/atlas/matrix');
    atlasMatrixData = res.data;
    renderAtlasMatrixView(res.data);
  } catch (e) {
    document.getElementById('atlas-content').innerHTML = `<div class="card bg-red-900/20 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}

function renderAtlasMatrixView(data) {
  let html = `
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
      <div class="bg-slate-800/60 rounded-lg p-3 text-center border border-purple-800/30">
        <div class="text-2xl font-bold text-purple-400">${data.total_tactics}</div>
        <div class="text-xs text-slate-400">Tactics</div>
      </div>
      <div class="bg-slate-800/60 rounded-lg p-3 text-center border border-purple-800/30">
        <div class="text-2xl font-bold text-fuchsia-400">${data.total_techniques}</div>
        <div class="text-xs text-slate-400">Techniques</div>
      </div>
      <div class="bg-slate-800/60 rounded-lg p-3 text-center border border-green-800/30">
        <div class="text-2xl font-bold text-green-400">${data.total_mitigations}</div>
        <div class="text-xs text-slate-400">Mitigations</div>
      </div>
      <div class="bg-slate-800/60 rounded-lg p-3 text-center border border-orange-800/30">
        <div class="text-2xl font-bold text-orange-400">${data.total_case_studies}</div>
        <div class="text-xs text-slate-400">Case Studies</div>
      </div>
    </div>
  `;

  // Matrix grid
  html += `<div class="atlas-matrix-grid">`;
  data.matrix.forEach(row => {
    const tactic = row.tactic;
    html += `
      <div class="atlas-tactic-column">
        <div class="atlas-tactic-header" style="border-left: 3px solid ${tactic.color || '#9b59b6'}">
          <div class="text-xs font-bold text-white leading-tight">${tactic.name}</div>
          <div class="text-xs text-slate-500 mt-0.5">${tactic.id}</div>
          <div class="text-xs font-semibold mt-1" style="color: ${tactic.color || '#9b59b6'}">${row.technique_count} technique${row.technique_count !== 1 ? 's' : ''}</div>
        </div>
        <div class="atlas-technique-list">
          ${row.techniques.map(tech => {
            const sev = tech.severity_base;
            const bg = sev >= 85 ? '#ef4444' : sev >= 70 ? '#f97316' : sev >= 50 ? '#eab308' : '#22c55e';
            const opacity = 0.15 + (sev / 100) * 0.6;
            const isOpenClaw = parseInt(tech.id.replace('AML.T00','')) >= 55;
            return `
              <div class="atlas-tech-cell" style="background: ${bg}; opacity: ${opacity}"
                   onclick="showAtlasTechniqueModal('${tech.id}')"
                   title="${tech.id}: ${tech.name} (Severity: ${sev})">
                <div class="flex items-center gap-1">
                  <span class="text-xs font-mono text-white/90 leading-tight">${tech.id}</span>
                  ${isOpenClaw ? '<span class="atlas-openclaw-badge">OC</span>' : ''}
                </div>
                <div class="text-xs text-white/70 leading-tight truncate">${tech.name}</div>
                <div class="flex gap-0.5 mt-0.5">
                  ${tech.mitigations.length > 0 ? `<span class="w-1.5 h-1.5 rounded-full bg-green-400" title="${tech.mitigations.length} mitigations"></span>` : '<span class="w-1.5 h-1.5 rounded-full bg-red-400" title="No mitigations"></span>'}
                  ${tech.case_studies.length > 0 ? `<span class="w-1.5 h-1.5 rounded-full bg-orange-400" title="${tech.case_studies.length} case studies"></span>` : ''}
                  ${tech.attack_mapping_names.length > 0 ? `<span class="w-1.5 h-1.5 rounded-full bg-cyan-400" title="ATT&CK mapped"></span>` : ''}
                </div>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  });
  html += `</div>`;

  // Legend
  html += `
    <div class="card mt-4">
      <div class="flex items-center justify-between text-xs text-slate-400 flex-wrap gap-2">
        <span>${data.total_tactics} Tactics &bull; ${data.total_techniques} Techniques</span>
        <div class="flex items-center gap-3">
          <span class="flex items-center gap-1"><span class="atlas-openclaw-badge">OC</span> OpenClaw Investigation</span>
          <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-green-400"></span> Has mitigations</span>
          <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-orange-400"></span> Case study</span>
          <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-cyan-400"></span> ATT&CK mapped</span>
        </div>
      </div>
    </div>
  `;

  document.getElementById('atlas-content').innerHTML = html;
}

async function showAtlasTechniqueModal(techId) {
  try {
    const res = await axios.get(API + '/api/atlas/technique/' + techId);
    const d = res.data;
    const tech = d.technique;
    const sev = tech.severity_base;
    const sevColor = sev >= 85 ? '#ef4444' : sev >= 70 ? '#f97316' : sev >= 50 ? '#eab308' : '#22c55e';
    const sevLabel = sev >= 85 ? 'critical' : sev >= 70 ? 'high' : sev >= 50 ? 'medium' : 'low';

    const modal = document.createElement('div');
    modal.className = 'fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4';
    modal.onclick = (e) => { if (e.target === modal) modal.remove(); };

    modal.innerHTML = `
      <div class="card max-w-3xl w-full max-h-[85vh] overflow-y-auto" style="box-shadow: 0 0 40px rgba(155, 89, 182, 0.2);">
        <div class="flex items-center justify-between mb-4">
          <div>
            <h3 class="text-lg font-semibold text-purple-400"><span class="font-mono">${tech.id}</span> - ${tech.name}</h3>
            <div class="flex items-center gap-2 mt-1">
              <span class="badge badge-api text-xs">${tech.tactic}</span>
              <span class="badge badge-${sevLabel} text-xs">${sev} severity</span>
            </div>
          </div>
          <button onclick="this.closest('.fixed').remove()" class="text-slate-400 hover:text-white text-xl"><i class="fas fa-times"></i></button>
        </div>
        <p class="text-sm text-slate-300 mb-4">${tech.description}</p>

        <!-- ATT&CK Mappings -->
        ${d.attack_mappings.length > 0 ? `
          <div class="mb-4">
            <h5 class="text-xs font-semibold text-cyan-400 mb-2"><i class="fas fa-crosshairs mr-1"></i>ATT&CK Technique Mappings</h5>
            <div class="flex flex-wrap gap-2">
              ${d.attack_mappings.map(m => `
                <span class="kc-tech-pill cursor-pointer" onclick="this.closest('.fixed').remove(); switchTab('explorer'); setTimeout(() => { document.getElementById('explorer-search').value='${m.id}'; searchTechniques(); }, 200);">${m.id}: ${m.name}</span>
              `).join('')}
            </div>
          </div>
        ` : ''}

        <!-- Mitigations -->
        <div class="mb-4">
          <h5 class="text-xs font-semibold text-green-400 mb-2"><i class="fas fa-shield-halved mr-1"></i>Mitigations (${d.mitigations.length})</h5>
          ${d.mitigations.length > 0 ? `
            <div class="space-y-1">
              ${d.mitigations.map(m => `
                <div class="bg-green-900/10 border border-green-800/30 rounded-lg p-2">
                  <div class="flex items-center gap-2">
                    <span class="kc-d3fend-pill">${m.id}</span>
                    <span class="text-xs text-white font-medium">${m.name}</span>
                    <span class="badge badge-${m.effectiveness === 'high' ? 'healthy' : m.effectiveness === 'medium' ? 'degraded' : m.effectiveness === 'under_investigation' ? 'mcp' : 'unhealthy'} text-xs ml-auto">${m.effectiveness}</span>
                  </div>
                  <p class="text-xs text-slate-400 mt-1 ml-1">${m.description}</p>
                </div>
              `).join('')}
            </div>
          ` : '<div class="text-xs text-red-400"><i class="fas fa-exclamation-triangle mr-1"></i>Mitigation under investigation</div>'}
        </div>

        <!-- Case Studies -->
        ${d.case_studies.length > 0 ? `
          <div class="mb-4">
            <h5 class="text-xs font-semibold text-orange-400 mb-2"><i class="fas fa-file-lines mr-1"></i>Related Case Studies</h5>
            <div class="space-y-2">
              ${d.case_studies.map(cs => `
                <div class="bg-orange-900/10 border border-orange-800/30 rounded-lg p-3">
                  <div class="flex items-center gap-2 mb-1">
                    <span class="badge badge-api text-xs">${cs.id}</span>
                    <span class="text-xs text-slate-500">${cs.date}</span>
                    ${cs.cves.length > 0 ? cs.cves.map(cve => `<span class="badge badge-critical text-xs">${cve}</span>`).join('') : ''}
                  </div>
                  <div class="text-sm text-white font-medium mb-1">${cs.name}</div>
                  <p class="text-xs text-slate-400">${cs.summary}</p>
                </div>
              `).join('')}
            </div>
          </div>
        ` : ''}
      </div>
    `;
    document.body.appendChild(modal);
  } catch (e) {
    console.error('Failed to load ATLAS technique', e);
  }
}

async function loadAtlasCaseStudies() {
  const el = document.getElementById('atlas-content');
  el.innerHTML = '<div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-orange-400 mr-2"></i>Loading case studies...</div>';

  try {
    const res = await axios.get(API + '/api/atlas/case-studies');
    const cases = res.data.case_studies;

    let html = `<div class="space-y-4">`;
    cases.forEach(cs => {
      html += `
        <div class="card atlas-case-card">
          <div class="flex items-center justify-between mb-3">
            <div class="flex items-center gap-2">
              <span class="badge badge-api">${cs.id}</span>
              <span class="text-xs text-slate-500">${cs.date}</span>
              ${cs.cves.length > 0 ? cs.cves.map(cve => `<span class="badge badge-critical">${cve}</span>`).join('') : ''}
            </div>
            <span class="badge badge-high text-xs">${cs.techniques_used.length} techniques</span>
          </div>
          <h4 class="text-base font-semibold text-white mb-2">${cs.name}</h4>
          <p class="text-sm text-slate-300 mb-3">${cs.summary}</p>
          
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div>
              <h5 class="text-xs font-semibold text-purple-400 mb-2"><i class="fas fa-route mr-1"></i>Attack Flow</h5>
              <div class="space-y-1">
                ${cs.attack_flow.map((step, i) => `
                  <div class="flex items-start gap-2 text-xs">
                    <span class="atlas-flow-num">${i + 1}</span>
                    <span class="text-slate-300">${step}</span>
                  </div>
                `).join('')}
              </div>
            </div>
            <div>
              <h5 class="text-xs font-semibold text-cyan-400 mb-2"><i class="fas fa-puzzle-piece mr-1"></i>Techniques Used</h5>
              <div class="flex flex-wrap gap-1 mb-3">
                ${cs.techniques_used.map(tid => `<span class="kc-atlas-pill cursor-pointer" onclick="showAtlasTechniqueModal('${tid}')">${tid}</span>`).join('')}
              </div>
              <h5 class="text-xs font-semibold text-red-400 mb-1"><i class="fas fa-bolt mr-1"></i>Impact</h5>
              <p class="text-xs text-red-300">${cs.impact}</p>
              <h5 class="text-xs font-semibold text-green-400 mt-2 mb-1"><i class="fas fa-shield-halved mr-1"></i>Key Mitigations</h5>
              <div class="flex flex-wrap gap-1">
                ${cs.mitigations.map(m => `<span class="kc-d3fend-pill">${m}</span>`).join('')}
              </div>
            </div>
          </div>
        </div>
      `;
    });
    html += `</div>`;
    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = `<div class="card bg-red-900/20 p-4"><p class="text-red-400">${e.response?.data?.error || e.message}</p></div>`;
  }
}

function renderAtlasInvestigateView() {
  document.getElementById('atlas-content').innerHTML = `
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <div class="lg:col-span-1">
        <div class="card glow-purple">
          <h3 class="text-base font-semibold text-purple-400 mb-3"><i class="fas fa-brain mr-2"></i>ATLAS Investigation</h3>
          <textarea id="atlas-query" rows="3" class="w-full bg-slate-900 border border-slate-600 rounded-lg p-3 text-sm text-white resize-none" placeholder="Ask about AI/ML threats...&#10;&#10;Examples:&#10;- How can an attacker use prompt injection?&#10;- What is the OpenClaw attack chain?&#10;- CVE-2026-25253 analysis"></textarea>
          <button onclick="runAtlasInvestigation()" class="w-full mt-3 bg-purple-600 hover:bg-purple-500 text-white font-medium py-2 px-4 rounded-lg text-sm transition">
            <i class="fas fa-search mr-1"></i> Investigate
          </button>
        </div>
        <div class="card mt-3">
          <h4 class="text-xs font-semibold text-slate-300 mb-2">Quick Queries</h4>
          <div class="space-y-1.5">
            ${[
              'How can prompt injection compromise an AI agent?',
              'What is the OpenClaw attack chain?',
              'CVE-2026-25253 analysis',
              'How to defend against AI supply chain attacks?',
              'What are the risks of AI agent tool abuse?',
              'How does context poisoning enable persistent C2?',
            ].map(q => `
              <button onclick="document.getElementById('atlas-query').value='${q}'; runAtlasInvestigation();" class="block w-full text-left text-xs bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg p-2 text-slate-300 transition truncate">${q}</button>
            `).join('')}
          </div>
        </div>
      </div>
      <div class="lg:col-span-2">
        <div id="atlas-results" class="card min-h-[400px]">
          <div class="flex items-center justify-center h-64 text-slate-500">
            <div class="text-center">
              <i class="fas fa-brain text-4xl mb-3 text-slate-600"></i>
              <p>Ask a question about AI/ML security threats</p>
              <p class="text-xs mt-2 max-w-lg mx-auto">Queries are matched against ATLAS techniques, OpenClaw case studies, and mitigations</p>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;
}

async function runAtlasInvestigation() {
  const query = document.getElementById('atlas-query').value.trim();
  if (!query) return;
  const el = document.getElementById('atlas-results');
  el.innerHTML = '<div class="flex items-center justify-center h-64"><i class="fas fa-spinner fa-spin text-3xl text-purple-400 mb-3"></i><p class="text-slate-400 ml-3">Investigating ATLAS threat landscape...</p></div>';

  try {
    const res = await axios.post(API + '/api/atlas/investigate', { query });
    const d = res.data;
    const sev = d.severity_assessment;

    let html = `
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-base font-semibold text-purple-400"><i class="fas fa-brain mr-2"></i>Investigation Results</h3>
        <span class="badge badge-${sev.level}">${sev.level.toUpperCase()} &bull; ${sev.score}/100</span>
      </div>
      <div class="bg-purple-900/10 border border-purple-800/30 rounded-lg p-3 mb-4">
        <p class="text-sm text-slate-200">${d.summary}</p>
      </div>
    `;

    // Severity factors
    if (sev.factors.length > 0) {
      html += `<div class="flex flex-wrap gap-1 mb-4">${sev.factors.map(f => `<span class="badge badge-api text-xs">${f}</span>`).join('')}</div>`;
    }

    // Attack chain phases
    if (d.attack_chain.length > 0) {
      html += `
        <div class="mb-4">
          <h4 class="text-xs font-semibold text-fuchsia-400 mb-2"><i class="fas fa-route mr-1"></i>Attack Chain (${d.attack_chain.length} phases)</h4>
          <div class="atlas-chain-flow">
            ${d.attack_chain.map((phase, i) => `
              <span class="atlas-chain-phase">${phase}</span>
              ${i < d.attack_chain.length - 1 ? '<i class="fas fa-chevron-right text-slate-600 text-xs"></i>' : ''}
            `).join('')}
          </div>
        </div>
      `;
    }

    // Matched techniques
    if (d.matched_techniques.length > 0) {
      html += `
        <div class="mb-4">
          <h4 class="text-xs font-semibold text-purple-400 mb-2"><i class="fas fa-crosshairs mr-1"></i>Matched Techniques (${d.matched_techniques.length})</h4>
          <div class="space-y-1">
            ${d.matched_techniques.map(t => {
              const sevColor = t.severity_base >= 85 ? 'critical' : t.severity_base >= 70 ? 'high' : t.severity_base >= 50 ? 'medium' : 'low';
              return `
                <div class="flex items-center gap-2 bg-slate-800/60 rounded-lg p-2 cursor-pointer hover:bg-slate-800 transition" onclick="showAtlasTechniqueModal('${t.id}')">
                  <span class="kc-atlas-pill">${t.id}</span>
                  <span class="text-xs text-white font-medium flex-1">${t.name}</span>
                  <span class="text-xs text-slate-500">${t.tactic}</span>
                  <span class="badge badge-${sevColor} text-xs">${t.severity_base}</span>
                </div>
              `;
            }).join('')}
          </div>
        </div>
      `;
    }

    // Mitigations
    if (d.mitigations.length > 0) {
      html += `
        <div class="mb-4">
          <h4 class="text-xs font-semibold text-green-400 mb-2"><i class="fas fa-shield-halved mr-1"></i>Recommended Mitigations (${d.mitigations.length})</h4>
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-2">
            ${d.mitigations.map(m => `
              <div class="bg-green-900/10 border border-green-800/30 rounded-lg p-2">
                <div class="flex items-center gap-2">
                  <span class="kc-d3fend-pill">${m.id}</span>
                  <span class="text-xs text-white font-medium">${m.name}</span>
                  <span class="badge badge-${m.effectiveness === 'high' ? 'healthy' : 'degraded'} text-xs ml-auto">${m.effectiveness}</span>
                </div>
                <p class="text-xs text-slate-400 mt-1">${m.description}</p>
              </div>
            `).join('')}
          </div>
        </div>
      `;
    }

    // Case studies
    if (d.matched_case_studies.length > 0) {
      html += `
        <div>
          <h4 class="text-xs font-semibold text-orange-400 mb-2"><i class="fas fa-file-lines mr-1"></i>Related Case Studies (${d.matched_case_studies.length})</h4>
          <div class="space-y-2">
            ${d.matched_case_studies.map(cs => `
              <div class="bg-orange-900/10 border border-orange-800/30 rounded-lg p-3">
                <div class="flex items-center gap-2 mb-1">
                  <span class="badge badge-api text-xs">${cs.id}</span>
                  <span class="text-xs text-slate-500">${cs.date}</span>
                  ${cs.cves.map(c => `<span class="badge badge-critical text-xs">${c}</span>`).join('')}
                </div>
                <div class="text-sm text-white font-medium">${cs.name}</div>
                <p class="text-xs text-slate-400 mt-1">${cs.summary}</p>
              </div>
            `).join('')}
          </div>
        </div>
      `;
    }

    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = `<div class="bg-red-900/20 border border-red-800 rounded-lg p-4"><h4 class="text-red-400 font-semibold"><i class="fas fa-exclamation-triangle mr-2"></i>Error</h4><p class="text-sm text-red-300 mt-2">${e.response?.data?.error || e.message}</p></div>`;
  }
}

// ─── Sources Tab (continued) ─────────────────────────────────
function renderSourcesTab() {
  return `<div id="sources-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading sources...</div></div>`;
}

async function loadSources() {
  try {
    const res = await axios.get(API + '/api/tools/mcp_discover');
    if (currentTab === 'sources') {
      document.getElementById('sources-content').innerHTML = `
        <div class="mb-4"><h3 class="text-lg font-semibold"><i class="fas fa-plug text-cyan-400 mr-2"></i>${res.data.total_sources} Registered Sources</h3></div>
        <div class="source-grid">${res.data.sources.map(s => `
          <div class="card ${s.health.status === 'healthy' ? 'glow-green' : s.health.status === 'degraded' ? 'glow-purple' : 'glow-red'}">
            <div class="flex items-center justify-between mb-3"><h4 class="font-semibold text-white">${s.source_name}</h4><span class="badge badge-${s.health.status}">${s.health.status}</span></div>
            <div class="flex gap-2 mb-3"><span class="badge badge-${s.connector_type === 'mcp' ? 'mcp' : 'api'}">${s.connector_type}</span></div>
            <div class="text-xs text-slate-400 space-y-1">
              <div><strong>Entity Types:</strong> ${s.capabilities.entity_types.join(', ')}</div>
              <div><strong>Operations:</strong> ${s.capabilities.operations.length}</div>
              <div><strong>Latency:</strong> p50=${s.health.latency_p50_ms}ms</div>
            </div>
          </div>
        `).join('')}</div>
      `;
    }
  } catch (e) { console.error('Failed to load sources', e); }
}

// ─── Tools Tab ───────────────────────────────────────────────
function renderToolsTab() {
  loadTools(); return `<div id="tools-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading...</div></div>`;
}
async function loadTools() {
  try {
    const res = await axios.get(API + '/api/tools');
    document.getElementById('tools-content').innerHTML = `
      <h3 class="text-lg font-semibold mb-4"><i class="fas fa-wrench text-cyan-400 mr-2"></i>MCP Tool Interfaces</h3>
      <div class="space-y-4">${res.data.tools.map(t => `<div class="card"><h4 class="font-semibold text-cyan-400 text-lg mb-2">${t.name}</h4><p class="text-sm text-slate-300 mb-3">${t.description}</p><details><summary class="text-xs text-slate-400 cursor-pointer hover:text-white">View JSON Schema</summary><pre class="mt-2"><code>${JSON.stringify(t.inputSchema, null, 2)}</code></pre></details></div>`).join('')}</div>`;
  } catch (e) { console.error(e); }
}

// ─── Architecture Tab ────────────────────────────────────────
function renderArchitectureTab() {
  return `<div class="space-y-6">
    <div class="card">
      <h3 class="text-lg font-semibold text-cyan-400 mb-4"><i class="fas fa-sitemap mr-2"></i>System Architecture</h3>
      <pre class="text-xs leading-relaxed"><code>
+-------------------------------------------------------------------------+
|                    ENTERPRISE INTERNAL HUNTING MCP                       |
|                    (Reasoning & Orchestration Layer)                     |
+-------------------------------------------------------------------------+
|                                                                         |
|  +-------------------------------------------------------------------+  |
|  |                       MCP TOOL INTERFACE                           |  |
|  |  hunt_plan | hunt_execute | hunt_explain | mcp_discover            |  |
|  |  source_select | entity_context | killchain_analyze                |  |
|  +-------------------------------------------------------------------+  |
|                               |                                         |
|  +----------------+  +------------------+  +-------------------------+  |
|  | INVESTIGATION  |  |   KILL CHAIN     |  |   EXPLANATION ENGINE    |  |
|  |   PLANNER      |  |     ENGINE       |  |                         |  |
|  | Intent parse   |  | ATT&CK overlay   |  | Reasoning steps         |  |
|  | Entity extract |  | D3FEND gaps      |  | Evidence provenance     |  |
|  | Type classify  |  | ATLAS AI surface |  | Data gap analysis       |  |
|  | Source select  |  | CAPEC patterns   |  | Kill chain narrative    |  |
|  +----------------+  | NIST CSF mapping |  +-------------------------+  |
|                       +------------------+                               |
|                               |                                         |
|  +----------------+  +------------------+  +-------------------------+  |
|  | CORRELATION    |  |  RISK ENGINE     |  |  FRAMEWORK REGISTRY     |  |
|  |   ENGINE       |  | Signal fusion    |  | MITRE ATT&CK  (45 tech)|  |
|  | Deduplication  |  | Kill chain amp   |  | MITRE ATLAS   (16 tech)|  |
|  | Cross-source   |  | MITRE mapping    |  | MITRE D3FEND  (32 def) |  |
|  | Temporal chain |  | Blast radius     |  | Cyber Kill Chain (7 ph)|  |
|  | Anomaly detect |  | Confidence       |  | CAPEC          (25 pat)|  |
|  +----------------+  +------------------+  | NIST CSF       (5 func)|  |
|                                             +-------------------------+  |
|                               |                                         |
|  +-------------------------------------------------------------------+  |
|  |                    CONNECTOR LAYER                                 |  |
|  |  Falcon MCP | Okta MCP | KQL MCP | Databricks | REST APIs        |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+

Data Flow:
  NL Query -> Intent Parse -> Plan -> Parallel Exec -> Correlate
  -> Risk Score -> Kill Chain Analysis -> Explain -> Report</code></pre>
    </div>
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div class="card">
        <h4 class="text-sm font-semibold text-cyan-400 mb-3"><i class="fas fa-layer-group mr-1"></i>Framework Stack</h4>
        <div class="space-y-2">
          ${[
            { name: 'MITRE ATT&CK v15.1', desc: 'Enterprise adversary tactics & techniques', color: '#e74c3c', icon: 'fa-crosshairs' },
            { name: 'MITRE ATLAS v4.5', desc: 'AI/ML adversarial threat landscape', color: '#9b59b6', icon: 'fa-brain' },
            { name: 'MITRE D3FEND v1.0', desc: 'Defensive countermeasure knowledge graph', color: '#27ae60', icon: 'fa-shield-halved' },
            { name: 'Cyber Kill Chain', desc: 'Lockheed Martin 7-phase intrusion model', color: '#f39c12', icon: 'fa-link' },
            { name: 'CAPEC v3.9', desc: 'Common Attack Pattern Enumeration', color: '#e67e22', icon: 'fa-spider' },
            { name: 'NIST CSF v2.0', desc: 'Cybersecurity Framework (5 functions)', color: '#3498db', icon: 'fa-building-columns' },
          ].map(f => `
            <div class="flex items-center gap-3 bg-slate-800/60 rounded-lg p-2">
              <i class="fas ${f.icon}" style="color: ${f.color}; width: 16px; text-align: center;"></i>
              <div>
                <div class="text-xs font-semibold text-white">${f.name}</div>
                <div class="text-xs text-slate-400">${f.desc}</div>
              </div>
            </div>
          `).join('')}
        </div>
      </div>
      <div class="card">
        <h4 class="text-sm font-semibold text-cyan-400 mb-3"><i class="fas fa-check-circle mr-1"></i>Design Principles</h4>
        <div class="space-y-2 text-xs text-slate-300">
          <div class="flex items-start gap-2"><i class="fas fa-eye text-green-400 mt-0.5"></i><div><strong>Read-Only</strong>: All operations are non-mutating queries</div></div>
          <div class="flex items-start gap-2"><i class="fas fa-scale-balanced text-blue-400 mt-0.5"></i><div><strong>Explainable</strong>: Every result shows reasoning, evidence chain, and data provenance</div></div>
          <div class="flex items-start gap-2"><i class="fas fa-shield-halved text-purple-400 mt-0.5"></i><div><strong>Multi-Framework</strong>: 6 security frameworks with cross-mapping</div></div>
          <div class="flex items-start gap-2"><i class="fas fa-scroll text-orange-400 mt-0.5"></i><div><strong>Audited</strong>: Every tool invocation is logged with immutable audit trail</div></div>
          <div class="flex items-start gap-2"><i class="fas fa-network-wired text-cyan-400 mt-0.5"></i><div><strong>Multi-Source</strong>: 5+ connectors with health monitoring and failover</div></div>
          <div class="flex items-start gap-2"><i class="fas fa-brain text-fuchsia-400 mt-0.5"></i><div><strong>AI-Aware</strong>: ATLAS integration for ML/AI threat surface analysis</div></div>
        </div>
      </div>
    </div>
  </div>`;
}

// ─── Audit Tab ───────────────────────────────────────────────
function renderAuditTab() {
  loadAudit(); return `<div id="audit-content"><div class="flex items-center justify-center h-32"><i class="fas fa-spinner fa-spin text-cyan-400 mr-2"></i>Loading...</div></div>`;
}
async function loadAudit() {
  try {
    const res = await axios.get(API + '/api/audit?limit=20');
    document.getElementById('audit-content').innerHTML = `
      <div class="flex items-center justify-between mb-4"><h3 class="text-lg font-semibold"><i class="fas fa-scroll text-cyan-400 mr-2"></i>Audit Trail</h3><span class="text-xs text-slate-400">Total: ${res.data.stats.total}</span></div>
      ${res.data.entries.length === 0 ? '<p class="text-slate-500 text-sm">No audit entries yet. Run a hunt to generate audit events.</p>' : `<div class="space-y-2">${res.data.entries.reverse().map(e => `<div class="card py-2 px-3"><div class="flex items-center justify-between"><div class="flex items-center gap-3"><span class="badge badge-mcp text-xs">${e.event_type}</span><span class="text-sm text-white">${e.action.tool_name} / ${e.action.operation}</span></div><div class="flex items-center gap-3"><span class="badge badge-${e.result.status === 'success' ? 'healthy' : 'unhealthy'} text-xs">${e.result.status}</span><span class="text-xs text-slate-500">${new Date(e.timestamp).toLocaleTimeString()}</span></div></div></div>`).join('')}</div>`}`;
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
      <span class="text-xs text-slate-500">${d.sources_registered} sources</span>
    `;
  } catch (e) { console.error(e); }
}
