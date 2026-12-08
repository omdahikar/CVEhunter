/**
 * CVEHunterAI — Live Web Client & Gemini AI Security Co-Pilot
 */

let currentFindings = [];
let activeFilter = 'ALL';
let chosenFiles = [];
let lastTargetName = 'code-snippet';
let lastScannedCode = '';
let lastScannedLang = 'python';
let lastAiContext = '';
let lastAiFindings = [];
let currentFileBreakdown = null;

// ── RUNTIME HELPERS & TOAST NOTIFICATIONS ──────────────────────────────────
function isBackendAvailable() {
  const host = (window.location && window.location.hostname) || '';
  return !host.endsWith('.web.app') && !host.endsWith('.firebaseapp.com') && window.location.protocol !== 'file:';
}

function showToast(msg, type = 'info') {
  let container = document.getElementById('cyberToastContainer');
  if (!container) {
    container = document.createElement('div');
    container.id = 'cyberToastContainer';
    container.className = 'cyber-toast-container';
    document.body.appendChild(container);
  }
  const iconMap = {
    success: 'fa-circle-check',
    error: 'fa-circle-exclamation',
    info: 'fa-circle-info',
  };
  const toast = document.createElement('div');
  toast.className = `cyber-toast ${type}`;
  toast.innerHTML = `<i class="fa-solid ${iconMap[type] || iconMap.info}"></i><span>${escapeHtml(msg)}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 0.25s ease';
    setTimeout(() => toast.remove(), 260);
  }, 3600);
}

// ── API KEY & SYNTHESIS CONFIGURATION ──────────────────────────────────────
function getGeminiKey() {
  return (localStorage.getItem("cvehunter_gemini_key") || '').trim();
}

function getOpenRouterKey() {
  return (localStorage.getItem("cvehunter_openrouter_key") || '').trim();
}

function updateAiBadgeStatus() {
  const badge = document.getElementById('aiModelStatusBadge');
  if (!badge) return;
  if (getGeminiKey()) {
    badge.textContent = 'Custom Gemini Key';
  } else if (getOpenRouterKey()) {
    badge.textContent = 'Custom OpenRouter Key';
  } else {
    badge.textContent = 'Built-in AI Synthesis';
  }
}

function openKeyModal() {
  const gemInput = document.getElementById('customApiKeyInput');
  const orInput = document.getElementById('customOpenRouterKeyInput');
  if (gemInput) gemInput.value = getGeminiKey();
  if (orInput) orInput.value = getOpenRouterKey();
  document.getElementById('aiKeyModal').style.display = 'flex';
}

function closeKeyModal() {
  document.getElementById('aiKeyModal').style.display = 'none';
}

function saveCustomKey() {
  const gemVal = (document.getElementById('customApiKeyInput')?.value || '').trim();
  const orVal = (document.getElementById('customOpenRouterKeyInput')?.value || '').trim();
  if (gemVal) localStorage.setItem("cvehunter_gemini_key", gemVal);
  else localStorage.removeItem("cvehunter_gemini_key");

  if (orVal) localStorage.setItem("cvehunter_openrouter_key", orVal);
  else localStorage.removeItem("cvehunter_openrouter_key");

  updateAiBadgeStatus();
  closeKeyModal();
  showToast("AI security settings saved successfully!", "success");
}

function resetDefaultKey() {
  localStorage.removeItem("cvehunter_gemini_key");
  localStorage.removeItem("cvehunter_openrouter_key");
  const gemInput = document.getElementById('customApiKeyInput');
  const orInput = document.getElementById('customOpenRouterKeyInput');
  if (gemInput) gemInput.value = '';
  if (orInput) orInput.value = '';
  updateAiBadgeStatus();
  showToast("Switched to Built-in Local Security Synthesis Engine.", "info");
}

// ── HYBRID CLOUD LLM / BACKEND / LOCAL SYNTHESIS DISPATCHER ────────────────
async function callGeminiAi(promptText, maxTokens = 3200, backendPayload = null) {
  let cloudWarning = null;

  // 1. Try local FastAPI backend AI engine when running locally
  if (isBackendAvailable() && backendPayload) {
    try {
      const resp = await fetch('/api/ai/deep-analysis', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(backendPayload)
      });
      if (resp.ok) {
        const data = await resp.json();
        if (data && data.success && data.analysis) {
          return { text: data.analysis, source: data.model || 'Backend AI Security Engine' };
        }
      }
    } catch (e) {}
  }

  // 2. Try user-configured Google Gemini API key
  const apiKey = getGeminiKey();
  if (apiKey) {
    const models = ['gemini-2.5-flash', 'gemini-2.0-flash'];
    for (const modelName of models) {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${encodeURIComponent(apiKey)}`;
      try {
        const resp = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contents: [{ parts: [{ text: promptText }] }],
            generationConfig: { temperature: 0.2, maxOutputTokens: maxTokens }
          })
        });
        if (!resp.ok) {
          const err = await resp.json().catch(() => ({}));
          cloudWarning = err.error?.message || `Gemini HTTP ${resp.status}`;
          continue;
        }
        const data = await resp.json();
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
        if (text) return { text, source: `Google ${modelName}` };
      } catch (e) {
        cloudWarning = e.message;
      }
    }
  }

  // 3. Try user-configured OpenRouter API key
  const orKey = getOpenRouterKey();
  if (orKey) {
    try {
      const resp = await fetch('https://openrouter.ai/api/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${orKey}`
        },
        body: JSON.stringify({
          model: 'google/gemini-2.0-flash-exp:free',
          messages: [{ role: 'user', content: promptText }],
          max_tokens: maxTokens,
          temperature: 0.2
        })
      });
      if (resp.ok) {
        const data = await resp.json();
        const text = data.choices?.[0]?.message?.content;
        if (text) return { text, source: 'OpenRouter Cloud LLM' };
      } else {
        const err = await resp.json().catch(() => ({}));
        cloudWarning = err.error?.message || `OpenRouter HTTP ${resp.status}`;
      }
    } catch (e) {
      cloudWarning = e.message;
    }
  }

  // Return null with optional warning so callers seamlessly synthesize locally
  return { text: null, warning: cloudWarning };
}

// ── INITIALIZATION ──────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  setupDropzone();
  loadSample('python_pickle');
  renderScanHistory();
  updateAiBadgeStatus();
});

// Tab navigation
function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));

  const btn = Array.from(document.querySelectorAll('.tab-btn')).find(b => b.getAttribute('onclick')?.includes(`'${tabName}'`));
  if (btn) btn.classList.add('active');

  const target = document.getElementById(`tab-${tabName}`);
  if (target) target.classList.add('active');
  if (tabName === 'history') renderScanHistory();

  const resultsSec = document.getElementById('resultsSection');
  if (resultsSec) {
    if (['ai', 'cve', 'history'].includes(tabName)) {
      resultsSec.style.display = 'none';
    } else if (currentFindings && currentFindings.length > 0 && lastScannedLang !== 'idle') {
      // Keep results visible across scanner tabs only when user hasn't switched to non-scanner utility views
    }
  }
}

// Sample Loaders
function loadSample(key) {
  const code = SAMPLES[key];
  if (!code) return;
  document.getElementById('codeInput').value = code;

  const select = document.getElementById('codeLangSelect');
  if (key.startsWith('python')) select.value = 'python';
  else if (key.startsWith('js')) select.value = 'js';
  else if (key.startsWith('php')) select.value = 'php';
  else if (key.startsWith('solidity')) select.value = 'solidity';
  else if (key.startsWith('java')) select.value = 'java';
  else if (key.startsWith('c_')) select.value = 'c_cpp';
  else if (key.startsWith('rust')) select.value = 'rust';
  else if (key.startsWith('csharp')) select.value = 'csharp';
  else if (key.startsWith('iac')) select.value = 'dockerfile';
  else if (key.startsWith('deps')) select.value = 'deps';
}

function loadHttpSample(key) {
  const req = HTTP_SAMPLES[key];
  if (req) document.getElementById('httpInput').value = req;
}

function loadDepsSample(kind) {
  const el = document.getElementById('depsInput');
  if (!el) return;
  if (kind === 'npm') {
    el.value = SAMPLES.deps_manifest;
  } else if (kind === 'pypi') {
    el.value = `torch==2.5.1\ndjango==5.0.2\npyyaml==5.3.1\nrequests==2.31.0\npillow==10.2.0`;
  } else if (kind === 'maven') {
    el.value = `<dependencies>\n  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.14.1</version>\n  </dependency>\n  <dependency>\n    <groupId>org.springframework</groupId>\n    <artifactId>spring-webmvc</artifactId>\n    <version>5.3.16</version>\n  </dependency>\n</dependencies>`;
  }
}

function clearCode() {
  document.getElementById('codeInput').value = '';
}

// Dropzone
function setupDropzone() {
  const dz = document.getElementById('dropzone');
  if (!dz) return;
  ['dragenter', 'dragover'].forEach(name => {
    dz.addEventListener(name, (e) => { e.preventDefault(); dz.classList.add('drag-over'); });
  });
  ['dragleave', 'drop'].forEach(name => {
    dz.addEventListener(name, (e) => { e.preventDefault(); dz.classList.remove('drag-over'); });
  });
  dz.addEventListener('drop', (e) => {
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileChosen(e.dataTransfer.files);
    }
  });
}

function handleFileChosen(files) {
  if (!files || files.length === 0) return;
  chosenFiles = Array.from(files);
  const label = chosenFiles.map(f => `${f.name} (${(f.size / 1024).toFixed(1)} KB)`).join(', ');
  document.getElementById('chosenFileName').textContent = `Selected (${chosenFiles.length}): ${label}`;
}

function summarizeFindings(findings) {
  return {
    total: findings.length,
    errors: findings.filter(f => f.severity === 'ERROR').length,
    warnings: findings.filter(f => f.severity === 'WARNING').length,
    infos: findings.filter(f => f.severity !== 'ERROR' && f.severity !== 'WARNING').length,
  };
}

// ── SCAN DISPATCHERS ───────────────────────────────────────────────────────
async function runCodeScan() {
  const code = document.getElementById('codeInput').value.trim();
  const lang = document.getElementById('codeLangSelect').value;
  const runAi = document.getElementById('codeAiToggle').checked;

  if (!code) {
    showToast("Please paste or write some code to scan!", "error");
    return;
  }

  currentFileBreakdown = null;
  lastScannedCode = code;
  lastScannedLang = lang;
  lastTargetName = `code-snippet.${lang === 'auto' ? 'txt' : lang}`;
  showLoading("Scanning code across 25+ language SAST rules, taint dataflow & CVE database...");

  let findings = [];
  let scannedViaBackend = false;
  if (isBackendAvailable()) {
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, lang, run_ai: false }),
      });
      if (res.ok) {
        const data = await res.json();
        findings = data.findings || [];
        scannedViaBackend = true;
      }
    } catch (e) {}
  }
  if (!scannedViaBackend) {
    findings = runClientSAST(code, lang);
  }

  currentFindings = findings;
  renderResults(findings, summarizeFindings(findings), null);
  saveScanToHistory(lastTargetName, lang, findings);
  hideLoading();

  if (runAi) {
    triggerFullAiReport(true);
  }
}

async function runHttpScan() {
  const request = document.getElementById('httpInput').value.trim();
  if (!request) {
    showToast("Please enter a raw HTTP request to inspect!", "error");
    return;
  }

  currentFileBreakdown = null;
  lastTargetName = 'request.http';
  showLoading("Inspecting HTTP headers, JWTs, smuggling & injection vectors...");

  let findings = [];
  let scannedViaBackend = false;
  if (isBackendAvailable()) {
    try {
      const res = await fetch('/api/scan/http', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ request, run_ai: false }),
      });
      if (res.ok) {
        const data = await res.json();
        findings = data.findings || [];
        scannedViaBackend = true;
      }
    } catch (e) {}
  }
  if (!scannedViaBackend) {
    findings = runClientHttpSAST(request);
  }

  currentFindings = findings;
  renderResults(findings, summarizeFindings(findings), null);
  saveScanToHistory('HTTP Request Inspection', 'http', findings);
  hideLoading();

  if (document.getElementById('httpAiToggle').checked) {
    triggerHttpAiReport(request);
  }
}

async function runDepsScan() {
  const manifest = document.getElementById('depsInput').value.trim();
  if (!manifest) {
    showToast("Please paste a dependency manifest (package.json, requirements.txt, pom.xml, go.mod)!", "error");
    return;
  }

  currentFileBreakdown = null;
  lastTargetName = 'dependencies-sca';
  lastScannedCode = manifest;
  lastScannedLang = 'deps';
  showLoading("Auditing dependencies against built-in CVEs & live OSV.dev advisories...");

  const { findings: localFindings, extractedPackages } = runClientDependencyScan(manifest);
  let combined = [...localFindings];

  const useLiveOsv = document.getElementById('depsOsvLiveToggle')?.checked;
  if (useLiveOsv && extractedPackages.length > 0) {
    const osvFindings = await queryOsvDevLive(extractedPackages);
    const seenIds = new Set(combined.map(f => f.type));
    osvFindings.forEach(of => {
      if (!seenIds.has(of.type)) combined.push(of);
    });
  }

  currentFindings = combined;
  renderResults(combined, summarizeFindings(combined), null);
  saveScanToHistory('Dependency SCA Audit', 'deps', combined);
  hideLoading();
}

async function runFileUploadScan() {
  if (!chosenFiles || chosenFiles.length === 0) {
    showToast("Please select or drop file(s) or a .zip archive first!", "error");
    return;
  }

  showLoading(`Scanning ${chosenFiles.length} uploaded file(s) / archive...`);
  const allFindings = [];
  const breakdown = {};
  let firstCode = '';
  let firstLang = 'auto';

  const scanOneText = (fileName, text) => {
    const lang = detectLanguageFromFilename(fileName);
    if (!firstCode) {
      firstCode = text.slice(0, 4000);
      firstLang = lang;
    }
    const fList = fileName.toLowerCase().endsWith('.http') || fileName.toLowerCase().endsWith('.req')
      ? runClientHttpSAST(text)
      : runClientSAST(text, lang);

    if (fList.length > 0) {
      breakdown[fileName] = fList.map(item => ({ ...item, path: fileName }));
      allFindings.push(...breakdown[fileName]);
    } else {
      breakdown[fileName] = [];
    }
  };

  for (const file of chosenFiles) {
    if (file.name.toLowerCase().endsWith('.zip')) {
      // Try FastAPI upload first if single zip and local server active
      let usedBackend = false;
      if (isBackendAvailable()) {
        try {
          const fd = new FormData();
          fd.append('file', file);
          const res = await fetch('/api/scan/upload', { method: 'POST', body: fd });
          if (res.ok) {
            const data = await res.json();
            if (data.findings_by_file) {
              Object.entries(data.findings_by_file).forEach(([p, fl]) => {
                breakdown[p] = fl.map(x => ({ ...x, path: p }));
                allFindings.push(...breakdown[p]);
              });
              usedBackend = true;
            }
          }
        } catch (e) {}
      }

      if (!usedBackend && typeof JSZip !== 'undefined') {
        try {
          const buf = await file.arrayBuffer();
          const zip = await JSZip.loadAsync(buf);
          const entries = Object.values(zip.files).filter(entry => !entry.dir);
          for (const entry of entries.slice(0, 120)) {
            const lower = entry.name.toLowerCase();
            if (lower.includes('node_modules/') || lower.includes('.git/') || lower.includes('__pycache__/') ||
                /\.(png|jpg|jpeg|gif|ico|woff|woff2|pdf|exe|dll|so|bin)$/i.test(lower)) continue;
            const text = await entry.async('string');
            if (text && text.trim()) scanOneText(entry.name, text);
          }
        } catch (err) {
          showToast(`Could not extract ZIP archive: ${err.message}`, "error");
        }
      }
    } else {
      const text = await file.text();
      scanOneText(file.name, text);
    }
  }

  currentFileBreakdown = breakdown;
  lastTargetName = chosenFiles.length === 1 ? chosenFiles[0].name : `${chosenFiles.length}-files-project`;
  lastScannedCode = firstCode;
  lastScannedLang = firstLang;
  currentFindings = allFindings;

  renderResults(allFindings, summarizeFindings(allFindings), null);
  saveScanToHistory(lastTargetName, 'project', allFindings);
  hideLoading();

  if (document.getElementById('fileAiToggle')?.checked && firstCode) {
    triggerFullAiReport(false);
  }
}

async function runCveSearch() {
  const rawQuery = document.getElementById('cveSearchInput').value.trim();
  const query = rawQuery.toUpperCase();
  if (!query) return;

  const container = document.getElementById('cveSearchResults');
  container.innerHTML = `<div style="color: var(--accent-blue); padding: 16px;"><i class="fa-solid fa-spinner fa-spin"></i> Searching local intelligence & live NVD NIST API v2.0 for "${escapeHtml(rawQuery)}"...</div>`;

  const matches = [];
  const seenIds = new Set();

  if (EMBEDDED_CVE_DB[query]) {
    EMBEDDED_CVE_DB[query].forEach(c => { seenIds.add(c.id); matches.push(c); });
  } else {
    for (const [cwe, list] of Object.entries(EMBEDDED_CVE_DB)) {
      list.forEach(cve => {
        if (cve.id.includes(query) || cve.desc.toUpperCase().includes(query) || cwe.includes(query)) {
          if (!seenIds.has(cve.id)) { seenIds.add(cve.id); matches.push(cve); }
        }
      });
    }
  }

  // Try local backend CVE search only if running on a backend host
  if (isBackendAvailable()) {
    try {
      const res = await fetch(`/api/cve/search?q=${encodeURIComponent(rawQuery)}`);
      if (res.ok) {
        const d = await res.json();
        (d.results || []).forEach(c => {
          if (!seenIds.has(c.id)) {
            seenIds.add(c.id);
            matches.push({ id: c.id, score: c.score || 0, severity: c.severity || 'UNKNOWN', desc: c.description || c.desc || '' });
          }
        });
      }
    } catch (e) {}
  }

  // Live NVD NIST API v2.0 lookup
  try {
    const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(rawQuery);
    const nvdParam = isCveId ? `cveId=${encodeURIComponent(query)}` : `keywordSearch=${encodeURIComponent(rawQuery)}&resultsPerPage=10`;
    const nvdResp = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?${nvdParam}`);
    if (nvdResp.ok) {
      const nvdData = await nvdResp.json();
      (nvdData.vulnerabilities || []).forEach(v => {
        const cve = v.cve;
        if (!cve || seenIds.has(cve.id)) return;
        seenIds.add(cve.id);
        const m31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData || cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const m2 = cve.metrics?.cvssMetricV2?.[0]?.cvssData;
        const score = m31?.baseScore || m2?.baseScore || 0.0;
        const severity = m31?.baseSeverity || 'HIGH';
        const descObj = (cve.descriptions || []).find(d => d.lang === 'en') || cve.descriptions?.[0];
        matches.push({ id: cve.id, score: Number(score), severity, desc: descObj?.value || 'NVD Vulnerability Record', liveNvd: true });
      });
    }
  } catch (e) {}

  if (matches.length === 0) {
    container.innerHTML = `<div style="color: var(--text-dim); padding: 16px;">No CVE entries found matching "${escapeHtml(rawQuery)}". Try CWE-89, CVE-2025-29927, CVE-2021-44228, or CVE-2014-0160.</div>`;
    return;
  }

  matches.sort((a, b) => (b.score || 0) - (a.score || 0));
  let html = '';
  matches.slice(0, 25).forEach(cve => {
    const score = Number(cve.score || 0);
    const cvssClass = getCvssClass(score);
    html += `
      <div class="cve-item-card">
        <div class="cve-item-header">
          <div>
            <span class="cve-item-id">${escapeHtml(cve.id)}</span>
            ${cve.liveNvd ? '<span class="badge info" style="margin-left:8px; font-size:0.7rem;">NVD Live</span>' : ''}
          </div>
          <span class="cvss-score ${cvssClass}">CVSS ${score.toFixed(1)} (${escapeHtml(cve.severity || 'UNKNOWN')})</span>
        </div>
        <div class="cve-item-desc">${escapeHtml(cve.desc)}</div>
      </div>
    `;
  });
  container.innerHTML = html;
}

function searchFor(cwe) {
  document.getElementById('cveSearchInput').value = cwe;
  runCveSearch();
}

// ── AI CO-PILOT WORKSPACE (TAB 2) ──────────────────────────────────────────
async function resolveAiOutput(prompt, maxTokens, backendPayload, localFallbackFn) {
  const cloud = await callGeminiAi(prompt, maxTokens, backendPayload);
  if (cloud && cloud.text) {
    return { text: cloud.text, source: cloud.source };
  }
  const localText = localFallbackFn();
  const note = cloud && cloud.warning
    ? `> **Note:** Cloud API returned (${cloud.warning}). Automatically generated via **Built-in Deterministic Security Synthesis Engine**.\n\n`
    : '';
  return {
    text: `${note}${localText}`,
    source: 'Built-in Local Security Synthesis Engine'
  };
}

function importFromCodeScanner() {
  const code = document.getElementById('codeInput').value;
  const lang = document.getElementById('codeLangSelect').value;
  if (!code.trim()) {
    showToast("Code Scanner tab is empty! Load a test sample first.", "error");
    return;
  }
  document.getElementById('aiCodeInput').value = code;
  if (lang !== 'auto') {
    document.getElementById('aiLangSelect').value = lang;
  }
  showToast("Code imported into AI Security Co-Pilot.", "info");
}

function loadAiSample(type) {
  if (type === 'sqli') {
    document.getElementById('aiCodeInput').value = SAMPLES.php_sqli;
    document.getElementById('aiLangSelect').value = 'php';
  } else if (type === 'rce') {
    document.getElementById('aiCodeInput').value = SAMPLES.python_pickle;
    document.getElementById('aiLangSelect').value = 'python';
  } else if (type === 'reentrancy') {
    document.getElementById('aiCodeInput').value = SAMPLES.solidity_reentrancy;
    document.getElementById('aiLangSelect').value = 'solidity';
  } else if (type === 'rust') {
    document.getElementById('aiCodeInput').value = SAMPLES.rust_unsafe;
    document.getElementById('aiLangSelect').value = 'rust';
  }
}

async function runAiHubAnalysis() {
  const code = document.getElementById('aiCodeInput').value.trim();
  const lang = document.getElementById('aiLangSelect').value;
  const mode = document.querySelector('input[name="aiMode"]:checked')?.value || 'exploit';

  if (!code) {
    showToast("Please paste or write code for AI security analysis!", "error");
    return;
  }

  const container = document.getElementById('aiHubResultContainer');
  const output = document.getElementById('aiHubOutput');
  const title = document.getElementById('aiHubTitle');

  container.style.display = 'block';
  output.innerHTML = '<div style="color:var(--accent-purple); padding:16px;"><i class="fa-solid fa-spinner fa-spin"></i> Running Security Synthesis (Cloud LLM / Local Exploit & Remediation Engine)...</div>';
  container.scrollIntoView({ behavior: 'smooth' });

  const localFindings = runClientSAST(code, lang);
  lastAiFindings = localFindings;

  let prompt = "";
  if (mode === 'exploit') {
    title.innerHTML = '🤖 Exploit Proof-of-Concept & Attack Vector Intelligence';
    prompt = `You are a Principal Security Researcher and Red Team Lead. Analyze this ${lang.toUpperCase()} code for all security vulnerabilities (classic & zero-day/modern):

\`\`\`${lang}
${code}
\`\`\`

Provide:
1. **Identified Vulnerabilities & CWEs** (with CVSS v3.1 score)
2. **Weaponized Exploit Proof-of-Concept (PoC)** (exact payload, curl command, or script)
3. **End-to-End Attack Chain**
4. **Immediate Hardened Remediation**`;
  } else if (mode === 'patch') {
    title.innerHTML = '🛡️ Automated Secure Remediation & Hardened Patch';
    prompt = `You are a Staff Application Security Engineer. Rewrite and harden this ${lang.toUpperCase()} code:

\`\`\`${lang}
${code}
\`\`\`

Provide:
1. **Root Cause Analysis**
2. **Complete Hardened Production Drop-In Code**
3. **Security Diff Summary**
4. **CI/CD Guardrails**`;
  } else {
    title.innerHTML = '🔍 Zero-Day Logic Hunt & STRIDE Threat Model';
    prompt = `You are a Lead Security Architect hunting subtle zero-day, race-condition, auth-bypass, SSRF, and business-logic flaws in this ${lang.toUpperCase()} code:

\`\`\`${lang}
${code}
\`\`\`

Provide:
1. **Executive Posture Score (A+ to F)**
2. **STRIDE Threat Modeling Matrix**
3. **Subtle / Zero-Day Findings Table** (Vulnerability, CWE, CVSS, Severity)
4. **Defense-in-Depth Architecture**`;
  }

  const resolved = await resolveAiOutput(
    prompt,
    3200,
    { code, lang, mode, findings: localFindings },
    () => generateLocalSecuritySynthesis(mode, code, lang, localFindings)
  );
  lastAiContext = `Code (${lang}):\n${code.slice(0, 3000)}\n\nPrior AI Report:\n${resolved.text.slice(0, 3000)}`;
  output.innerHTML = marked.parse(resolved.text);
}

function copyAiOutput() {
  const text = document.getElementById('aiHubOutput').innerText;
  navigator.clipboard.writeText(text);
  showToast("AI security report copied to clipboard!", "success");
}

// ── 1-CLICK AI AUDIT & HYBRID SECOND-PASS SCANNER ──────────────────────────
async function askAiAboutFinding(type, cwe, msg) {
  switchTab('ai');
  document.getElementById('aiCodeInput').value = lastScannedCode || `// Vulnerability: ${type} (${cwe})\n// Details: ${msg}`;
  document.getElementById('aiLangSelect').value = lastScannedLang || 'auto';
  const exploitRadio = document.querySelector('input[name="aiMode"][value="exploit"]');
  if (exploitRadio) exploitRadio.checked = true;
  runAiHubAnalysis();
}

async function triggerFullAiReport(enableSecondPass = true) {
  const card = document.getElementById('aiAssessmentCard');
  const body = document.getElementById('aiAnalysisBody');
  const badge = document.getElementById('aiModelBadge');
  card.style.display = 'block';
  body.innerHTML = '<div style="color:var(--accent-purple); padding:16px;"><i class="fa-solid fa-spinner fa-spin"></i> Running Hybrid AI Second-Pass (Zero-Day Hunt + Exploit PoC + Hardened Patch)...</div>';
  card.scrollIntoView({ behavior: 'smooth' });

  lastAiFindings = currentFindings;
  const findingsList = currentFindings.map(f => `- ${f.type} (${f.cwe || 'Unknown'}, line ${f.line || '?'}): ${f.message} [${f.severity}]`).join('\n');
  const jsonInstruction = enableSecondPass ? `
ALSO, hunt for ANY additional subtle, business-logic, auth-bypass, race condition, or modern CVE vulnerabilities missed by the regex/AST pass. At the VERY END of your response, include a fenced JSON block \`\`\`json_findings [...] \`\`\` listing ONLY NEWLY discovered vulnerabilities (array of objects with keys: type, message, severity ("ERROR"|"WARNING"|"INFO"), cwe, line (integer), recommendation, owasp). If none, return \`\`\`json_findings [] \`\`\`.` : '';

  const prompt = `You are a Principal Penetration Tester auditing ${lastScannedLang.toUpperCase()} code.

**Static Scanner Findings:**
${findingsList || "No automatic findings detected yet."}

**Target Source Code:**
\`\`\`${lastScannedLang}
${lastScannedCode.slice(0, 4500)}
\`\`\`

Provide a thorough audit report:
1. **Executive Vulnerability Summary & Posture Grade (A+ to F)**
2. **Exploit Proof-of-Concept (PoC)** demonstrating realistic exploitation
3. **Complete Hardened Production Code Fix**
4. **Remediation Checklist**${jsonInstruction}`;

  const resolved = await resolveAiOutput(
    prompt,
    3200,
    { code: lastScannedCode, lang: lastScannedLang, mode: 'audit', findings: currentFindings },
    () => generateLocalSecuritySynthesis('audit', lastScannedCode, lastScannedLang, currentFindings)
  );
  let aiText = resolved.text;
  if (badge) badge.textContent = resolved.source;

  // Parse AI Second-Pass newly discovered vulnerabilities and merge into dashboard
  const match = aiText.match(/```json_findings\s*([\s\S]*?)```/);
  if (match) {
    aiText = aiText.replace(match[0], '').trim();
    try {
      const aiFindings = JSON.parse(match[1].trim());
      if (Array.isArray(aiFindings) && aiFindings.length > 0) {
        const existingKeys = new Set(currentFindings.map(f => `${f.type}::${f.line}`));
        let addedCount = 0;
        aiFindings.forEach(af => {
          if (!af || !af.type || !af.message) return;
          const ln = parseInt(af.line || 1, 10);
          const key = `${af.type}::${ln}`;
          if (!existingKeys.has(key)) {
            existingKeys.add(key);
            currentFindings.push({
              type: af.type,
              message: af.message,
              severity: ['ERROR', 'WARNING', 'INFO'].includes(af.severity) ? af.severity : 'WARNING',
              cwe: af.cwe || 'CWE-20',
              recommendation: af.recommendation || 'Remediate per security best practices.',
              line: ln,
              owasp: af.owasp || 'AI Deep Audit',
              confidence: 'AI-VERIFIED',
              aiDiscovered: true,
              related_cves: EMBEDDED_CVE_DB[af.cwe] || []
            });
            addedCount++;
          }
        });
        if (addedCount > 0) {
          updateMetricsAndBadges(currentFindings, summarizeFindings(currentFindings));
          applyFilter();
        }
      }
    } catch (e) {}
  }

  lastAiContext = `Target (${lastScannedLang}):\n${lastScannedCode.slice(0, 3000)}\n\nAudit Report:\n${aiText.slice(0, 3000)}`;
  body.innerHTML = marked.parse(aiText);
}

async function triggerHttpAiReport(rawReq) {
  const card = document.getElementById('aiAssessmentCard');
  const body = document.getElementById('aiAnalysisBody');
  const badge = document.getElementById('aiModelBadge');
  card.style.display = 'block';
  body.innerHTML = '<div style="color:var(--accent-purple); padding:16px;"><i class="fa-solid fa-spinner fa-spin"></i> Inspecting raw HTTP stream for exploitation vectors...</div>';
  card.scrollIntoView({ behavior: 'smooth' });

  lastAiFindings = currentFindings;
  const prompt = `You are a Red Team Web Penetration Tester. Analyze this raw HTTP request:

\`\`\`http
${rawReq}
\`\`\`

Provide:
1. **Vulnerability Analysis** (SQLi, XSS, SSRF, Smuggling, Header attacks, JWT flaws, Next.js bypass)
2. **Weaponized Attack Demonstrations (curl / Burp PoCs)**
3. **Backend Impact**
4. **Server-Side & Edge WAF Hardening**`;

  const resolved = await resolveAiOutput(
    prompt,
    3200,
    { code: rawReq, lang: 'http', mode: 'exploit', findings: currentFindings },
    () => generateLocalSecuritySynthesis('exploit', rawReq, 'http', currentFindings)
  );
  if (badge) badge.textContent = resolved.source;
  lastAiContext = `HTTP Request:\n${rawReq}\n\nAnalysis:\n${resolved.text.slice(0, 3000)}`;
  body.innerHTML = marked.parse(resolved.text);
}

async function sendAiFollowup(source) {
  const inputId = source === 'aiHub' ? 'aiHubFollowupInput' : 'aiReportFollowupInput';
  const targetBody = source === 'aiHub' ? document.getElementById('aiHubOutput') : document.getElementById('aiAnalysisBody');
  const inputEl = document.getElementById(inputId);
  const question = (inputEl ? inputEl.value : '').trim();
  if (!question || !targetBody) return;
  inputEl.value = '';

  const block = document.createElement('div');
  block.className = 'ai-followup-exchange';
  block.innerHTML = `<div class="followup-q"><strong>You:</strong> ${escapeHtml(question)}</div><div class="followup-a"><i class="fa-solid fa-spinner fa-spin"></i> Synthesizing security guidance...</div>`;
  targetBody.appendChild(block);

  const prompt = `Context of security audit:\n${lastAiContext}\n\nSecurity Researcher Follow-up Question: ${question}\n\nProvide a concise, technically accurate security response with code examples if helpful.`;
  const resolved = await resolveAiOutput(
    prompt,
    1800,
    null,
    () => answerLocalSecurityFollowup(question, lastAiFindings.length ? lastAiFindings : currentFindings)
  );
  block.querySelector('.followup-a').innerHTML = marked.parse(resolved.text);
}

// ── RENDER RESULTS & POSTURE METRICS ───────────────────────────────────────
function updateMetricsAndBadges(findings, summary) {
  const posture = computeSecurityPosture(findings);
  document.getElementById('metricFindings').textContent = findings.length;
  const uniqueCwes = new Set(findings.map(f => f.cwe).filter(Boolean)).size;
  document.getElementById('metricCwes').textContent = uniqueCwes;
  const scoreEl = document.getElementById('metricPostureScore');
  if (scoreEl) scoreEl.textContent = `${posture.score}/100 (${posture.grade})`;

  document.getElementById('countAll').textContent = findings.length;
  document.getElementById('countError').textContent = summary.errors;
  document.getElementById('countWarning').textContent = summary.warnings;
  document.getElementById('countInfo').textContent = summary.infos;

  const gradeBadgeClass = posture.score >= 85 ? 'clean' : (posture.score >= 60 ? 'warning' : 'error');
  const badgeBox = document.getElementById('resultsSummaryBadges');
  if (findings.length === 0) {
    badgeBox.innerHTML = `<span class="badge clean"><i class="fa-solid fa-check"></i> Grade ${posture.grade} (${posture.score}/100) · 0 Vulnerabilities</span>`;
  } else {
    badgeBox.innerHTML = `
      <span class="badge ${gradeBadgeClass}"><i class="fa-solid fa-gauge-high"></i> Score: ${posture.score}/100 (Grade ${posture.grade})</span>
      <span class="badge error">🔴 ${summary.errors} Error(s)</span>
      <span class="badge warning">🟡 ${summary.warnings} Warning(s)</span>
      <span class="badge info">🔵 ${summary.infos} Info(s)</span>
    `;
  }
}

function renderResults(findings, summary, aiAnalysis) {
  const section = document.getElementById('resultsSection');
  section.style.display = 'block';
  updateMetricsAndBadges(findings, summary);

  // Project File Breakdown panel (for multi-file / ZIP uploads)
  const fbPanel = document.getElementById('fileBreakdownPanel');
  if (fbPanel) {
    if (currentFileBreakdown && Object.keys(currentFileBreakdown).length > 0) {
      let fbHtml = '<div class="fb-title"><i class="fa-solid fa-diagram-project"></i> Scanned Project Files Breakdown:</div><div class="fb-chips">';
      Object.entries(currentFileBreakdown).forEach(([fname, flist]) => {
        const cls = flist.length > 0 ? 'fb-vuln' : 'fb-clean';
        fbHtml += `<span class="fb-chip ${cls}">${escapeHtml(fname)} <strong>(${flist.length})</strong></span>`;
      });
      fbHtml += '</div>';
      fbPanel.innerHTML = fbHtml;
      fbPanel.style.display = 'block';
    } else {
      fbPanel.style.display = 'none';
    }
  }

  activeFilter = 'ALL';
  document.querySelectorAll('.filter-chip').forEach(c => c.classList.remove('active'));
  const allChip = document.querySelector(`.filter-chip[onclick*="filterFindings('ALL'"]`);
  if (allChip) allChip.classList.add('active');
  applyFilter();

  const aiCard = document.getElementById('aiAssessmentCard');
  if (aiAnalysis && aiAnalysis.success && aiAnalysis.analysis) {
    aiCard.style.display = 'block';
    document.getElementById('aiModelBadge').textContent = aiAnalysis.model || 'AI Security Engine';
    document.getElementById('aiAnalysisBody').innerHTML = marked.parse(aiAnalysis.analysis);
  } else {
    aiCard.style.display = 'none';
  }

  section.scrollIntoView({ behavior: 'smooth' });
}

function filterFindings(sev, btnEl) {
  activeFilter = sev;
  document.querySelectorAll('.filter-chip').forEach(c => c.classList.remove('active'));
  const targetBtn = btnEl || (typeof event !== 'undefined' && event?.currentTarget) || document.querySelector(`.filter-chip[onclick*="filterFindings('${sev}'"]`);
  if (targetBtn) targetBtn.classList.add('active');
  applyFilter();
}

function applyFilter() {
  const container = document.getElementById('findingsContainer');
  let list = currentFindings;

  if (activeFilter !== 'ALL') {
    list = currentFindings.filter(f => f.severity === activeFilter);
  }

  if (list.length === 0) {
    container.innerHTML = `
      <div style="background: var(--bg-card); border: 1px solid var(--border-color); border-radius: var(--radius-md); padding: 32px; text-align: center; color: var(--text-muted);">
        <i class="fa-solid fa-circle-check" style="color: var(--accent-green); font-size: 2rem; margin-bottom: 12px;"></i>
        <div>No findings matching this filter.</div>
      </div>
    `;
    return;
  }

  let html = '';
  list.forEach((f) => {
    const sevClass = (f.severity || 'INFO').toLowerCase();
    const sevIcon = f.severity === 'ERROR' ? '🔴' : (f.severity === 'WARNING' ? '🟡' : '🔵');
    const cweText = f.cwe || 'N/A';
    const cweLink = f.cwe ? `https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-', '')}.html` : '#';

    let cvePillsHtml = '';
    if (f.related_cves && f.related_cves.length > 0) {
      cvePillsHtml = '<div class="cve-pill-box"><span style="font-size:0.75rem; color:var(--text-dim); align-self:center;">Known CVEs:</span>';
      f.related_cves.forEach(c => {
        const sc = Number(c.score || 0);
        const cClass = getCvssClass(sc);
        cvePillsHtml += `<span class="cve-pill">${escapeHtml(c.id)} <span class="cvss-score ${cClass}">CVSS ${sc.toFixed(1)}</span></span>`;
      });
      cvePillsHtml += '</div>';
    }

    const safeType = escapeHtml(f.type);
    const safeCwe = escapeHtml(cweText);
    const safeMsg = escapeHtml(f.message);

    html += `
      <div class="finding-card ${sevClass}">
        <div class="finding-top">
          <div class="finding-title-row">
            <span class="badge ${sevClass}">${sevIcon} ${escapeHtml(f.severity)}</span>
            <span class="finding-type">${safeType}</span>
            ${f.aiDiscovered ? '<span class="badge info" style="font-size:0.7rem;">🤖 AI Discovered</span>' : ''}
            ${f.owasp ? `<span class="owasp-pill">${escapeHtml(f.owasp)}</span>` : ''}
          </div>
          <div class="finding-meta">
            ${f.path ? `<span class="meta-item"><i class="fa-solid fa-file-code"></i> <strong>${escapeHtml(f.path)}</strong></span>` : ''}
            ${f.line ? `<span class="meta-item"><i class="fa-solid fa-code-commit"></i> Line <strong>${f.line}</strong></span>` : ''}
            ${f.confidence ? `<span class="meta-item">Conf: <strong>${escapeHtml(f.confidence)}</strong></span>` : ''}
            <span class="meta-item"><i class="fa-solid fa-link"></i> <a href="${cweLink}" target="_blank" style="color:var(--accent-blue); text-decoration:none;"><strong>${safeCwe}</strong></a></span>
          </div>
        </div>

        <div class="finding-desc">${safeMsg}</div>

        ${f.snippet ? `<pre class="finding-snippet"><code>${escapeHtml(f.snippet)}</code></pre>` : ''}

        ${f.recommendation ? `
          <div class="remediation-box">
            <i class="fa-solid fa-shield" style="margin-top:2px;"></i>
            <div><strong>Remediation:</strong> ${escapeHtml(f.recommendation)}</div>
          </div>
        ` : ''}

        ${cvePillsHtml}

        <div>
          <button class="ai-mini-btn" onclick="askAiAboutFinding('${safeType.replace(/'/g, '')}', '${safeCwe.replace(/'/g, '')}', '${safeMsg.replace(/'/g, '')}')">
            <i class="fa-solid fa-wand-magic-sparkles"></i> 🤖 Ask AI to Exploit & Fix
          </button>
        </div>
      </div>
    `;
  });

  container.innerHTML = html;
}

function getCvssClass(score) {
  if (score >= 9.0) return 'cvss-critical';
  if (score >= 7.0) return 'cvss-high';
  if (score >= 4.0) return 'cvss-medium';
  return 'cvss-low';
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function showLoading(text) {
  const resultsSec = document.getElementById('resultsSection');
  if (resultsSec) resultsSec.style.display = 'none';
  document.getElementById('loadingText').textContent = text;
  document.getElementById('loadingIndicator').style.display = 'flex';
}

function hideLoading() {
  document.getElementById('loadingIndicator').style.display = 'none';
}

// ── SCAN HISTORY PERSISTENCE ───────────────────────────────────────────────
function saveScanToHistory(target, lang, findings) {
  try {
    const raw = localStorage.getItem('cvehunter_scan_history');
    const hist = raw ? JSON.parse(raw) : [];
    const posture = computeSecurityPosture(findings);
    hist.unshift({
      id: Date.now(),
      target,
      lang,
      timestamp: new Date().toLocaleString(),
      posture,
      summary: summarizeFindings(findings),
      findings: findings.slice(0, 60)
    });
    localStorage.setItem('cvehunter_scan_history', JSON.stringify(hist.slice(0, 20)));
  } catch (e) {}
}

function renderScanHistory() {
  const container = document.getElementById('scanHistoryList');
  if (!container) return;
  let hist = [];
  try {
    hist = JSON.parse(localStorage.getItem('cvehunter_scan_history') || '[]');
  } catch (e) {}
  if (!hist.length) {
    container.innerHTML = '<div style="color: var(--text-dim); padding: 24px; text-align:center;">No saved scans yet. Run any scan to see history here.</div>';
    return;
  }
  container.innerHTML = hist.map((item, idx) => `
    <div class="cve-item-card" style="cursor:pointer;" onclick="loadHistoryEntry(${idx})">
      <div class="cve-item-header">
        <span class="cve-item-id"><i class="fa-solid fa-file-shield"></i> ${escapeHtml(item.target)} <span style="color:var(--text-dim); font-size:0.8rem;">(${escapeHtml(item.lang)})</span></span>
        <span class="badge ${item.posture.score >= 85 ? 'clean' : (item.posture.score >= 60 ? 'warning' : 'error')}">Score ${item.posture.score}/100 (${item.posture.grade}) · ${item.summary.total} Findings</span>
      </div>
      <div class="cve-item-desc">Scanned on ${escapeHtml(item.timestamp)} · Click to restore findings</div>
    </div>
  `).join('');
}

function loadHistoryEntry(idx) {
  try {
    const hist = JSON.parse(localStorage.getItem('cvehunter_scan_history') || '[]');
    const item = hist[idx];
    if (!item) return;
    currentFileBreakdown = null;
    lastTargetName = item.target;
    lastScannedLang = item.lang;
    currentFindings = item.findings || [];
    renderResults(currentFindings, item.summary || summarizeFindings(currentFindings), null);
  } catch (e) {}
}

function clearScanHistory() {
  localStorage.removeItem('cvehunter_scan_history');
  renderScanHistory();
}

// ── EXPORT REPORTS (SARIF 2.1.0, JSON, MARKDOWN) ───────────────────────────
function exportReport(format) {
  if (currentFindings.length === 0) {
    showToast("No findings to export!", "error");
    return;
  }

  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');

  if (format === 'sarif') {
    const sarif = generateSarifReport(currentFindings, lastTargetName);
    downloadFile(JSON.stringify(sarif, null, 2), `cvehunter-report-${timestamp}.sarif`, 'application/json');
  } else if (format === 'json') {
    const payload = {
      tool: "CVEHunterAI v3.0 Live Platform",
      target: lastTargetName,
      date: new Date().toISOString(),
      posture: computeSecurityPosture(currentFindings),
      summary: summarizeFindings(currentFindings),
      findings: currentFindings,
    };
    downloadFile(JSON.stringify(payload, null, 2), `cvehunter-report-${timestamp}.json`, 'application/json');
  } else if (format === 'md') {
    const posture = computeSecurityPosture(currentFindings);
    let md = `# 🕵️ CVEHunterAI v3.0 Security Assessment Report\n\n`;
    md += `- **Target:** \`${lastTargetName}\`\n`;
    md += `- **Posture Score:** ${posture.score}/100 (Grade ${posture.grade})\n`;
    md += `- **Generated:** \`${new Date().toUTCString()}\`\n`;
    md += `- **Total Findings:** ${currentFindings.length}\n\n`;
    md += `## Findings Summary\n\n`;
    md += `| # | Severity | Type | CWE | Line | Message |\n|---|---|---|---|---|---|\n`;

    currentFindings.forEach((f, i) => {
      const sev = f.severity === 'ERROR' ? '🔴 ERROR' : (f.severity === 'WARNING' ? '🟡 WARNING' : '🔵 INFO');
      md += `| ${i + 1} | ${sev} | \`${f.type}\` | \`${f.cwe || 'N/A'}\` | ${f.line || '-'} | ${f.message.replace(/\|/g, '\\|')} |\n`;
    });

    md += `\n## Remediation Details\n\n`;
    currentFindings.forEach((f, i) => {
      md += `### ${i + 1}. [${f.severity}] ${f.type}\n`;
      md += `- **Location:** Line ${f.line || 'N/A'}\n`;
      md += `- **CWE:** ${f.cwe || 'N/A'}\n`;
      md += `- **Fix:** ${f.recommendation || 'N/A'}\n\n`;
    });

    downloadFile(md, `cvehunter-report-${timestamp}.md`, 'text/markdown');
  }
}

function downloadFile(content, fileName, contentType) {
  const blob = new Blob([content], { type: contentType });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

// ═══════════════════════════════════════════════════════════════════
// FIREBASE AUTHENTICATION & RESEARCHER ACCOUNT MANAGEMENT
// ═══════════════════════════════════════════════════════════════════
const firebaseConfig = {
  projectId: "cvehunterai-app",
  appId: "1:761582240812:web:5c5c059163ac51d692bd89",
  storageBucket: "cvehunterai-app.firebasestorage.app",
  apiKey: "AIzaSyCt06lRlYCHvY8cBokSA97hU0_d6eQPYAM",
  authDomain: "cvehunterai-app.firebaseapp.com",
  messagingSenderId: "761582240812"
};

let auth = null;
let currentAuthUser = null;
let authMode = 'signin'; // 'signin' or 'signup'

function initFirebaseAuth() {
  try {
    if (typeof firebase !== 'undefined' && firebase.initializeApp) {
      if (!firebase.apps.length) {
        firebase.initializeApp(firebaseConfig);
      }
      auth = firebase.auth();

      // Enable local token persistence so user stays authenticated across reloads
      auth.setPersistence(firebase.auth.Auth.Persistence.LOCAL).catch(console.warn);

      // Handle redirect sign-in result if returning from redirect
      auth.getRedirectResult().then((result) => {
        if (result && result.user) {
          console.log("Logged in via Firebase redirect:", result.user.email);
        }
      }).catch((err) => {
        console.error("Firebase redirect error:", err);
        if (err && err.message) {
          showGatewayAlert(err.message, "error");
        }
      });

      // Central listener for authentication state changes
      auth.onAuthStateChanged((user) => {
        currentAuthUser = user;
        updateAuthUI(user);
      });
    }
  } catch (err) {
    console.error("Firebase Auth initialization error:", err);
  }
}

function updateAuthUI(user) {
  const loginBtn = document.getElementById('navLoginBtn');
  const userProfile = document.getElementById('navUserProfile');
  const userName = document.getElementById('navUserName');
  const userAvatar = document.getElementById('navUserAvatar');
  const userAvatarFallback = document.getElementById('navUserAvatarFallback');

  // Views: Gateway vs Protected Dashboard
  const gatewayView = document.getElementById('authGatewayView');
  const dashboardView = document.getElementById('dashboardView');

  // Dropdown elements
  const dropdownUserName = document.getElementById('dropdownUserName');
  const dropdownUserEmail = document.getElementById('dropdownUserEmail');
  const dropdownUserProvider = document.getElementById('dropdownUserProvider');

  if (user) {
    if (gatewayView) gatewayView.style.display = 'none';
    if (dashboardView) dashboardView.style.display = 'block';
    if (loginBtn) loginBtn.style.display = 'none';
    if (userProfile) userProfile.style.display = 'block';

    const displayName = user.displayName || (user.email ? user.email.split('@')[0] : (user.isAnonymous ? 'Guest Researcher' : 'Security Researcher'));
    const email = user.email || (user.isAnonymous ? 'Guest / Anonymous Session' : 'researcher@cvehunter.ai');
    let providerName = 'Firebase Account';

    if (user.providerData && user.providerData.length > 0) {
      const pId = user.providerData[0].providerId;
      if (pId.includes('google')) providerName = '<i class="fa-brands fa-google" style="color:#4285F4;"></i> Google';
      else if (pId.includes('github')) providerName = '<i class="fa-brands fa-github"></i> GitHub';
      else if (pId.includes('microsoft')) providerName = '<i class="fa-brands fa-microsoft" style="color:#00a4ef;"></i> Microsoft';
      else if (pId.includes('password')) providerName = '<i class="fa-solid fa-envelope"></i> Email & Password';
      else providerName = pId;
    } else if (user.isAnonymous) {
      providerName = '<i class="fa-solid fa-user-secret"></i> Guest Access';
    }

    if (userName) userName.textContent = displayName;
    if (dropdownUserName) dropdownUserName.textContent = displayName;
    if (dropdownUserEmail) dropdownUserEmail.textContent = email;
    if (dropdownUserProvider) dropdownUserProvider.innerHTML = providerName;

    // Avatar
    if (user.photoURL) {
      if (userAvatar) {
        userAvatar.src = user.photoURL;
        userAvatar.style.display = 'inline-block';
      }
      if (userAvatarFallback) userAvatarFallback.style.display = 'none';
    } else {
      if (userAvatar) userAvatar.style.display = 'none';
      if (userAvatarFallback) userAvatarFallback.style.display = 'flex';
    }

    // Also populate profile modal
    const profileModalName = document.getElementById('profileModalName');
    const profileModalEmail = document.getElementById('profileModalEmail');
    const profileModalProvider = document.getElementById('profileModalProvider');
    const profileModalUid = document.getElementById('profileModalUid');
    const profileModalCreated = document.getElementById('profileModalCreated');
    const profileModalLastLogin = document.getElementById('profileModalLastLogin');
    const profileModalAvatar = document.getElementById('profileModalAvatar');
    const profileModalAvatarFallback = document.getElementById('profileModalAvatarFallback');

    if (profileModalName) profileModalName.textContent = displayName;
    if (profileModalEmail) profileModalEmail.textContent = email;
    if (profileModalProvider) profileModalProvider.innerHTML = providerName;
    if (profileModalUid) profileModalUid.textContent = user.uid || 'guest-session';
    if (profileModalCreated) profileModalCreated.textContent = user.metadata && user.metadata.creationTime ? new Date(user.metadata.creationTime).toLocaleString() : 'This session';
    if (profileModalLastLogin) profileModalLastLogin.textContent = user.metadata && user.metadata.lastSignInTime ? new Date(user.metadata.lastSignInTime).toLocaleString() : 'Active now';

    if (user.photoURL && profileModalAvatar) {
      profileModalAvatar.src = user.photoURL;
      profileModalAvatar.style.display = 'inline-block';
      if (profileModalAvatarFallback) profileModalAvatarFallback.style.display = 'none';
    } else {
      if (profileModalAvatar) profileModalAvatar.style.display = 'none';
      if (profileModalAvatarFallback) profileModalAvatarFallback.style.display = 'flex';
    }

  } else {
    if (gatewayView) gatewayView.style.display = 'flex';
    if (dashboardView) dashboardView.style.display = 'none';
    if (loginBtn) loginBtn.style.display = 'inline-flex';
    if (userProfile) userProfile.style.display = 'none';
    closeUserDropdown();
  }
}

function toggleUserDropdown() {
  const menu = document.getElementById('userDropdownMenu');
  const chevron = document.getElementById('userDropdownChevron');
  if (!menu) return;
  const isHidden = menu.style.display === 'none' || !menu.style.display;
  menu.style.display = isHidden ? 'block' : 'none';
  if (chevron) {
    chevron.style.transform = isHidden ? 'rotate(180deg)' : 'rotate(0deg)';
  }
}

function closeUserDropdown() {
  const menu = document.getElementById('userDropdownMenu');
  const chevron = document.getElementById('userDropdownChevron');
  if (menu) menu.style.display = 'none';
  if (chevron) chevron.style.transform = 'rotate(0deg)';
}

// Close dropdown on outside click
document.addEventListener('click', (e) => {
  const profileContainer = document.getElementById('navUserProfile');
  if (profileContainer && !profileContainer.contains(e.target)) {
    closeUserDropdown();
  }
});

// Modals
function openAuthModal() {
  clearAuthAlert();
  const modal = document.getElementById('authModal');
  if (modal) modal.style.display = 'flex';
}

function closeAuthModal() {
  const modal = document.getElementById('authModal');
  if (modal) modal.style.display = 'none';
  clearAuthAlert();
}

function openProfileModal() {
  closeUserDropdown();
  const modal = document.getElementById('profileModal');
  if (modal) modal.style.display = 'flex';
}

function closeProfileModal() {
  const modal = document.getElementById('profileModal');
  if (modal) modal.style.display = 'none';
}

function openDeleteAccountModal() {
  closeUserDropdown();
  closeProfileModal();
  const modal = document.getElementById('deleteAccountModal');
  const input = document.getElementById('deleteConfirmInput');
  const btn = document.getElementById('confirmDeleteBtn');
  const err = document.getElementById('deleteErrorAlert');
  if (input) input.value = '';
  if (btn) {
    btn.disabled = true;
    btn.style.opacity = '0.5';
    btn.style.cursor = 'not-allowed';
  }
  if (err) err.style.display = 'none';
  if (modal) modal.style.display = 'flex';
}

function closeDeleteAccountModal() {
  const modal = document.getElementById('deleteAccountModal');
  if (modal) modal.style.display = 'none';
}

function checkDeleteConfirmation() {
  const input = document.getElementById('deleteConfirmInput');
  const btn = document.getElementById('confirmDeleteBtn');
  if (!input || !btn) return;
  if (input.value.trim() === 'DELETE') {
    btn.disabled = false;
    btn.style.opacity = '1';
    btn.style.cursor = 'pointer';
  } else {
    btn.disabled = true;
    btn.style.opacity = '0.5';
    btn.style.cursor = 'not-allowed';
  }
}

function switchAuthMode(mode) {
  authMode = mode;
  const tabSignIn = document.getElementById('tabSignInBtn');
  const tabSignUp = document.getElementById('tabSignUpBtn');
  const submitBtn = document.getElementById('authSubmitBtn');
  const forgotLink = document.getElementById('authForgotLink');
  clearAuthAlert();

  if (mode === 'signin') {
    if (tabSignIn) tabSignIn.classList.add('active');
    if (tabSignUp) tabSignUp.classList.remove('active');
    if (submitBtn) submitBtn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket"></i> Sign In to Account';
    if (forgotLink) forgotLink.style.display = 'inline';
  } else {
    if (tabSignIn) tabSignIn.classList.remove('active');
    if (tabSignUp) tabSignUp.classList.add('active');
    if (submitBtn) submitBtn.innerHTML = '<i class="fa-solid fa-user-plus"></i> Create Free Account';
    if (forgotLink) forgotLink.style.display = 'none';
  }
}

function showAuthAlert(msg, type = 'error') {
  const alertBox = document.getElementById('authAlert');
  if (!alertBox) return;
  alertBox.className = `auth-alert ${type}`;
  alertBox.innerHTML = msg;
  alertBox.style.display = 'block';
}

function clearAuthAlert() {
  const alertBox = document.getElementById('authAlert');
  if (alertBox) {
    alertBox.style.display = 'none';
    alertBox.innerHTML = '';
  }
}

// Social Logins (Google, GitHub, Microsoft)
async function handleSocialAuth(providerName) {
  clearAuthAlert();
  triggerGatewaySocial(providerName);
}

// Email & Password Auth (Nav Modal)
async function handleEmailAuth(event) {
  event.preventDefault();
  clearAuthAlert();
  if (!auth) {
    showAuthAlert("Authentication service is initializing. Please wait a moment.");
    return;
  }
  const emailInput = document.getElementById('authEmailInput');
  const passInput = document.getElementById('authPasswordInput');
  const email = (emailInput ? emailInput.value : '').trim();
  const password = passInput ? passInput.value : '';

  if (!email || !email.includes('@')) {
    showAuthAlert("Please provide a valid email address.", "error");
    return;
  }
  if (!password || password.length < 6) {
    showAuthAlert("Password must be at least 6 characters long.", "error");
    return;
  }

  const submitBtn = document.getElementById('authSubmitBtn');
  const origText = submitBtn ? submitBtn.innerHTML : '';
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Authenticating...';
  }

  try {
    if (authMode === 'signup') {
      const cred = await auth.createUserWithEmailAndPassword(email, password);
      const handle = email.split('@')[0];
      const displayName = handle.charAt(0).toUpperCase() + handle.slice(1);
      await cred.user.updateProfile({ displayName: displayName }).catch(() => {});
      closeAuthModal();
    } else {
      await auth.signInWithEmailAndPassword(email, password);
      closeAuthModal();
    }
  } catch (error) {
    console.error("Firebase email auth error:", error);
    let msg = error.message;
    if (error.code === 'auth/email-already-in-use') {
      msg = `The email <strong>${email}</strong> is already registered. Please switch to <strong>Sign In</strong>.`;
    } else if (error.code === 'auth/user-not-found' || error.code === 'auth/invalid-credential') {
      msg = `Invalid email or password. If you don't have an account, switch to <strong>Create Account</strong>.`;
    } else if (error.code === 'auth/wrong-password') {
      msg = `Incorrect password. Please try again or use <strong>Forgot password?</strong>`;
    } else if (error.code === 'auth/weak-password') {
      msg = `Password is too weak. Please use at least 6 characters.`;
    }
    showAuthAlert(msg, "error");
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.innerHTML = origText;
    }
  }
}

// Forgot Password
async function handleForgotPassword(event) {
  event.preventDefault();
  const emailInput = document.getElementById('authEmailInput');
  const email = (emailInput ? emailInput.value : '').trim();
  if (!email || !email.includes('@')) {
    showAuthAlert("Please enter your email address in the field above to receive reset instructions.");
    return;
  }
  if (!auth) return;
  try {
    await auth.sendPasswordResetEmail(email);
    showAuthAlert(`Password reset link dispatched to <strong>${email}</strong>. Please check your inbox.`, "success");
  } catch (error) {
    showAuthAlert(error.message, "error");
  }
}

// Guest / Anonymous Access
async function handleGuestAuth() {
  clearAuthAlert();
  if (!auth) return;
  try {
    await auth.signInAnonymously();
    closeAuthModal();
  } catch (e) {
    showAuthAlert("Guest sign-in error: " + e.message, "error");
  }
}

// Logout
async function handleLogout() {
  closeUserDropdown();
  closeProfileModal();
  if (auth) {
    try {
      await auth.signOut();
    } catch(e) {
      console.error("Sign out error:", e);
    }
  }
}

// Delete Account
async function confirmDeleteAccount() {
  const errBox = document.getElementById('deleteErrorAlert');
  if (errBox) errBox.style.display = 'none';

  if (auth && auth.currentUser) {
    try {
      await auth.currentUser.delete();
      closeDeleteAccountModal();
      showToast("Your account and security researcher profile have been permanently deleted.", "success");
    } catch (error) {
      console.error("Firebase delete account error:", error);
      if (error.code === 'auth/requires-recent-login') {
        if (errBox) {
          errBox.textContent = "Security verification required: Please log out and sign back in before deleting your account.";
          errBox.style.display = 'block';
        }
      } else {
        if (errBox) {
          errBox.textContent = error.message;
          errBox.style.display = 'block';
        }
      }
    }
  }
}

// ── FULL-PAGE AUTH GATEWAY CONTROLLERS ──────────────────────────────────────
let gatewayAuthMode = 'signin';

function switchGatewayMode(mode) {
  gatewayAuthMode = mode;
  const tabIn = document.getElementById('gwSignInTab');
  const tabUp = document.getElementById('gwSignUpTab');
  const submitText = document.getElementById('gwSubmitBtnText');
  const forgotLink = document.getElementById('gwForgotLink');
  clearGatewayAlert();

  if (mode === 'signin') {
    if (tabIn) tabIn.classList.add('active');
    if (tabUp) tabUp.classList.remove('active');
    if (submitText) submitText.textContent = 'Sign In to Dashboard';
    if (forgotLink) forgotLink.style.display = 'inline';
  } else {
    if (tabIn) tabIn.classList.remove('active');
    if (tabUp) tabUp.classList.add('active');
    if (submitText) submitText.textContent = 'Create Free Account & Access';
    if (forgotLink) forgotLink.style.display = 'none';
  }
}

function showGatewayAlert(msg, type = 'error') {
  const alertBox = document.getElementById('gatewayAlert');
  if (!alertBox) return;
  alertBox.className = 'auth-alert ' + type;
  alertBox.innerHTML = msg;
  alertBox.style.display = 'block';
}

function clearGatewayAlert() {
  const alertBox = document.getElementById('gatewayAlert');
  if (alertBox) {
    alertBox.style.display = 'none';
    alertBox.innerHTML = '';
  }
}

async function handleGatewayFormSubmit(event) {
  event.preventDefault();
  clearGatewayAlert();
  if (!auth) {
    showGatewayAlert("Authentication service is initializing. Please wait a moment.");
    return;
  }

  const emailInput = document.getElementById('gwEmailInput');
  const passInput = document.getElementById('gwPasswordInput');
  const email = (emailInput ? emailInput.value : '').trim();
  const password = passInput ? passInput.value : '';

  if (!email || !email.includes('@')) {
    showGatewayAlert('Please enter a valid email address.');
    return;
  }
  if (!password || password.length < 6) {
    showGatewayAlert('Password must be at least 6 characters long.');
    return;
  }

  const submitBtn = document.getElementById('gwSubmitBtn');
  const origHtml = submitBtn ? submitBtn.innerHTML : '';
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Authenticating with Firebase...';
  }

  try {
    if (gatewayAuthMode === 'signup') {
      const cred = await auth.createUserWithEmailAndPassword(email, password);
      const handle = email.split('@')[0];
      const displayName = handle.charAt(0).toUpperCase() + handle.slice(1);
      await cred.user.updateProfile({ displayName: displayName }).catch(() => {});
    } else {
      await auth.signInWithEmailAndPassword(email, password);
    }
  } catch (err) {
    console.error("Firebase gateway auth error:", err);
    let msg = err.message;
    if (err.code === 'auth/email-already-in-use') {
      msg = `The email <strong>${email}</strong> is already registered. Switch to <strong>Sign In</strong> above to access.`;
    } else if (err.code === 'auth/user-not-found' || err.code === 'auth/invalid-credential') {
      msg = `Invalid email or password. If you are new, click <strong>Create Free Account</strong> above.`;
    } else if (err.code === 'auth/wrong-password') {
      msg = `Incorrect password. Please try again or use <strong>Forgot password?</strong>`;
    } else if (err.code === 'auth/weak-password') {
      msg = `Password is too weak. Please use at least 6 characters.`;
    }
    showGatewayAlert(msg, "error");
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.innerHTML = origHtml;
    }
  }
}

function handleGatewayForgotPassword(event) {
  event.preventDefault();
  clearGatewayAlert();
  if (!auth) return;
  const emailInput = document.getElementById('gwEmailInput');
  const email = (emailInput ? emailInput.value : '').trim();
  if (!email || !email.includes('@')) {
    showGatewayAlert('Please enter your email in the field above first to receive password reset instructions.');
    return;
  }
  auth.sendPasswordResetEmail(email)
    .then(() => {
      showGatewayAlert(`Official password reset link sent to <strong>${email}</strong>. Check your inbox.`, 'success');
    })
    .catch((err) => {
      showGatewayAlert(err.message, 'error');
    });
}

async function triggerGatewayGuest() {
  clearGatewayAlert();
  if (!auth) return;
  try {
    await auth.signInAnonymously();
  } catch (err) {
    showGatewayAlert("Guest sign-in error: " + err.message, "error");
  }
}

function isAuthModalOpen() {
  const m = document.getElementById('authModal');
  return m && m.style.display !== 'none' && m.style.display !== '';
}

function showActiveAuthAlert(msg, type = 'error') {
  if (isAuthModalOpen()) showAuthAlert(msg, type);
  else showGatewayAlert(msg, type);
}

function clearActiveAuthAlert() {
  clearAuthAlert();
  clearGatewayAlert();
}

async function triggerGatewaySocial(providerName) {
  clearActiveAuthAlert();
  if (!auth) {
    showActiveAuthAlert("Authentication service is initializing. Please wait a moment.");
    return;
  }

  if (providerName === 'google') {
    const provider = new firebase.auth.GoogleAuthProvider();
    provider.addScope('email');
    provider.addScope('profile');
    try {
      showActiveAuthAlert('<i class="fa-solid fa-spinner fa-spin"></i> Connecting to Google...', 'info');
      await auth.signInWithPopup(provider);
      clearActiveAuthAlert();
      closeAuthModal();
    } catch (error) {
      console.error("Google popup error:", error);
      if (error.code === 'auth/popup-blocked') {
        showActiveAuthAlert("Popup was blocked by your browser. Redirecting to Google Sign-In...", "info");
        await auth.signInWithRedirect(provider);
      } else if (error.code === 'auth/popup-closed-by-user') {
        clearActiveAuthAlert();
      } else {
        showActiveAuthAlert(error.message, "error");
      }
    }
  } else if (providerName === 'github') {
    const provider = new firebase.auth.GithubAuthProvider();
    try {
      showActiveAuthAlert('<i class="fa-solid fa-spinner fa-spin"></i> Connecting to GitHub...', 'info');
      await auth.signInWithPopup(provider);
      clearActiveAuthAlert();
      closeAuthModal();
    } catch (error) {
      console.error("GitHub popup error:", error);
      if (error.code === 'auth/operation-not-allowed' || error.code === 'auth/configuration-not-found') {
        showActiveAuthAlert("GitHub Sign-In requires Client ID & Secret in Firebase Console. Please sign in with <strong>Google</strong> or <strong>Email & Password</strong>.", "error");
      } else if (error.code === 'auth/popup-closed-by-user') {
        clearActiveAuthAlert();
      } else {
        showActiveAuthAlert(error.message, "error");
      }
    }
  } else if (providerName === 'microsoft') {
    const provider = new firebase.auth.OAuthProvider('microsoft.com');
    try {
      showActiveAuthAlert('<i class="fa-solid fa-spinner fa-spin"></i> Connecting to Microsoft...', 'info');
      await auth.signInWithPopup(provider);
      clearActiveAuthAlert();
      closeAuthModal();
    } catch (error) {
      console.error("Microsoft popup error:", error);
      if (error.code === 'auth/operation-not-allowed' || error.code === 'auth/configuration-not-found') {
        showActiveAuthAlert("Microsoft Sign-In requires Azure AD configuration in Firebase Console. Please sign in with <strong>Google</strong> or <strong>Email & Password</strong>.", "error");
      } else if (error.code === 'auth/popup-closed-by-user') {
        clearActiveAuthAlert();
      } else {
        showActiveAuthAlert(error.message, "error");
      }
    }
  }
}

// Initialize on load
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initFirebaseAuth);
} else {
  initFirebaseAuth();
}
