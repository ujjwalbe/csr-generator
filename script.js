const $ = id => document.getElementById(id);
const esc = s => s.replace(/'/g, "'\\''");

function onAlgoChange() {
  const rsa = $('keyAlgo').value === 'rsa';
  $('rsaSizeWrap').style.display = rsa ? '' : 'none';
  $('ecCurveWrap').style.display = rsa ? 'none' : '';
  liveUpdate();
}

function onGenKeyChange() {
  const gen = $('genKey').checked;
  $('withKeyFiles').style.display = gen ? '' : 'none';
  $('withoutKeyFiles').style.display = gen ? 'none' : '';
  liveUpdate();
}

// ── SAN entries ──────────────────────────────────────────────────────────────
let sanId = 0;
function addSAN(type = 'DNS', val = '') {
  sanId++;
  const id = `san${sanId}`;
  const ph = type === 'IP' ? '203.0.113.1' : type === 'email' ? 'admin@example.com' : 'www.example.com';
  const el = document.createElement('div');
  el.className = 'san-entry'; el.id = id;
  el.innerHTML = `
    <select onchange="liveUpdate()" style="width:80px;flex-shrink:0">
      <option ${type==='DNS'?'selected':''}>DNS</option>
      <option ${type==='IP'?'selected':''}>IP</option>
      <option ${type==='email'?'selected':''}>email</option>
    </select>
    <input type="text" placeholder="${ph}" value="${val}" oninput="liveUpdate()" />
    <button class="rm-btn" onclick="document.getElementById('${id}').remove();liveUpdate()" title="Remove">
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
    </button>`;
  $('sanList').appendChild(el);
}

function getSANs() {
  return Array.from($('sanList').querySelectorAll('.san-entry')).map(r => {
    const t = r.querySelector('select').value;
    const v = r.querySelector('input').value.trim();
    return v ? `${t}:${v}` : null;
  }).filter(Boolean);
}

// ── Subject string ───────────────────────────────────────────────────────────
function buildSubject() {
  const parts = [];
  const add = (k, id) => { const v = $(id).value.trim(); if (v) parts.push(`/${k}=${esc(k === 'C' ? v.toUpperCase() : v)}`); };
  add('C','country'); add('ST','state'); add('L','city');
  add('O','org'); add('OU','ou'); add('CN','cn');
  const em = $('email').value.trim();
  if (em) parts.push(`/emailAddress=${esc(em)}`);
  return parts.join('') || '/CN=example.com';
}

// ── Syntax highlighting ──────────────────────────────────────────────────────
function hl(cmd) {
  return cmd
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/(openssl)/g, '<span class="kw">$1</span>')
    .replace(/\b(genrsa|ecparam|req)\b/g, '<span class="sub">$1</span>')
    .replace(/(\s-{1,2}[\w-]+)/g, '<span class="flag">$1</span>')
    .replace(/('(?:[^'\\]|\\.)*')/g, '<span class="val">$1</span>')
    .replace(/(\\\n)/g, '<span class="sep">\\</span>\n')
    .replace(/(\d{4})\b(?!px)/g, '<span class="val">$1</span>');
}

// ── Copy & download helpers ──────────────────────────────────────────────────
function copyText(text, btnId) {
  navigator.clipboard.writeText(text).then(() => {
    const btn = $(btnId);
    btn.classList.add('ok');
    btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg> Copied!`;
    setTimeout(() => {
      btn.classList.remove('ok');
      btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Copy`;
    }, 2000);
  }).catch(() => fallbackCopy(text));
}

function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  document.execCommand('copy'); document.body.removeChild(ta);
}

function downloadScript(text, filename) {
  const blob = new Blob([text], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename; a.click();
  URL.revokeObjectURL(a.href);
}

// ── Command builder ──────────────────────────────────────────────────────────
function buildCommands() {
  const algo = $('keyAlgo').value;
  const genKey = $('genKey').checked;
  const keyFile = genKey ? $('keyFile').value.trim() || 'private.key' : $('existingKey').value.trim() || 'existing.key';
  const csrFile = genKey ? $('csrFile').value.trim() || 'request.csr' : $('csrFile2').value.trim() || 'request.csr';
  const subj = buildSubject();
  const sans = getSANs();
  const sanExt = sans.length ? ` \\\n  -addext 'subjectAltName=${sans.join(',')}'` : '';

  let keyCmd = '';
  if (genKey) {
    if (algo === 'rsa') {
      keyCmd = `openssl genrsa -out '${keyFile}' ${$('keySize').value}`;
    } else {
      keyCmd = `openssl ecparam -name ${$('ecCurve').value} -genkey -noout \\\n  -out '${keyFile}'`;
    }
  }

  const csrCmd = `openssl req -new -key '${keyFile}' \\\n  -out '${csrFile}' \\\n  -subj '${subj}'${sanExt}`;
  const verifyCmd = `openssl req -text -noout -verify -in '${csrFile}'`;

  let oneLiner = '';
  if (genKey && algo === 'rsa') {
    const s = $('keySize').value;
    oneLiner = `openssl req -new -newkey rsa:${s} -nodes \\\n  -keyout '${keyFile}' \\\n  -out '${csrFile}' \\\n  -subj '${subj}'${sanExt}`;
  }

  return { keyCmd, csrCmd, verifyCmd, oneLiner, keyFile, csrFile, genKey };
}

// ── Tab renderer ─────────────────────────────────────────────────────────────
let _tabs = [], _activeTab = 0;

function renderTabs() {
  $('tabRow').innerHTML = _tabs.map((t, i) =>
    `<button class="tab${i===_activeTab?' active':''}" onclick="switchTab(${i})">${t.label}</button>`
  ).join('');
  $('cmdOutput').innerHTML = _tabs[_activeTab].render();
}

function switchTab(i) { _activeTab = i; renderTabs(); }

function makeTab(label, cmds, note = '') {
  const uid = 'c' + Math.random().toString(36).slice(2,8);
  const uid2 = 'dl' + Math.random().toString(36).slice(2,8);
  const text = cmds.join('\n\n');
  const scriptName = label.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'') + '.sh';
  const shText = `#!/bin/bash\n# Generated by CSR Generator\n\n${text}\n`;
  return {
    label,
    render: () => `
      <div class="cmd-card">
        <div class="cmd-header">
          <span class="cmd-label">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
            bash
          </span>
          <div class="cmd-actions">
            <button class="copy-btn" id="${uid}" onclick="copyText(${JSON.stringify(text)},${JSON.stringify(uid)})">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              Copy
            </button>
            <button class="dl-btn" id="${uid2}" onclick="downloadScript(${JSON.stringify(shText)},${JSON.stringify(scriptName)})">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              .sh
            </button>
          </div>
        </div>
        <pre class="cmd">${cmds.map(hl).join('\n\n')}</pre>
      </div>
      ${note ? `<div class="note">${note}</div>` : ''}
    `
  };
}

// ── Generate ─────────────────────────────────────────────────────────────────
function generate() {
  const cn = $('cn').value.trim();
  if (!cn) {
    $('cn').classList.add('error'); $('cn').focus();
    setTimeout(() => $('cn').classList.remove('error'), 1500);
    return;
  }

  const { keyCmd, csrCmd, verifyCmd, oneLiner, genKey } = buildCommands();

  _tabs = [];
  _activeTab = 0;

  if (genKey) {
    _tabs.push(makeTab('1 — Generate key', [keyCmd]));
    _tabs.push(makeTab('2 — Generate CSR', [csrCmd]));
    _tabs.push(makeTab('Both steps', [keyCmd, csrCmd],
      '<strong>Tip:</strong> Run step 1 first, then step 2. Keep your private key safe — never share it with your CA.'));
    if (oneLiner) {
      _tabs.push(makeTab('One-liner', [oneLiner],
        '<strong>Note:</strong> The <code style="font-family:var(--mono);font-size:11px">-nodes</code> flag means the key is not encrypted with a passphrase. Omit it to be prompted for one.'));
    }
  } else {
    _tabs.push(makeTab('Generate CSR', [csrCmd],
      '<strong>Note:</strong> Using your existing private key to sign the CSR.'));
  }

  _tabs.push(makeTab('Verify CSR', [verifyCmd],
    '<strong>Tip:</strong> Run this after generating your CSR to inspect its contents and confirm the subject fields look correct.'));

  const sec = $('outputSection');
  sec.style.display = '';
  renderTabs();
  setTimeout(() => sec.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
}

// ── Live update ──────────────────────────────────────────────────────────────
function liveUpdate() {
  if ($('outputSection').style.display !== 'none' && $('cn').value.trim()) generate();
}

// Attach live listeners
['cn','org','ou','email','country','state','city','keyFile','csrFile','existingKey','csrFile2','keySize','ecCurve'].forEach(id => {
  const el = $(id);
  if (el) el.addEventListener('input', liveUpdate);
});