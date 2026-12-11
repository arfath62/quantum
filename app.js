const $ = (id) => document.getElementById(id);
const state = { keys: [], signFile: null, verifyFile: null, sigFile: null, pendingKey: null, toastTimer: null };
const STORAGE_KEY = 'quantumx-v1';
const MAX_FILE = 100 * 1024 * 1024;

function fromB64(value) { const binary = atob(value); return Uint8Array.from(binary, c => c.charCodeAt(0)); }
function toB64(bytes) { let binary = ''; for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(binary); }
function formatBytes(n) { if (n < 1024) return `${n} B`; if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`; return `${(n / 1048576).toFixed(2)} MB`; }
function safeName(name) { return name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 160) || 'package'; }
function stateLoad() { try { const saved = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || '{}'); state.keys = Array.isArray(saved.keys) ? saved.keys : []; window.sessionStats = { signed: 0, verified: 0, valid: 0, invalid: 0, ...(saved.stats || {}) }; window.sessionActivity = Array.isArray(saved.activity) ? saved.activity.slice(0, 8) : []; } catch { state.keys = []; window.sessionStats = { signed: 0, verified: 0, valid: 0, invalid: 0 }; window.sessionActivity = []; } }
function stateSave() { sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ keys: state.keys, stats: window.sessionStats, activity: window.sessionActivity })); }
function flash(message) { const toast = $('toast'); toast.textContent = message; toast.classList.add('show'); clearTimeout(state.toastTimer); state.toastTimer = setTimeout(() => toast.classList.remove('show'), 2800); }
function download(filename, value, type = 'application/json') { const blob = value instanceof Blob ? value : new Blob([typeof value === 'string' ? value : JSON.stringify(value, null, 2)], { type }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1200); }
function prettyDate(time) { return new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' }).format(new Date(time)); }
function keyFingerprint(pub) { return crypto.subtle.digest('SHA-256', fromB64(pub)).then(buf => Array.from(new Uint8Array(buf)).map(n => n.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{1,4}/g).slice(0, 8).join(' ')); }
function displayName(name, length = 34) { return name.length > length ? `${name.slice(0, length - 1)}…` : name; }

async function api(path, form) {
  const response = await fetch(path, { method: 'POST', body: form });
  let result;
  try { result = await response.json(); } catch { result = {}; }
  if (!response.ok) throw new Error(result.detail || `Verifier returned ${response.status}`);
  return result;
}
async function apiPackage(path, file, headers = {}) {
  const response = await fetch(path, { method: 'POST', body: file, headers: { 'Content-Type': 'application/octet-stream', 'X-QX-File-Name': toB64(new TextEncoder().encode(file.name)), ...headers } });
  let result;
  try { result = await response.json(); } catch { result = {}; }
  if (!response.ok) throw new Error(result.detail || `Verifier returned ${response.status}`);
  return result;
}

function setRuntime(online, label) { const status = document.querySelector('.runtime-status'); status.classList.toggle('offline', !online); $('runtime-label').textContent = label; }
async function checkRuntime() {
  try { const r = await fetch('/api/health', { cache: 'no-store' }); if (!r.ok) throw new Error(); const d = await r.json(); setRuntime(true, d.algorithm || 'ML-DSA-65 ready'); }
  catch { setRuntime(false, 'Verifier unavailable'); $('sign-button').disabled = true; $('verify-button').disabled = true; flash('Start QuantumX using the run instructions in README.md.'); }
}

function renderKeys() {
  const list = $('key-list'); list.innerHTML = ''; $('key-empty').classList.toggle('hidden', state.keys.length > 0);
  const select = $('sign-key-select'); const current = select.value; select.innerHTML = '<option value="">Choose a key from your vault</option>';
  state.keys.forEach(key => {
    const option = document.createElement('option'); option.value = key.id; option.textContent = `${key.name} · ${key.fingerprint.slice(0, 14)}…`; select.append(option);
    const row = document.createElement('div'); row.className = 'key-row';
    const mark = document.createElement('span'); mark.className = 'key-row-mark'; mark.textContent = '⌑';
    const main = document.createElement('span'); main.className = 'key-row-main';
    const strong = document.createElement('strong'); strong.textContent = key.name;
    const code = document.createElement('code'); code.textContent = `${key.fingerprint} · ML-DSA-65`;
    const exportButton = document.createElement('button'); exportButton.className = 'key-row-action'; exportButton.textContent = 'Export'; exportButton.onclick = () => download(`${safeName(key.name)}.qxkey`, { algorithm: 'ML-DSA-65', format: 'raw-seed-base64', private_key: key.privateKey, public_key: key.publicKey, fingerprint: key.fingerprint });
    main.append(strong, code); row.append(mark, main, exportButton); list.append(row);
  });
  if (state.keys.some(k => k.id === current)) select.value = current;
  $('key-count').textContent = String(state.keys.length); $('key-stat').textContent = String(state.keys.length).padStart(2, '0');
  syncActions();
}
function renderActivity() {
  const target = $('activity-list'); target.innerHTML = '';
  if (!window.sessionActivity.length) { target.innerHTML = '<div class="empty-activity"><span class="empty-icon">⌁</span><span>Your signing and verification activity will appear here.</span></div>'; }
  window.sessionActivity.slice(0, 4).forEach(item => {
    const row = document.createElement('div'); row.className = 'activity-row'; const mark = document.createElement('span'); mark.className = `activity-mark${item.ok ? '' : ' bad'}`; mark.textContent = item.ok ? (item.type === 'sign' ? '↗' : '✓') : '×';
    const copy = document.createElement('span'); copy.className = 'activity-copy'; const strong = document.createElement('strong'); strong.textContent = item.name; const detail = document.createElement('span'); detail.textContent = item.detail; copy.append(strong, detail);
    const time = document.createElement('span'); time.className = 'activity-time'; time.textContent = prettyDate(item.at); row.append(mark, copy, time); target.append(row);
  });
  $('signed-count').textContent = String(window.sessionStats.signed).padStart(2, '0'); $('verified-count').textContent = String(window.sessionStats.verified).padStart(2, '0'); const checks = window.sessionStats.valid + window.sessionStats.invalid; $('integrity-count').innerHTML = checks ? (Math.round(window.sessionStats.valid * 100 / checks) + '<span class="stat-unit">%</span>') : '—'; $('integrity-note').textContent = checks ? (window.sessionStats.valid + ' of ' + checks + ' signatures valid') : 'No checks run yet';
}
function record(item) { window.sessionActivity.unshift({ ...item, at: Date.now() }); window.sessionActivity = window.sessionActivity.slice(0, 8); stateSave(); renderActivity(); }
function syncActions() { $('sign-button').disabled = !state.signFile || !$('sign-key-select').value || !$('runtime-label').textContent.includes('ready'); $('verify-button').disabled = !state.verifyFile || !state.sigFile || !$('runtime-label').textContent.includes('ready'); }

function setFile(kind, file) {
  if (!file) return;
  if (kind === 'sign' || kind === 'verify') {
    if (file.size > MAX_FILE) { flash('This file exceeds the 100 MB limit.'); return; }
    if (kind === 'sign') { state.signFile = file; $('sign-dropzone').classList.add('hidden'); const view = $('sign-selected'); view.classList.remove('hidden'); view.innerHTML = `<span class="file-chip-icon">▤</span><span class="selected-file-name" title="${safeName(file.name)}"></span><span class="selected-file-size">${formatBytes(file.size)}</span><button class="remove-file" aria-label="Remove file">×</button>`; view.querySelector('.selected-file-name').textContent = file.name; view.querySelector('.remove-file').onclick = () => { state.signFile = null; $('sign-file').value = ''; view.classList.add('hidden'); $('sign-dropzone').classList.remove('hidden'); $('sign-result').classList.add('hidden'); syncActions(); }; }
    else { state.verifyFile = file; $('verify-file-label').textContent = displayName(file.name, 20); $('verify-file-zone').classList.add('picked'); }
  } else { state.sigFile = file; $('sig-file-label').textContent = displayName(file.name, 20); $('sig-file-zone').classList.add('picked'); }
  if (kind === 'verify' || kind === 'sig') { const zone = kind === 'verify' ? 'verify-file-zone' : 'sig-file-zone'; $(zone).style.borderColor = '#556d49'; }
  syncActions();
}

function initPickers() {
  document.querySelectorAll('[data-pick]').forEach(button => button.addEventListener('click', e => { e.preventDefault(); $(button.dataset.pick).click(); }));
  $('sign-file').addEventListener('change', e => setFile('sign', e.target.files[0])); $('verify-file').addEventListener('change', e => setFile('verify', e.target.files[0])); $('sig-file').addEventListener('change', e => setFile('sig', e.target.files[0]));
  const zone = $('sign-dropzone'); zone.addEventListener('click', e => { if (!e.target.closest('button')) $('sign-file').click(); });
  [zone, $('verify-file-zone'), $('sig-file-zone')].forEach((el, index) => { el.addEventListener('dragover', e => { e.preventDefault(); el.classList.add('drag-over'); }); el.addEventListener('dragleave', () => el.classList.remove('drag-over')); el.addEventListener('drop', e => { e.preventDefault(); el.classList.remove('drag-over'); setFile(['sign', 'verify', 'sig'][index], e.dataTransfer.files[0]); }); });
  $('sign-key-select').addEventListener('change', syncActions);
}

function openKeyModal() { $('key-modal').classList.remove('hidden'); $('confirm-keygen').focus(); }
function closeKeyModal() { $('key-modal').classList.add('hidden'); }
async function generateKey() {
  const button = $('confirm-keygen'); button.classList.add('loading'); button.disabled = true;
  try {
    const data = await api('/api/keys', new FormData()); const fingerprint = await keyFingerprint(data.public_key);
    state.pendingKey = { id: crypto.randomUUID(), name: `Signing key ${String(state.keys.length + 1).padStart(2, '0')}`, publicKey: data.public_key, privateKey: data.private_key, fingerprint, algorithm: 'ML-DSA-65', createdAt: Date.now() };
    closeKeyModal(); $('new-key-fingerprint').textContent = fingerprint; $('export-modal').classList.remove('hidden');
  } catch (err) { flash(err.message || 'Could not generate the keypair.'); }
  finally { button.classList.remove('loading'); button.disabled = false; }
}
function finishKey() { if (!state.pendingKey) return; state.keys.unshift(state.pendingKey); state.pendingKey = null; stateSave(); renderKeys(); $('export-modal').classList.add('hidden'); flash('ML-DSA-65 keypair added to your session vault.'); }

async function signPackage() {
  const key = state.keys.find(k => k.id === $('sign-key-select').value); if (!key || !state.signFile) return;
  const button = $('sign-button'); button.classList.add('loading'); button.disabled = true; button.querySelector('span').textContent = 'Signing package…'; $('sign-result').classList.add('hidden');
  try {
    const result = await apiPackage('/api/sign', state.signFile, { 'X-QX-Private-Key': key.privateKey, 'X-QX-Public-Key': key.publicKey }); const signature = result.signature_file;
    window.sessionStats.signed += 1; stateSave(); renderActivity(); record({ type: 'sign', name: state.signFile.name, detail: `Signed with ${key.name}`, ok: true });
    const panel = $('sign-result'); panel.classList.remove('hidden'); panel.innerHTML = `<div class="result-title"><span>✓</span> Package signed successfully</div><div class="result-sub">${formatBytes(result.signature_size)} detached signature · ML-DSA-65</div><a class="download-link" href="#" id="download-signature">↓ &nbsp; Download ${safeName(state.signFile.name)}.qxsig</a>`;
    $('download-signature').onclick = e => { e.preventDefault(); download(`${safeName(state.signFile.name)}.qxsig`, signature); };
    $('sign-step-two').classList.add('done'); flash('Signature created. Download the .qxsig sidecar to verify later.');
  } catch (err) { flash(err.message || 'Signing failed.'); }
  finally { button.classList.remove('loading'); button.querySelector('span').textContent = 'Generate signature'; syncActions(); }
}

async function verifyPackage() {
  if (!state.verifyFile || !state.sigFile) return; const button = $('verify-button'); button.classList.add('loading'); button.disabled = true; button.innerHTML = '<span class="verify-button-icon">◎</span>Checking signature…'; $('verify-result').classList.add('hidden');
  let label = state.verifyFile.name, ok = false, detail = 'Signature could not be verified.';
  try {
    const sig = JSON.parse(await state.sigFile.text()); const signatureHeader = toB64(new TextEncoder().encode(JSON.stringify(sig)));
    const result = await apiPackage('/api/verify', state.verifyFile, { 'X-QX-Signature-File': signatureHeader }); ok = result.valid; label = result.file_name || label; detail = result.valid ? `ML-DSA-65 signature is valid · SHA-256 ${result.sha256.slice(0, 16)}…` : (result.reason || 'Signature is invalid. The file may have changed after it was signed.');
  } catch (err) { detail = err.message || 'Could not read this signature file.'; }
  window.sessionStats.verified += 1; if (ok) window.sessionStats.valid += 1; else window.sessionStats.invalid += 1; stateSave(); record({ type: 'verify', name: label, detail: ok ? 'Authenticity confirmed · ML-DSA-65' : 'Integrity check failed', ok });
  const resultPanel = $('verify-result'); resultPanel.className = `verify-result ${ok ? 'success' : 'failure'}`; resultPanel.innerHTML = `<div class="result-title"><span>${ok ? '✓' : '×'}</span>${ok ? 'Authentic package' : 'Verification failed'}</div><div class="result-sub"></div>`; resultPanel.querySelector('.result-sub').textContent = detail;
  button.classList.remove('loading'); button.innerHTML = '<span class="verify-button-icon">◎</span>Verify integrity<span class="button-arrow">→</span>'; syncActions();
}

function wireModals() {
  $('generate-key-button').onclick = openKeyModal; $('empty-generate').onclick = openKeyModal; $('close-key-modal').onclick = closeKeyModal; $('cancel-key-modal').onclick = closeKeyModal; $('confirm-keygen').onclick = generateKey; $('finish-key-export').onclick = finishKey;
  $('close-export-modal').onclick = () => { $('export-modal').classList.add('hidden'); state.pendingKey = null; flash('Keypair discarded. Generate a new pair to continue.'); };
  $('download-private-key').onclick = () => { if (!state.pendingKey) return; download(`${safeName(state.pendingKey.name)}.qxkey`, { algorithm: 'ML-DSA-65', format: 'raw-seed-base64', private_key: state.pendingKey.privateKey, public_key: state.pendingKey.publicKey, fingerprint: state.pendingKey.fingerprint }); };
  $('download-public-key').onclick = () => { if (!state.pendingKey) return; download(`${safeName(state.pendingKey.name)}.qxpub`, { algorithm: 'ML-DSA-65', format: 'raw-base64', public_key: state.pendingKey.publicKey, fingerprint: state.pendingKey.fingerprint }); };
  $('import-key-button').onclick = () => $('import-key-file').click();
  $('import-key-file').addEventListener('change', async e => {
    const file = e.target.files[0]; e.target.value = ''; if (!file) return;
    try {
      const record = JSON.parse(await file.text());
      if (record.algorithm !== 'ML-DSA-65' || record.format !== 'raw-seed-base64' || typeof record.private_key !== 'string') throw new Error('Choose a QuantumX .qxkey private-key export.');
      const form = new FormData(); form.append('private_key', record.private_key);
      const keypair = await api('/api/keys/import', form); const fingerprint = await keyFingerprint(keypair.public_key);
      if (record.public_key && record.public_key !== keypair.public_key) throw new Error('The public and private keys in this export do not match.');
      if (state.keys.some(key => key.fingerprint === fingerprint)) { flash('That key is already in your session vault.'); return; }
      const rawName = file.name.replace(/\.qxkey$/i, '').replace(/\.json$/i, '');
      state.keys.unshift({ id: crypto.randomUUID(), name: rawName || `Imported key ${state.keys.length + 1}`, publicKey: keypair.public_key, privateKey: keypair.private_key, fingerprint, algorithm: 'ML-DSA-65', createdAt: Date.now() });
      stateSave(); renderKeys(); flash('Private key imported into this browser session.');
    } catch (err) { flash(err.message || 'Could not import this key file.'); }
  });
  $('key-modal').addEventListener('click', e => { if (e.target === $('key-modal')) closeKeyModal(); });
  $('help-button').onclick = () => flash('ML-DSA-65 is standardized in FIPS 204. Keys and activity stay in this browser session.');
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeKeyModal(); if (!$('export-modal').classList.contains('hidden')) { $('export-modal').classList.add('hidden'); state.pendingKey = null; } } });
  $('sign-button').onclick = signPackage; $('verify-button').onclick = verifyPackage;
}

stateLoad(); initPickers(); wireModals(); renderKeys(); renderActivity(); checkRuntime();
