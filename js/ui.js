/**
 * Aegis Authenticator — UI controller.
 * Handles the lock screen, live code generation, account management,
 * QR scanning, encrypted backups, and settings.
 */
import { generateTOTP, secondsLeft, parseOtpAuthUri, buildOtpAuthUri, base32Decode, generateSecret } from './totp.js';
import * as vault from './vault.js';
import { slowDown, deriveKey, fromBase64 } from './crypto.js';
import { icon } from './icons.js';
import { parseImportText } from './import.js';
import * as gdrive from './google.js';

const $ = (sel) => document.querySelector(sel);

const state = {
  unlocked: false,
  key: null,            // CryptoKey for the current session
  sessionPasscode: '',  // in-memory only, needed to re-encrypt on save
  accounts: [],
  search: '',
  autoLock: localStorage.getItem('aauth.autoLock') === '1',
  theme: localStorage.getItem('aauth.theme') || 'auto',
  scanner: null,
  failedAttempts: 0,
  gdrive: {
    clientId: localStorage.getItem('aauth.gdrive.clientId') || '',
    refreshToken: localStorage.getItem('aauth.gdrive.refreshToken') || '',
    email: localStorage.getItem('aauth.gdrive.email') || '',
    accessToken: '',
    expiresAt: 0,
  },
};

/* =====================================================================
 * Boot
 * ===================================================================== */
export async function initApp() {
  applyTheme();
  wireStaticEvents();
  wireSettings();

  // Process a Google OAuth redirect if we just came back from sign-in
  await handleOAuthCallback();

  if (vault.vaultExists()) {
    showLockScreen(false);
  } else {
    showLockScreen(true);
  }
}

function applyTheme() {
  const effective = state.theme === 'dark'
    || (state.theme === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = effective ? 'dark' : 'light';
  $('#themeToggle').checked = effective;
}

/* =====================================================================
 * Lock screen
 * ===================================================================== */
function showLockScreen(creating) {
  state.unlocked = false;
  state.key = null;
  state.sessionPasscode = '';
  state.accounts = [];
  state.failedAttempts = 0;
  $('#app').classList.add('hidden');
  $('#lockScreen').classList.remove('hidden');
  $('#lockPasscode2').classList.toggle('hidden', !creating);
  $('#lockSubmit').textContent = creating ? 'Create vault' : 'Unlock';
  $('#lockSubtitle').textContent = creating
    ? 'No vault exists yet. Choose a 4-digit passcode — it encrypts every secret and cannot be recovered if forgotten.'
    : 'Your vault is encrypted with a key derived from your 4-digit passcode.';
  $('#resetVaultBtn').classList.toggle('hidden', creating);
  $('#lockError').classList.add('hidden');
  clearPasscode($('#lockPasscode'));
  clearPasscode($('#lockPasscode2'));
  focusFirstDigit($('#lockPasscode'));
}

/** Clear all digit inputs inside a passcode group. */
function clearPasscode(group) {
  group.querySelectorAll('.pass-digit').forEach((d) => { d.value = ''; });
}

/** Collect the 4 digits from a passcode group into a string. */
function readPasscode(group) {
  return Array.from(group.querySelectorAll('.pass-digit'))
    .map((d) => d.value)
    .join('');
}

/** Focus the first empty digit (or the last one if all filled). */
function focusFirstDigit(group) {
  const digits = group.querySelectorAll('.pass-digit');
  for (const d of digits) {
    if (!d.value) { d.focus(); return; }
  }
  digits[digits.length - 1].focus();
}

/** Auto-advance to the next digit once one is filled; handle backspace. */
function wirePasscodeDigits(group) {
  const digits = group.querySelectorAll('.pass-digit');
  digits.forEach((d, i) => {
    d.addEventListener('input', () => {
      d.value = d.value.replace(/\D/g, '').slice(-1);
      if (d.value && i < digits.length - 1) digits[i + 1].focus();
    });
    d.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !d.value && i > 0) {
        digits[i - 1].focus();
      }
    });
  });
}

function wireStaticEvents() {
  $('#lockForm').addEventListener('submit', handleLockSubmit);
  wirePasscodeDigits($('#lockPasscode'));
  wirePasscodeDigits($('#lockPasscode2'));
  $('#resetVaultBtn').addEventListener('click', () => {
    if (confirm('Delete this vault permanently? All accounts will be lost. This cannot be undone.')) {
      vault.destroyVault();
      showLockScreen(true);
    }
  });

  $('#addBtn').addEventListener('click', openAddModal);
  $('#search').addEventListener('input', (e) => {
    state.search = e.target.value.trim().toLowerCase();
    renderAccounts();
  });

  const menuBtn = $('#menuBtn');
  menuBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    $('#menuPopup').classList.toggle('hidden');
  });
  document.addEventListener('click', () => $('#menuPopup').classList.add('hidden'));
  $('#menuPopup').addEventListener('click', (e) => {
    const action = e.target.dataset.action;
    if (action === 'export') exportBackup();
    if (action === 'import') $('#fileInput').click();
    if (action === 'importCodes') $('#importInput').click();
    if (action === 'settings') openSettings();
    if (action === 'lock') doLock();
  });

  document.getElementById('fileInput').addEventListener('change', handleImportFile);
  document.getElementById('importInput').addEventListener('change', handleImportCodesFile);

  document.querySelectorAll('[data-close]').forEach((el) =>
    el.addEventListener('click', () => closeModal(el.dataset.close))
  );

  // Add-account modal wiring
  document.querySelectorAll('.tab').forEach((tab) =>
    tab.addEventListener('click', () => switchTab(tab.dataset.tab))
  );
  $('#addConfirm').addEventListener('click', handleAddConfirm);
  $('#manGenerate').addEventListener('click', () => {
    $('#manSecret').value = generateSecret();
  });
  $('#scanStart').addEventListener('click', startScanning);
  $('#scanStop').addEventListener('click', stopScanning);
}

async function handleLockSubmit(e) {
  e.preventDefault();
  const errorEl = $('#lockError');
  errorEl.classList.add('hidden');

  const passcode = readPasscode($('#lockPasscode'));
  const creating = vault.vaultExists() === false;

  // A passcode must be exactly 4 digits.
  if (!/^\d{4}$/.test(passcode)) {
    shakePasscode($('#lockPasscode'));
    return showLockError('Enter a 4-digit passcode.');
  }

  if (creating) {
    const passcode2 = readPasscode($('#lockPasscode2'));
    if (!/^\d{4}$/.test(passcode2)) {
      shakePasscode($('#lockPasscode2'));
      return showLockError('Enter a 4-digit passcode to confirm.');
    }
    if (passcode !== passcode2) {
      shakePasscode($('#lockPasscode2'));
      return showLockError('Passcodes do not match.');
    }
    const btn = $('#lockSubmit');
    btn.disabled = true;
    btn.textContent = 'Creating…';
    try {
      await vault.createVault(passcode, []);
      await enterVault(passcode);
    } catch (err) {
      showLockError('Could not create vault. Please try again.');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Create vault';
    }
    return;
  }

  const btn = $('#lockSubmit');
  btn.disabled = true;
  btn.textContent = 'Unlocking…';
  try {
    const data = await vault.unlockVault(passcode);
    state.failedAttempts = 0;
    state.sessionPasscode = passcode;
    await enterVault(passcode, data.accounts ?? []);
  } catch {
    state.failedAttempts += 1;
    await slowDown(state.failedAttempts);
    shakePasscode($('#lockPasscode'));
    showLockError(state.failedAttempts >= 5
      ? `Wrong passcode. ${30 * state.failedAttempts}s before you can try again.`
      : 'Wrong passcode.');
    clearPasscode($('#lockPasscode'));
    focusFirstDigit($('#lockPasscode'));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Unlock';
  }
}

/** Visual shake on a wrong passcode. */
function shakePasscode(group) {
  group.querySelectorAll('.pass-digit').forEach((d) => {
    d.classList.remove('shake');
    // Force reflow so the animation can restart
    void d.offsetWidth;
    d.classList.add('shake');
  });
}

function showLockError(msg) {
  const el = $('#lockError');
  el.textContent = msg;
  el.classList.remove('hidden');
}

async function enterVault(passcode, accounts) {
  const blob = vault.getVaultBlob();
  const data = await vault.unlockVault(passcode);
  state.accounts = data.accounts ?? accounts ?? [];
  state.key = await deriveKey(passcode, fromBase64(blob.salt));
  state.sessionPasscode = passcode;
  state.unlocked = true;
  $('#lockScreen').classList.add('hidden');
  $('#app').classList.remove('hidden');
  $('#search').value = '';
  state.search = '';
  renderAccounts();
  requestAnimationFrame(tick);
  $('#autoLockToggle').checked = state.autoLock;
}

function doLock() {
  if (state.scanner) stopScanning();
  showLockScreen(false);
  toast('Vault locked');
}

/* =====================================================================
 * Code generation loop
 * ===================================================================== */
const codeCache = new Map(); // accountId -> { windowKey, code }

async function tick() {
  if (!state.unlocked) return;
  const now = Date.now();
  for (const acct of state.accounts) {
    const windowKey = Math.floor(now / (acct.period * 1000));
    let entry = codeCache.get(acct.id);
    if (!entry || entry.windowKey !== windowKey) {
      try {
        const code = await generateTOTP(base32Decode(acct.secret), {
          timeMs: now, period: acct.period, digits: acct.digits, algorithm: acct.algorithm,
        });
        codeCache.set(acct.id, { windowKey, code });
        acct._code = code;
      } catch {
        acct._code = '—';
      }
    }
  }
  renderCodes();
  requestAnimationFrame(tick);
}

function renderCodes() {
  const now = Date.now();
  document.querySelectorAll('.account-card').forEach((card) => {
    const id = card.dataset.id;
    const acct = state.accounts.find((a) => a.id === id);
    if (!acct) return;
    card.querySelector('.code').textContent = acct._code ?? '—';
    const left = secondsLeft(now, acct.period);
    card.querySelector('.time-left').textContent = `${left}s`;
    const ring = card.querySelector('.ring-fg');
    const r = 9;
    const circ = 2 * Math.PI * r;
    ring.style.strokeDasharray = circ;
    ring.style.strokeDashoffset = circ * (1 - left / acct.period);
    ring.style.stroke = left <= 5 ? 'var(--danger)' : 'var(--accent)';
  });
}

/* =====================================================================
 * Account rendering
 * ===================================================================== */
function renderAccounts() {
  const grid = $('#accountGrid');
  const empty = $('#emptyState');
  const filtered = state.accounts.filter((a) =>
    !state.search ||
    a.account.toLowerCase().includes(state.search) ||
    (a.issuer ?? '').toLowerCase().includes(state.search)
  );

  empty.classList.toggle('hidden', filtered.length > 0);
  grid.innerHTML = '';

  for (const acct of filtered) {
    const el = document.createElement('div');
    el.className = 'account-card';
    el.dataset.id = acct.id;
    el.innerHTML = `
      <div class="card-head">
        <div class="card-icon">${escapeHtml((acct.issuer || '?').charAt(0).toUpperCase())}</div>
        <div class="card-title">
          <div class="card-name">${escapeHtml(acct.account)}</div>
          <div class="card-issuer">${escapeHtml(acct.issuer || 'Unknown issuer')}</div>
        </div>
      </div>
      <div class="card-code-row">
        <span class="code">—</span>
        <button class="copy-btn" data-copy title="Copy code">${icon('copy', 17)}</button>
      </div>
      <div class="card-foot">
        <svg class="progress-ring" viewBox="0 0 22 22">
          <circle class="ring-bg" cx="11" cy="11" r="9"></circle>
          <circle class="ring-fg" cx="11" cy="11" r="9"></circle>
        </svg>
        <span class="time-left">30s</span>
      </div>`;
    el.addEventListener('click', (e) => {
      if (e.target.closest('.copy-btn')) return;
      openDetail(acct.id);
    });
    el.querySelector('.copy-btn').addEventListener('click', async (e) => {
      e.stopPropagation();
      const code = state.accounts.find((a) => a.id === acct.id)._code;
      if (code) {
        await navigator.clipboard.writeText(code);
        toast('Code copied');
      }
    });
    grid.appendChild(el);
  }
  renderCodes();
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

/* =====================================================================
 * Add account modal
 * ===================================================================== */
function openAddModal() {
  $('#addError').classList.add('hidden');
  $('#manSecret').value = '';
  $('#manName').value = '';
  $('#manIssuer').value = '';
  $('#uriInput').value = '';
  switchTab('scan');
  $('#addModal').classList.remove('hidden');
}

function closeModal(id) {
  if (id === 'addModal') stopScanning();
  $('#' + id).classList.add('hidden');
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach((p) =>
    p.classList.toggle('hidden', p.dataset.panel !== name)
  );
  if (name !== 'scan') stopScanning();
}

async function handleAddConfirm() {
  const errorEl = $('#addError');
  errorEl.classList.add('hidden');

  let account = null;
  const active = document.querySelector('.tab.active').dataset.tab;

  if (active === 'uri') {
    account = parseOtpAuthUri($('#uriInput').value);
    if (!account) return showAddError('Not a valid otpauth:// URI.');
  } else if (active === 'manual') {
    const secret = $('#manSecret').value.trim().replace(/\s/g, '').toUpperCase();
    if (!/^[A-Z2-7]+$/.test(secret)) return showAddError('Secret must be valid Base32 (A–Z, 2–7).');
    const name = $('#manName').value.trim() || 'Account';
    account = {
      issuer: $('#manIssuer').value.trim(),
      account: name,
      secret,
      algorithm: $('#manAlgo').value,
      digits: parseInt($('#manDigits').value, 10),
      period: parseInt($('#manPeriod').value, 10) || 30,
    };
  }

  if (!account) return showAddError('Scan a QR code first, or pick another tab.');

  // Deduplicate: same issuer + account
  if (state.accounts.some((a) => a.issuer === account.issuer && a.account === account.account)) {
    return showAddError('An account with this issuer and name already exists.');
  }

  account.id = crypto.randomUUID();
  state.accounts.push(account);
  await persist();
  closeModal('addModal');
  renderAccounts();
  toast(`Added ${account.account}`);
}

function showAddError(msg) {
  const el = $('#addError');
  el.textContent = msg;
  el.classList.remove('hidden');
}

/* =====================================================================
 * QR scanning
 * ===================================================================== */
async function startScanning() {
  const errorEl = $('#addError');
  errorEl.classList.add('hidden');
  if (!('BarcodeDetector' in window)) {
    return showAddError('QR scanning needs a Chromium-based browser (Chrome, Edge). Use the Manual or URI tab instead.');
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    const video = $('#scanVideo');
    video.srcObject = stream;
    video.classList.remove('hidden');
    $('#scanHint').classList.add('hidden');
    $('#scanStart').classList.add('hidden');
    $('#scanStop').classList.remove('hidden');

    const detector = new BarcodeDetector({ formats: ['qr_code'] });
    state.scanner = setInterval(async () => {
      try {
        const codes = await detector.detect(video);
        for (const c of codes) {
          const text = c.rawValue;
          if (text && text.startsWith('otpauth://')) {
            const acct = parseOtpAuthUri(text);
            if (acct) {
              acct.id = crypto.randomUUID();
              state.accounts.push(acct);
              await persist();
              stopScanning();
              closeModal('addModal');
              renderAccounts();
              toast(`Added ${acct.account}`);
              return;
            }
          }
        }
      } catch { /* frame not ready */ }
    }, 700);
  } catch (err) {
    showAddError('Camera access was denied or is unavailable. Use the Manual or URI tab.');
  }
}

function stopScanning() {
  if (state.scanner) {
    clearInterval(state.scanner);
    state.scanner = null;
  }
  const video = $('#scanVideo');
  if (video.srcObject) {
    video.srcObject.getTracks().forEach((t) => t.stop());
    video.srcObject = null;
  }
  video.classList.add('hidden');
  $('#scanHint').classList.remove('hidden');
  $('#scanStart').classList.remove('hidden');
  $('#scanStop').classList.add('hidden');
}

/* =====================================================================
 * Account detail modal
 * ===================================================================== */
function openDetail(id) {
  const acct = state.accounts.find((a) => a.id === id);
  if (!acct) return;
  $('#detailTitle').textContent = acct.account;
  $('#detailBody').innerHTML = `
    <div class="detail-code">${acct._code ?? '—'}</div>
    <div class="detail-row"><span class="label">Issuer</span><span class="value">${escapeHtml(acct.issuer || '—')}</span></div>
    <div class="detail-row"><span class="label">Secret</span>
      <span class="value"><span id="secretValue">${escapeHtml(acct.secret.replace(/./g, '•'))}</span> <button id="toggleSecret" class="btn btn-ghost btn-icon" title="Reveal / hide">${icon('eye', 17)}</button></span></div>
    <div class="detail-row"><span class="label">Algorithm</span><span class="value">${acct.algorithm} · ${acct.digits} digits · ${acct.period}s</span></div>
    <div style="margin-top:16px"><div class="qr-box" id="qrBox"></div></div>
    <div class="detail-actions">
      <button id="copyCodeDetail" class="btn btn-primary">${icon('copy', 15)} Copy code</button>
      <button id="editAccount" class="btn">${icon('pencil', 15)} Edit</button>
      <button id="deleteAccount" class="btn btn-danger">${icon('trash', 15)} Delete</button>
    </div>`;
  drawQr(buildOtpAuthUri(acct), 'qrBox');

  $('#toggleSecret').addEventListener('click', () => {
    const span = $('#secretValue');
    span.textContent = acct._secretHidden ? acct.secret : acct.secret.replace(/./g, '•');
    acct._secretHidden = !acct._secretHidden;
  });
  acct._secretHidden = true;
  $('#copyCodeDetail').addEventListener('click', async () => {
    if (acct._code) await navigator.clipboard.writeText(acct._code);
    toast('Code copied');
  });
  $('#editAccount').addEventListener('click', () => openEdit(acct));
  $('#deleteAccount').addEventListener('click', async () => {
    if (!confirm(`Delete "${acct.account}"?`)) return;
    state.accounts = state.accounts.filter((a) => a.id !== id);
    codeCache.delete(id);
    await persist();
    closeModal('detailModal');
    renderAccounts();
    toast('Account deleted');
  });
  $('#detailModal').classList.remove('hidden');
}

function openEdit(acct) {
  closeModal('detailModal');
  $('#detailTitle').textContent = 'Edit account';
  $('#detailBody').innerHTML = `
    <label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--text-dim);margin-bottom:12px">Account name
      <input id="editName" type="text" value="${escapeHtml(acct.account)}" /></label>
    <label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--text-dim);margin-bottom:12px">Issuer
      <input id="editIssuer" type="text" value="${escapeHtml(acct.issuer || '')}" /></label>
    <div class="row-3">
      <label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--text-dim)">Digits
        <select id="editDigits">
          <option value="6" ${acct.digits === 6 ? 'selected' : ''}>6</option>
          <option value="8" ${acct.digits === 8 ? 'selected' : ''}>8</option>
        </select></label>
      <label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--text-dim)">Period (s)
        <input id="editPeriod" type="number" min="10" max="240" value="${acct.period}" /></label>
      <label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--text-dim)">Algorithm
        <select id="editAlgo">
          ${['SHA1', 'SHA256', 'SHA512'].map((a) => `<option ${acct.algorithm === a ? 'selected' : ''}>${a}</option>`).join('')}
        </select></label>
    </div>
    <div class="detail-actions">
      <button id="editCancel" class="btn">Cancel</button>
      <button id="editSave" class="btn btn-primary">Save</button>
    </div>`;
  $('#detailModal').classList.remove('hidden');
  $('#editCancel').addEventListener('click', () => openDetail(acct.id));
  $('#editSave').addEventListener('click', async () => {
    acct.account = $('#editName').value.trim() || acct.account;
    acct.issuer = $('#editIssuer').value.trim();
    acct.digits = parseInt($('#editDigits').value, 10);
    acct.period = Math.min(240, Math.max(10, parseInt($('#editPeriod').value, 10) || 30));
    acct.algorithm = $('#editAlgo').value;
    codeCache.delete(acct.id);
    await persist();
    renderAccounts();
    openDetail(acct.id);
    toast('Account updated');
  });
}

/* =====================================================================
 * QR rendering (vendored qrcode-generator)
 * ===================================================================== */
function drawQr(text, containerId) {
  const box = document.getElementById(containerId);
  if (!box || typeof qrcode !== 'function') return;
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const count = qr.getModuleCount();
  const canvas = document.createElement('canvas');
  const scale = 6;
  canvas.width = canvas.height = count * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) ctx.fillRect(c * scale, r * scale, scale, scale);
    }
  }
  box.appendChild(canvas);
}

/* =====================================================================
 * Persistence & backups
 * ===================================================================== */
async function persist() {
  await vault.saveVault(state.sessionPasscode, state.accounts);
}

async function exportBackup() {
  const blob = { app: 'aegis-authenticator', version: 1, exportedAt: new Date().toISOString(), vault: vault.getVaultBlob() };
  const data = JSON.stringify(blob, null, 2);
  const url = URL.createObjectURL(new Blob([data], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `aegis-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast('Backup exported — keep it safe with your passcode');
}

async function handleImportFile(e) {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const backupVault = parsed.vault ?? parsed;
    const passcode = prompt('Enter your 4-digit passcode to import the backup:');
    if (!passcode) return;
    if (!/^\d{4}$/.test(passcode)) {
      toast('Import failed — passcode must be 4 digits');
      return;
    }
    const data = await vault.importVaultBlob(passcode, backupVault);
    state.accounts = data.accounts ?? [];
    await enterVault(passcode, data.accounts ?? []);
    renderAccounts();
    toast('Backup imported');
  } catch {
    toast('Import failed — wrong passcode or invalid backup file');
  }
}

/** Import accounts from another authenticator's export file. */
async function handleImportCodesFile(e) {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  try {
    const text = await file.text();
    const { accounts, skipped } = parseImportText(text);
    if (accounts.length === 0) {
      toast('No valid accounts found in that file');
      return;
    }
    const existing = new Set(state.accounts.map((a) => `${a.issuer}|${a.account}`));
    const fresh = accounts.filter((a) => !existing.has(`${a.issuer}|${a.account}`));
    if (fresh.length === 0) {
      toast('All accounts are already in the vault');
      return;
    }
    const note = skipped ? ` (${skipped} invalid line(s) skipped)` : '';
    if (!confirm(`Import ${fresh.length} account(s) from ${file.name}${note}?`)) return;
    state.accounts.push(...fresh);
    await persist();
    renderAccounts();
    toast(`Imported ${fresh.length} account(s)`);
  } catch (err) {
    toast('Import failed — unreadable or unsupported file');
  }
}

/* =====================================================================
 * Google backup (OAuth PKCE + Drive)
 * ===================================================================== */
function saveGdriveState() {
  localStorage.setItem('aauth.gdrive.clientId', state.gdrive.clientId);
  localStorage.setItem('aauth.gdrive.refreshToken', state.gdrive.refreshToken);
  localStorage.setItem('aauth.gdrive.email', state.gdrive.email);
}

function clearGdriveState() {
  localStorage.removeItem('aauth.gdrive.clientId');
  localStorage.removeItem('aauth.gdrive.refreshToken');
  localStorage.removeItem('aauth.gdrive.email');
  state.gdrive.clientId = '';
  state.gdrive.refreshToken = '';
  state.gdrive.email = '';
  state.gdrive.accessToken = '';
  state.gdrive.expiresAt = 0;
}

async function getGdriveAccessToken() {
  if (state.gdrive.accessToken && Date.now() < state.gdrive.expiresAt) {
    return state.gdrive.accessToken;
  }
  if (!state.gdrive.refreshToken) throw new Error('Not connected to Google');
  const tokens = await gdrive.refreshAccessToken(state.gdrive.refreshToken, state.gdrive.clientId);
  state.gdrive.accessToken = tokens.access_token;
  state.gdrive.expiresAt = Date.now() + (tokens.expires_in - 60) * 1000;
  if (tokens.refresh_token) {
    state.gdrive.refreshToken = tokens.refresh_token;
    saveGdriveState();
  }
  return state.gdrive.accessToken;
}

function renderGdriveStatus() {
  const connected = !!state.gdrive.email;
  $('#gdriveStatus').textContent = connected ? `Connected as ${state.gdrive.email}` : 'Not connected';
  $('#gdriveConnect').classList.toggle('hidden', connected);
  $('#gdriveDisconnect').classList.toggle('hidden', !connected);
}

async function connectGoogle() {
  // One-click connect: the OAuth Client ID is baked into the app
  // (js/google.js CLIENT_ID), so the user just picks their Google account.
  if (!gdrive.clientIdConfigured()) {
    toast('Google backup is not configured yet — the developer must set the Client ID in js/google.js');
    return;
  }
  const clientId = gdrive.CLIENT_ID;
  state.gdrive.clientId = clientId;
  saveGdriveState();

  const { verifier, challenge } = await gdrive.buildPkcePair();
  const stateParam = crypto.randomUUID();
  sessionStorage.setItem('aauth.oauth_state', stateParam);
  sessionStorage.setItem('aauth.oauth_verifier', verifier);
  const url = gdrive.buildAuthUrl(clientId, { challenge, state: stateParam });
  window.location.href = url;
}

/** Handle the OAuth redirect (?code=...) when Google sends the user back. */
async function handleOAuthCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const stateParam = params.get('state');
  if (!code) return;
  if (!stateParam || stateParam !== sessionStorage.getItem('aauth.oauth_state')) {
    sessionStorage.removeItem('aauth.oauth_state');
    sessionStorage.removeItem('aauth.oauth_verifier');
    return;
  }
  const verifier = sessionStorage.getItem('aauth.oauth_verifier');
  sessionStorage.removeItem('aauth.oauth_state');
  sessionStorage.removeItem('aauth.oauth_verifier');
  try {
    const tokens = await gdrive.exchangeCode(code, verifier, state.gdrive.clientId);
    state.gdrive.refreshToken = tokens.refresh_token || state.gdrive.refreshToken;
    state.gdrive.accessToken = tokens.access_token;
    state.gdrive.expiresAt = Date.now() + (tokens.expires_in - 60) * 1000;
    state.gdrive.email = await gdrive.getUserEmail(tokens.access_token);
    saveGdriveState();
    toast(`Connected to ${state.gdrive.email}`);
  } catch (err) {
    toast('Google sign-in failed — try connecting again');
  }
  // Clean the code out of the address bar
  history.replaceState(null, '', window.location.pathname);
}

async function backupToGoogle() {
  try {
    const token = await getGdriveAccessToken();
    const blob = vault.getVaultBlob();
    await gdrive.backupToDrive(token, JSON.stringify(blob));
    toast('Vault backed up to Google Drive');
  } catch (err) {
    toast(`Backup failed: ${err.message}`);
  }
}

async function restoreFromGoogle() {
  try {
    const token = await getGdriveAccessToken();
    const text = await gdrive.restoreFromDrive(token);
    const parsed = JSON.parse(text);
    const backupBlob = parsed.vault ?? parsed;
    const passcode = prompt('Enter your 4-digit passcode to restore the backup:');
    if (!passcode) return;
    if (!/^\d{4}$/.test(passcode)) {
      toast('Restore failed — passcode must be 4 digits');
      return;
    }
    const data = await vault.importVaultBlob(passcode, backupBlob);
    await enterVault(passcode, data.accounts ?? []);
    toast('Vault restored from Google Drive');
  } catch (err) {
    toast(`Restore failed: ${err.message}`);
  }
}

function disconnectGoogle() {
  if (!confirm('Disconnect the Google account? Your Drive backup stays there, untouched.')) return;
  clearGdriveState();
  renderGdriveStatus();
  toast('Google account disconnected');
}

/* =====================================================================
 * Settings
 * ===================================================================== */
function openSettings() {
  $('#autoLockToggle').checked = state.autoLock;
  renderGdriveStatus();
  $('#settingsModal').classList.remove('hidden');
}

function wireSettings() {
  $('#autoLockToggle').addEventListener('change', (e) => {
    state.autoLock = e.target.checked;
    localStorage.setItem('aauth.autoLock', state.autoLock ? '1' : '0');
  });
  $('#themeToggle').addEventListener('change', (e) => {
    state.theme = e.target.checked ? 'dark' : 'light';
    localStorage.setItem('aauth.theme', state.theme);
    applyTheme();
  });
  $('#gdriveConnect').addEventListener('click', connectGoogle);
  $('#gdriveDisconnect').addEventListener('click', disconnectGoogle);
  $('#gdriveBackup').addEventListener('click', backupToGoogle);
  $('#gdriveRestore').addEventListener('click', restoreFromGoogle);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && state.unlocked && state.autoLock) doLock();
  });
}

/* =====================================================================
 * Toast
 * ===================================================================== */
let toastTimer = null;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}
