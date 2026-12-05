// SPDX-License-Identifier: AGPL-3.0-or-later
import { IS_FIREFOX } from '../core/env.js';
import { openWindow, openPopupOr } from '../ui/windows.js';
import { t, applyI18n } from '../ui/i18n.js';
import { send, sameVersion } from '../ui/msg.js';
import { watchConnection } from '../ui/connection.js';
import { renderOrganize } from './organize.js';
import { generatePassword, normalizeGenerator, entropyBits, DEFAULT_GENERATOR } from '../core/generator.js';
import { removeBlockedHost } from '../core/managed.js';

const $ = (id) => document.getElementById(id);
applyI18n();

const LOCK = [0, 1, 5, 15, 30, 60, 240];
const CLIP = [0, 10, 30, 60, 120, 300];
const opt = (sel, values, label) => sel.replaceChildren(...values.map((v) => new Option(label(v), String(v))));
opt($('lock-minutes'), LOCK, (v) => (v ? t('minutes', v) : t('onRestartOnly')));
opt($('clip-seconds'), CLIP, (v) => (v ? t('seconds', v) : t('never')));

// Title: link to the project (from the manifest, https only) and the version.
{
  const { homepage_url: home, version } = chrome.runtime.getManifest();
  if (home?.startsWith('https://')) $('home').href = home;
  $('version').textContent = version;
}

async function refresh(passive = false) {
  const st = await send('status', { passive });
  $('about').textContent = t('about', t(`iconState_${st.icon ?? 'off'}`))
    + (st.iconError ? ` · ${st.iconError}` : '');
  // Outdated background (extension updated, not reloaded yet): only the reload button makes sense.
  $('update').hidden = sameVersion(st);
  $('settings-body').hidden = !sameVersion(st);
  if (!sameVersion(st)) return;
  const s = await send('getSettings');
  renderAccount(st, s.managed ?? {});
  $('managed-warning').hidden = !s.managedServerMismatch;
  $('managed-error').hidden = s.managedStatus !== 'error' && s.managedStatus !== 'initialising';
  // Cards that need a login (or an unlocked vault) stay in place, greyed out, with a note why.
  setInactive($('keys-section'), st.configured ? null : t('needLogin'));
  await renderKeys(st.configured && st.unlocked, st.configured);
  $('lock-minutes').value = String(s.lockMinutes);
  $('clip-seconds').value = String(s.clipboardSeconds);
  $('live-sync').checked = s.liveSync;
  $('key-in-fields').checked = s.keyInFields && s.onPageGranted;
  $('save-prompt').checked = s.savePrompt && s.onPageGranted;
  $('passkeys').checked = s.passkeys && s.onPageGranted;
  $('unlock-startup').checked = !!s.unlockOnStartup;
  $('prefer-key').checked = s.preferKeyUnlock !== false;
  renderGenerator(normalizeGenerator(s.generator));
  renderBlocked(s.blockedHosts, s.managed?.blockedHosts ?? []);
  $('debug-log').checked = !!s.debugLog;
  renderDebug().catch(() => {});
  await renderNewItems(st, s, passive);
  await renderStats(st);
  applyManaged(s.managed ?? {});
  if (!$('organize').hidden) await renderOrganize(st, passive);
}

// Settings that a policy owns: the control is shown but disabled. The policy values arrive with
// getSettings; editing is rejected by the background too.
const MANAGED_FIELDS = {
  lockMinutes: ['lock-minutes'],
  clipboardSeconds: ['clip-seconds'],
  liveSync: ['live-sync'],
  debugLog: ['debug-log'],
  preferKeyUnlock: ['prefer-key'],
  unlockOnStartup: ['unlock-startup'],
  server: ['server'],
};

function applyManaged(managed) {
  for (const [key, ids] of Object.entries(MANAGED_FIELDS)) {
    const on = Object.hasOwn(managed, key);
    for (const id of ids) {
      $(id).disabled = on;
      if (on) $(id).title = t('managedSetting');
      else $(id).removeAttribute('title');
    }
  }
  $('managed-note').hidden = !Object.keys(managed).length;
}

// ---------- tabs: General / Organize (#organize opens the second, e.g. from the popup) ----------

const TABS = [['tab-general', 'general'], ['tab-organize', 'organize']];
function showTab(panel, focus = false) {
  for (const [tab, p] of TABS) {
    const on = p === panel;
    $(tab).setAttribute('aria-selected', String(on));
    $(tab).tabIndex = on ? 0 : -1;
    $(p).hidden = !on;
    if (on && focus) $(tab).focus();
  }
  history.replaceState(null, '', panel === 'organize' ? '#organize' : location.pathname);
  if (panel === 'organize') send('status').then((st) => renderOrganize(st)).catch(() => {});
}
for (const [tab, panel] of TABS) $(tab).onclick = () => showTab(panel);
$('tab-general').parentElement.addEventListener('keydown', (e) => {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
  e.preventDefault();
  showTab($('organize').hidden ? 'organize' : 'general', true);
});
if (location.hash === '#organize') showTab('organize');
addEventListener('hashchange', () => showTab(location.hash === '#organize' ? 'organize' : 'general'));
$('reload-ext').onclick = () => chrome.runtime.reload();
refresh();
// Refresh when the vault changes (e.g. unlocked in the popup, or an organisation was added).
// Background events (vault changed, locked/unlocked elsewhere, connection): redraw without counting as activity.
chrome.runtime.onMessage.addListener((m) => {
  if (m?.type === 'vaultChanged' || m?.type === 'connectionChanged' || m?.type === 'settingsChanged') refresh(true).catch(() => {});
});

for (const id of ['lock-minutes', 'clip-seconds']) {
  $(id).onchange = () => send('setSettings', { settings: { lockMinutes: Number($('lock-minutes').value), clipboardSeconds: Number($('clip-seconds').value) } });
}
$('live-sync').onchange = () => send('setSettings', { settings: { liveSync: $('live-sync').checked } });

// ---------- on-page features (need access to all sites) ----------

const ALL_SITES = ['https://*/*', 'http://*/*'];
for (const [id, key] of [['key-in-fields', 'keyInFields'], ['save-prompt', 'savePrompt'], ['passkeys', 'passkeys']]) {
  $(id).onchange = (ev) => {
    const box = ev.target;
    $('onpage-err').textContent = '';
    if (!box.checked) { send('setSettings', { settings: { [key]: false } }); return; }
    // Must be requested synchronously inside the user gesture.
    chrome.permissions.request({ origins: ALL_SITES }).then(async (granted) => {
      if (!granted) { box.checked = false; $('onpage-err').textContent = t('onPageDenied'); return; }
      await send('setSettings', { settings: { [key]: true } });
    }, (e) => { box.checked = false; $('onpage-err').textContent = e.message; });
  };
}

function renderBlocked(hosts, managedHosts = []) {
  $('blocked-wrap').hidden = !hosts.length;
  const locked = new Set(managedHosts);
  $('blocked').replaceChildren(...hosts.map((h) => {
    const li = document.createElement('li');
    li.append(document.createTextNode(h));
    if (locked.has(h)) {
      li.title = t('managedSetting'); // a policy entry cannot be removed here
      return li;
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.title = t('remove');
    b.textContent = '×';
    b.onclick = async () => {
      const s = await send('getSettings');
      const next = removeBlockedHost(s.personalBlockedHosts ?? [], h);
      const r = await send('setSettings', { settings: { blockedHosts: next } });
      renderBlocked(r.blockedHosts, s.managed?.blockedHosts ?? []);
    };
    li.append(b);
    return li;
  }));
}

// ---------- where new logins go ----------

let struct = null;
/** Grey out one element (inert: no clicks, no keyboard focus). */
function setPart(el, inactive) {
  el.inert = inactive;
  el.classList.toggle('inactive', inactive);
}

let loggedIn = false;

/** Server login card: same fields and buttons in every state; what does not apply is greyed out. */
function renderAccount(st, managed = {}) {
  loggedIn = st.configured;
  const locked = loggedIn && !st.unlocked;
  $('account-state').textContent = !loggedIn ? t('notLoggedIn')
    : locked ? t('loggedInLocked', st.email, st.server) : t('loggedInAs', st.email, st.server);
  if (loggedIn) {
    $('server').value = st.server;
    $('email').value = st.email;
  } else {
    // A managed server is fixed; the email is only a prefill because accounts differ per user.
    if (managed.server) $('server').value = managed.server;
    if (managed.email && !$('email').value) $('email').value = managed.email;
  }
  setPart($('login-fields'), loggedIn);
  // One main button: "Log in" (opens the popup to log in) or "Unlock" (opens it to unlock); greyed when unlocked.
  $('login-btn').textContent = t(loggedIn ? 'unlock' : 'logIn');
  setPart($('login-btn'), loggedIn && !locked);
  setPart($('sync-btn'), !loggedIn || locked);
  setPart($('logout-btn'), !loggedIn);

}

watchConnection($('conn'));

/** Grey out a card's content (inert: no clicks, no keyboard focus) and show why; reason null = active. */
function setInactive(section, reason) {
  const body = section.querySelector('.card-body');
  const note = section.querySelector('.inactive-note');
  body.inert = !!reason;
  body.classList.toggle('inactive', !!reason);
  note.hidden = !reason;
  note.textContent = reason ?? '';
}

async function renderNewItems(st, s, passive = false) {
  const unlocked = st.configured && st.unlocked;
  setInactive($('new-section'), !st.configured ? t('needLogin') : !unlocked ? t('unlockToChoose') : null);
  if (!unlocked) {
    // Greyed out: show the default choice instead of an empty list.
    if (!$('new-owner').options.length) $('new-owner').replaceChildren(new Option(t('myVault'), ''));
    return;
  }
  struct = await send('structure', { passive });
  const owner = $('new-owner');
  owner.replaceChildren(new Option(t('myVault'), ''), ...struct.orgs.map((o) => new Option(o.name, o.id)));
  owner.value = struct.orgs.some((o) => o.id === s.newItemOrg) ? s.newItemOrg : '';
  renderNewCollections(owner.value, s.newItemCollections);
}

function renderNewCollections(orgId, checked) {
  const org = struct.orgs.find((o) => o.id === orgId);
  $('new-cols-wrap').hidden = !org;
  const box = $('new-cols');
  box.replaceChildren();
  if (!org) return;
  const writable = org.collections.filter((c) => !c.readOnly);
  if (!writable.length) {
    const p = document.createElement('p'); p.className = 'error small'; p.textContent = t('noWritableCollections'); box.append(p);
  }
  for (const c of writable) {
    const label = document.createElement('label');
    label.className = 'check';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = c.id;
    cb.checked = checked.includes(c.id) || (checked.length === 0 && writable.length === 1);
    cb.onchange = saveNewItems;
    label.append(cb, document.createTextNode(` ${c.name}`));
    box.append(label);
  }
  saveNewItems();
}

function saveNewItems() {
  const org = $('new-owner').value || null;
  const cols = org ? [...$('new-cols').querySelectorAll('input:checked')].map((c) => c.value) : [];
  return send('setSettings', { settings: { newItemOrg: org, newItemCollections: cols } });
}
$('new-owner').onchange = () => renderNewCollections($('new-owner').value, []);

function normalizeServer(raw) {
  const u = new URL(/^https?:\/\//i.test(raw.trim()) ? raw.trim() : `https://${raw.trim()}`);
  return u.origin + u.pathname.replace(/\/$/, '');
}

// Log in: settings check the server URL, ask for permission to reach it (needs this click), and hand server +
// email to the login window, where the master password and two-factor are entered (never on this page).
// Host access for the server. Without the port: Firefox does not accept ports in match patterns (every request
// to e.g. https://vault.home:8443 failed with "NetworkError"), and a pattern without one covers all ports.
const serverPattern = (server) => { const u = new URL(server); return `${u.protocol}//${u.hostname}/*`; };

$('login').onsubmit = (ev) => {
  ev.preventDefault();
  $('login-err').textContent = '';
  // Unlocking happens in the popup (password or security key); a small window if the browser refuses the popup.
  if (loggedIn) { openPopupOr('unlock'); return; } // logged in but locked: the button reads "Unlock"
  let server;
  try { server = normalizeServer($('server').value); } catch { $('login-err').textContent = t('serverUrl'); return; }
  $('server').value = server;
  // Must be requested synchronously inside the user gesture.
  chrome.permissions.request({ origins: [serverPattern(server)] }).then(async (granted) => {
    if (!granted) { $('login-err').textContent = t('serverPermissionDenied'); return; }
    await send('prepareLogin', { server, email: $('email').value });
    // First login: straight into the small window (a security key may be needed, which cannot run in the popup).
    await openWindow('login');
  }).catch((e) => { $('login-err').textContent = e.message; });
};

$('sync-btn').onclick = async () => {
  try {
    await send('sync');
    $('account-msg').textContent = '';
    await renderStats(await send('status'));
  } catch (e) {
    $('account-msg').className = 'error';
    $('account-msg').textContent = e.message;
  }
};

$('logout-btn').onclick = async () => {
  await send('logout');
  $('account-msg').textContent = '';
  await refresh();
  $('login-btn').focus();
};

// ---------- debug log viewer ----------

const pad = (n, w = 2) => String(n).padStart(w, '0');
function formatEntry(e) {
  const d = new Date(e.t);
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  return `${time}  ${e.area.padEnd(5)}  ${e.msg}${e.d !== undefined ? `  ${JSON.stringify(e.d)}` : ''}`;
}

let lastCount = -1;
async function renderDebug() {
  const { enabled, entries } = await send('debugLog');
  $('debug-wrap').hidden = !enabled;
  if (!enabled || entries.length === lastCount) return;
  lastCount = entries.length;
  const view = $('debug-view');
  const atBottom = view.scrollTop + view.clientHeight >= view.scrollHeight - 4;
  view.textContent = entries.map(formatEntry).join('\n') || t('logEmpty');
  $('debug-count').textContent = t('logEntries', entries.length);
  if (atBottom) view.scrollTop = view.scrollHeight;
}
setInterval(() => { if (!document.hidden) renderDebug().catch(() => {}); }, 1500);

$('debug-log').onchange = async () => {
  lastCount = -1;
  await send('setSettings', { settings: { debugLog: $('debug-log').checked } });
  await renderDebug();
};
$('debug-copy').onclick = async () => {
  const { entries } = await send('debugLog');
  await navigator.clipboard.writeText(entries.map(formatEntry).join('\n'));
  $('debug-count').textContent = t('logCopied');
};
$('debug-clear').onclick = async () => { await send('debugClear'); lastCount = -1; await renderDebug(); };

// ---------- unlock with security key ----------

async function renderKeys(unlocked, configured = true) {
  const keys = await send('keyUnlockList');
  // Adding a key needs the vault unlocked: greyed out with a note while locked (the card itself needs a login).
  $('keys-add').inert = !unlocked;
  $('keys-add').classList.toggle('inactive', !unlocked && configured);
  $('keys-locked').hidden = unlocked || !configured;
  $('keys').replaceChildren(...keys.map((k) => {
    const li = document.createElement('li');
    const text = document.createElement('span');
    text.className = 'grow';
    const name = document.createElement('span');
    name.className = 'key-name';
    name.textContent = k.name;
    const sub = document.createElement('span');
    sub.className = 'key-sub';
    sub.textContent = t('keyAdded', new Date(k.created).toLocaleDateString());
    text.append(name, sub);
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.className = 'danger';
    rm.textContent = t('remove');
    rm.onclick = async () => { await send('keyRemove', { id: k.id }); await renderKeys(unlocked, configured); };
    li.append(text, rm);
    return li;
  }));
}

// Adding a key happens in its own window (register → activate if needed → done); the list follows it.
$('key-add-btn').onclick = () => openWindow('addKey');
chrome.runtime.onMessage.addListener((m) => { if (m?.type === 'keysChanged') refresh(true).catch(() => {}); });

// ---------- password generator ----------

const GEN_SETS = ['upper', 'lower', 'digits', 'special'];

function renderGenerator(g) {
  $('gen-length').value = String(Math.min(g.length, 64));
  $('gen-length-n').value = String(g.length);
  for (const k of [...GEN_SETS, 'ambiguous']) $(`gen-${k}`).checked = g[k];
  // The last selected character set cannot be switched off.
  const on = GEN_SETS.filter((k) => g[k]);
  for (const k of GEN_SETS) $(`gen-${k}`).disabled = on.length === 1 && g[k];
  $('gen-example').textContent = generatePassword(g);
  $('gen-bits').textContent = t('genBits', entropyBits(g));
}

function readGenerator(lengthFrom = 'gen-length-n') {
  const g = { length: Number.parseInt($(lengthFrom).value, 10) };
  for (const k of [...GEN_SETS, 'ambiguous']) g[k] = $(`gen-${k}`).checked;
  return normalizeGenerator(g);
}

async function saveGenerator(g) {
  renderGenerator(g);
  await send('setSettings', { settings: { generator: g } });
}

$('gen-length').oninput = () => { $('gen-length-n').value = $('gen-length').value; renderGenerator(readGenerator()); };
$('gen-length').onchange = () => saveGenerator(readGenerator());
$('gen-length-n').onchange = () => saveGenerator(readGenerator());
for (const k of [...GEN_SETS, 'ambiguous']) $(`gen-${k}`).onchange = () => saveGenerator(readGenerator());
$('gen-again').onclick = () => { $('gen-example').textContent = generatePassword(readGenerator()); };
$('gen-reset').onclick = () => saveGenerator({ ...DEFAULT_GENERATOR });

// ---------- keyboard shortcuts (as currently set in the browser) ----------

const COMMAND_TEXT = { _execute_action: 'cmdOpen', 'fill-login': 'cmdFill', 'add-login': 'cmdAdd', 'lock-vault': 'cmdLock' };

async function renderShortcuts() {
  const cmds = await chrome.commands.getAll();
  $('shortcut-list').replaceChildren(...Object.keys(COMMAND_TEXT).map((name) => {
    const c = cmds.find((x) => x.name === name);
    const li = document.createElement('li');
    const label = document.createElement('span');
    label.textContent = t(COMMAND_TEXT[name]);
    const keys = document.createElement('span');
    if (c?.shortcut) {
      c.shortcut.split('+').forEach((k, i) => {
        if (i) keys.append('+');
        const kbd = document.createElement('kbd');
        kbd.textContent = k;
        keys.append(kbd);
      });
    } else {
      keys.className = 'none';
      keys.textContent = t('shortcutNone');
    }
    li.append(label, keys);
    return li;
  }));
  $('shortcuts-hint').textContent = t(IS_FIREFOX ? 'shortcutsHintFirefox' : 'shortcutsHint');
}
renderShortcuts().catch(() => {});
// Shortcuts may have been changed in the browser meanwhile.
document.addEventListener('visibilitychange', () => { if (!document.hidden) renderShortcuts().catch(() => {}); });

$('unlock-startup').onchange = () => send('setSettings', { settings: { unlockOnStartup: $('unlock-startup').checked } });

// ---------- stats ----------

async function renderStats(st) {
  const ok = st.configured && st.unlocked;
  setInactive($('stats-section'), !st.configured ? t('needLogin') : !ok ? t('unlockForStats') : null);
  const x = ok ? await send('stats').catch(() => null) : null;
  const num = (v) => (x ? String(v) : '–');
  $('st-logins').textContent = num(x?.logins);
  $('st-passkeys').textContent = num(x?.passkeys);
  $('st-folders').textContent = num(x?.folders);
  $('st-orgs').textContent = num(x?.orgs);
  $('st-collections').textContent = num(x?.collections);
  const when = x?.lastSync ? new Date(x.lastSync) : null;
  const today = when && when.toDateString() === new Date().toDateString();
  $('st-lastsync').textContent = !when ? '–' : today ? when.toLocaleTimeString([], { timeStyle: 'short' })
    : when.toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
  $('st-lastsync').title = when ? when.toLocaleString() : '';
  $('st-failures').hidden = !x?.failures;
  $('st-failures').textContent = x?.failures ? t('decryptFailures', x.failures) : '';
  $('st-v2').hidden = !x?.v2;
}

$('prefer-key').onchange = () => send('setSettings', { settings: { preferKeyUnlock: $('prefer-key').checked } });
