// SPDX-License-Identifier: AGPL-3.0-or-later
// VaultConnect background (Chrome service worker / Firefox event page): the message table, keyboard commands,
// auto-lock and start-up wiring. Topics live in their own modules:
//   auth.js login, two-step login, unlock, security keys, lock/logout · status.js live sync, connection, icon
//   items.js item operations · onpage.js on-page key and "+" · passkeys.js passkeys · clipboard.js · startup.js
//   store.js state and storage rules

import { openWindow } from '../ui/windows.js';
import { state, session, getAccount, getSettings, getStoredSettings, patchSettings, touch, doSync, ensureRestored, structure, onVaultChanged, getKeyUnlock } from './store.js';
import { getManagedSettings, managedStatus, onManagedChanged } from './managed.js';
import { list, item, save, remove, addDefaults, secret, fill, matchesForActiveTab, activeTab } from './items.js';
import { useGrant, issueGrant, needsReprompt, RepromptAction } from './reprompt.js';
import { handlePageMessage, syncContentScript, pendingFor, sweepPending, dismissPending, pendingDraft, applyPendingUpdate, ALL_SITES, setOpenPopupHook } from './onpage.js';
import { handlePasskeyMessage, abortFromPage, passkeyWindowHandlers, PASSKEY_NEEDS_UNLOCK } from './passkeys.js';
import {
  login, loginSecondFactor, pendingSecondFactor, prepareLogin, pendingLogin, unlock, unlockWithKey, keyUnlockOptions, confirmIdentity,
  keyUnlockList, keyEnrollBegin, keyEnrollFinish, keyRemove, lock, logout, clearPendingLogin,
} from './auth.js';
import { live, startLive, connectionStatus, broadcastConnection, broadcast, updateIcon, iconInfo } from './status.js';
import { clearClipboardHere, scheduleClipboardClear } from './clipboard.js';
import { promptUnlockOnStartup } from './startup.js';
import { moveToFolder, toCollection, toPersonal, removeFromCollection, folderCreate, folderRename, folderDelete } from './organize.js';
import { API_LEVEL } from '../core/version.js';
import { normalizeBlockedHosts, sameServer } from '../core/managed.js';
import { isClipboardSeconds, isLockMinutes } from '../core/settings.js';
import { normalizeGenerator } from '../core/generator.js';
import { dlog, initDebug, setDebugEnabled, getDebugLog, clearDebugLog } from './debug.js';

const EXT_ORIGIN = chrome.runtime.getURL('');

// Tell open extension pages (popup, settings) to refresh their view.
onVaultChanged(() => broadcast({ type: 'vaultChanged' }));

// Chrome applies policy changes at runtime: re-apply the side effects of managed settings.
let lastManagedServer;
getManagedSettings().then((m) => { lastManagedServer = m.server ?? null; }).catch(() => {});
onManagedChanged(async (managed) => {
  const server = managed?.server ?? null;
  if (server !== lastManagedServer) {
    lastManagedServer = server;
    await clearPendingLogin(); // a login prepared before the change must not continue on the old server
  }
  try {
    const s = await getSettings();
    await setDebugEnabled(s.debugLog);
    if (s.liveSync) await startLive(); else live.stop();
    await broadcastConnection();
    await syncContentScript();
    broadcast({ type: 'settingsChanged' });
  } catch (e) {
    dlog('debug', 'applying managed settings failed', { error: e.message });
  }
});

// ---------- keyboard command: fill best match; repeated presses cycle ----------

let cycle = { tabId: null, url: null, i: -1 };
async function fillCommand() {
  if (!(await ensureRestored())) {
    chrome.action.openPopup?.().catch(() => {});
    return;
  }
  const { tab, matches } = await matchesForActiveTab();
  if (!tab?.url) return;
  if (!matches.length) { flashBadge('0'); return; }
  cycle = (cycle.tabId === tab.id && cycle.url === tab.url) ? { ...cycle, i: (cycle.i + 1) % matches.length } : { tabId: tab.id, url: tab.url, i: 0 };
  const id = matches[cycle.i].id;
  // Asks for the master password again: the popup asks, then fills (a shortcut cannot ask in the page).
  if (needsReprompt(id)) { await openPopupWith('fill', id); return; }
  await fill({ id, confirmed: false }).catch(() => flashBadge('!'));
  await touch();
}

function flashBadge(text) {
  chrome.action.setBadgeText({ text });
  setTimeout(() => chrome.action.setBadgeText({ text: '' }), 1500);
}

// ---------- settings ----------

async function setSettings({ settings: s = {} }) {
  const cur = await getSettings();
  const patch = {};
  if (isLockMinutes(s.lockMinutes)) patch.lockMinutes = s.lockMinutes;
  if (isClipboardSeconds(s.clipboardSeconds)) patch.clipboardSeconds = s.clipboardSeconds;
  if (typeof s.liveSync === 'boolean') patch.liveSync = s.liveSync;
  if ('newItemOrg' in s) patch.newItemOrg = typeof s.newItemOrg === 'string' && s.newItemOrg ? s.newItemOrg : null;
  if (Array.isArray(s.newItemCollections)) patch.newItemCollections = s.newItemCollections.filter((x) => typeof x === 'string');
  const org = 'newItemOrg' in patch ? patch.newItemOrg : cur.newItemOrg;
  if (('newItemOrg' in s || 'newItemCollections' in s) && !org) patch.newItemCollections = [];
  if (typeof s.keyInFields === 'boolean') patch.keyInFields = s.keyInFields;
  if (typeof s.savePrompt === 'boolean') patch.savePrompt = s.savePrompt;
  if (Array.isArray(s.blockedHosts)) patch.blockedHosts = s.blockedHosts.filter((h) => typeof h === 'string' && h.length < 254);
  if (typeof s.debugLog === 'boolean') patch.debugLog = s.debugLog;
  if (typeof s.passkeys === 'boolean') patch.passkeys = s.passkeys;
  if (typeof s.unlockOnStartup === 'boolean') patch.unlockOnStartup = s.unlockOnStartup;
  if (typeof s.preferKeyUnlock === 'boolean') patch.preferKeyUnlock = s.preferKeyUnlock;
  if (s.generator && typeof s.generator === 'object') patch.generator = normalizeGenerator(s.generator);
  const next = await patchSettings(patch);
  if (next.debugLog !== cur.debugLog) await setDebugEnabled(next.debugLog);
  dlog('debug', 'settings changed', { changed: Object.keys(next).filter((k) => JSON.stringify(next[k]) !== JSON.stringify(cur[k])) });
  if (next.liveSync !== cur.liveSync) { next.liveSync ? await startLive() : live.stop(); await broadcastConnection(); }
  const onPage = await syncContentScript();
  return { ...next, onPageActive: onPage.active, onPageGranted: onPage.granted };
}

async function getSettingsFull() {
  const s = await getSettings();
  const [granted, managed, account, stored] = await Promise.all([
    chrome.permissions.contains({ origins: ALL_SITES }),
    getManagedSettings(),
    getAccount(),
    getStoredSettings(),
  ]);
  return {
    ...s,
    onPageGranted: granted,
    managed,
    managedStatus: managedStatus(),
    managedServerMismatch: !!(managed.server && account && !sameServer(account.server, managed.server)),
    personalBlockedHosts: normalizeBlockedHosts(stored.blockedHosts),
  };
}

// ---------- save prompt (toolbar +) for the active tab ----------

async function activeTabId() { return (await activeTab())?.id ?? -1; }

// ---------- messaging ----------

const handlers = {
  /** passive: the page refreshes because of a background event, not a user action (no auto-lock reset). */
  async status({ passive = false } = {}) {
    const account = await getAccount();
    const unlocked = account ? await ensureRestored() : false;
    if (unlocked) { if (!passive) await touch(); startLive(); }
    await updateIcon().catch(() => {});
    return {
      apiLevel: API_LEVEL, configured: !!account, unlocked, email: account?.email, server: account?.server,
      v2: state.ring?.v2 ?? false, connection: await connectionStatus(),
      version: chrome.runtime.getManifest().version, ...iconInfo(), keyUnlock: account ? (await getKeyUnlock()).length : 0,
      preferKeyUnlock: (await getSettings()).preferKeyUnlock,
    };
  },
  /** Numbers for the settings page's Stats card (only when unlocked; nothing secret). */
  async stats() {
    if (!(await getAccount()) || !(await ensureRestored())) return null;
    return {
      logins: state.index.filter((e) => !e.archived).length,
      passkeys: state.index.reduce((n, e) => n + (e.passkeys ?? 0), 0),
      folders: state.folders.length, orgs: state.orgs.length, collections: state.collections.length,
      failures: state.failures, lastSync: state.lastSync || null, v2: state.ring?.v2 ?? false,
    };
  },
  /** Connection status for the live indicator (popup and settings); not counted as activity. */
  connection: connectionStatus,
  prepareLogin, pendingLogin,
  /** A page reports a step it cannot otherwise show in the debug log (no secrets: event names, error texts). */
  async pageLog({ area, message }) {
    dlog(['login', 'unlock'].includes(area) ? area : 'msg', String(message ?? '').slice(0, 200));
    return { ok: true };
  },
  login, loginSecondFactor, async pendingSecondFactor() { return pendingSecondFactor(); },
  unlock, unlockWithKey, keyUnlockOptions, keyUnlockList, keyEnrollBegin, keyEnrollFinish, keyRemove,
  async lock() { await lock(); return { ok: true }; },
  logout,
  async sync() { await doSync(); return { ok: true, items: state.index.length }; },
  list, save, remove, addDefaults, fill,
  // Items that ask for the master password again: view and copy need a one-time grant (bg/reprompt.js).
  async item({ id, grant }) { useGrant(id, RepromptAction.View, grant); return item({ id }); },
  async secret({ id, field, grant }) {
    if (field !== 'username') useGrant(id, RepromptAction.Copy, grant);
    return secret({ id, field });
  },
  // One confirmation for one item (`id`: a grant) or for several dragged at once (`ids`: a grant per item).
  async repromptConfirm({ id, ids, action, password, keyAnswer }) {
    if (!(await confirmIdentity({ password, keyAnswer }))) throw new Error('That is not the key of this vault');
    dlog('lock', 're-prompt item: confirmed', { action, how: keyAnswer ? 'security key' : 'master password' });
    if (Array.isArray(ids)) return { grants: Object.fromEntries(ids.slice(0, 500).map((x) => [x, issueGrant(x, action)])) };
    return { grant: issueGrant(id, action) };
  },
  moveToFolder, toCollection, toPersonal, removeFromCollection, folderCreate, folderRename, folderDelete,
  async structure() { return structure(); },
  async copied() { await scheduleClipboardClear(); return { ok: true }; },
  async clipboardCleared() { await chrome.offscreen?.closeDocument().catch(() => {}); return { ok: true }; },
  getSettings: getSettingsFull, setSettings,
  ...passkeyWindowHandlers,
  async pending() { return pendingFor(await activeTabId()); },
  async pendingDraft({ token }) { return pendingDraft(await activeTabId(), token); },
  async pendingDismiss({ token }) { await dismissPending(await activeTabId(), token); return { ok: true }; },
  async pendingUpdate({ token }) { return applyPendingUpdate(await activeTabId(), token); },
  async takeIntent() {
    const { popupIntent } = await session.get('popupIntent');
    if (!popupIntent) return null;
    // Keep it across the unlock step, but not forever.
    if (Date.now() - popupIntent.at > 120_000) { await session.remove('popupIntent'); return null; }
    if (!state.ring) return null;
    await session.remove('popupIntent');
    return { intent: popupIntent.intent, id: popupIntent.id ?? null, pageUrl: popupIntent.pageUrl, tabId: popupIntent.tabId ?? null };
  },
  // The popup's unsaved edit: the popup closes whenever it loses focus. Kept in memory (storage.session, like the
  // unlocked key) until saved, cancelled, the vault locks, or 30 minutes pass; never written to disk.
  async editDraftSet({ draft }) {
    const clean = editDraftOf(draft);
    if (!clean) throw new Error('Invalid draft');
    await session.set({ editDraft: { ...clean, at: Date.now() } });
    return { ok: true };
  },
  async editDraftGet() {
    const { editDraft } = await session.get('editDraft');
    if (!editDraft) return null;
    if (Date.now() - editDraft.at > EDIT_DRAFT_MS) { await session.remove('editDraft'); return null; }
    return editDraft;
  },
  async editDraftClear() { await session.remove('editDraft'); return { ok: true }; },
  debugLog: getDebugLog,
  async debugClear() { await clearDebugLog(); return { ok: true }; },
};
// Read-only queries the pages repeat on every refresh: logging them would push real events out of the
// 500-entry debug log. Actions (login, sync, save, lock, …) and their errors are always logged.
const QUIET = new Set(['editDraftSet', 'editDraftGet', 'editDraftClear', 'debugLog', 'status', 'takeIntent', 'connection', 'stats', 'getSettings', 'keyUnlockList', 'pendingLogin', 'pageLog', 'pendingSecondFactor',
  'keyUnlockOptions', 'structure']);
const NEEDS_UNLOCK = new Set([...PASSKEY_NEEDS_UNLOCK, 'editDraftSet', 'editDraftGet', 'keyEnrollBegin', 'keyEnrollFinish', 'repromptConfirm', 'list', 'item', 'save', 'remove', 'addDefaults', 'secret', 'fill', 'sync', 'structure', 'pendingDraft', 'pendingUpdate',
  'moveToFolder', 'toCollection', 'toPersonal', 'removeFromCollection', 'folderCreate', 'folderRename', 'folderDelete']);

const EDIT_DRAFT_MS = 30 * 60_000;
const str = (v, max = 65_536) => (typeof v === 'string' ? v.slice(0, max) : '');
/** A draft as the popup sends it, reduced to the fields of the edit form (anything else is dropped). */
function editDraftOf(d) {
  if (!d || typeof d !== 'object' || typeof d.item !== 'object' || !d.item) return null;
  const i = d.item;
  const uris = (Array.isArray(i.uris) ? i.uris : []).slice(0, 50)
    .map((u) => ({ uri: str(u?.uri, 4096), match: Number.isInteger(u?.match) ? u.match : null }));
  const p = d.placement ?? {};
  return {
    id: typeof d.id === 'string' ? d.id : null,
    item: { name: str(i.name, 1024), username: str(i.username, 1024), password: str(i.password, 4096), totp: str(i.totp, 4096),
      notes: str(i.notes), uris, favorite: i.favorite === true },
    placement: { organizationId: typeof p.organizationId === 'string' ? p.organizationId : null,
      collectionIds: (Array.isArray(p.collectionIds) ? p.collectionIds : []).filter((x) => typeof x === 'string').slice(0, 100) },
    fromPending: typeof d.fromPending === 'string' ? d.fromPending : false,
  };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target === 'offscreen' || msg?.type === 'vaultChanged') return false;
  // On-page script (content script in a web page): only the narrow page:* API, keyed on sender.origin.
  // Passkey bridge (content script): pk:* requests, answered once the user decided in VaultConnect's window.
  if (sender.id === chrome.runtime.id && sender.tab && typeof msg?.type === 'string' && msg.type.startsWith('pk:')
      && !sender.url?.startsWith(EXT_ORIGIN)) {
    (async () => {
      await initDebug();
      if (msg.type === 'pk:abort') { abortFromPage(sender); return { ok: true }; }
      return handlePasskeyMessage(msg, sender);
    })().then(
      (r) => sendResponse(r),
      (e) => { dlog('passkey', `${msg.type} failed`, { error: e?.message }); sendResponse({ result: 'error', name: 'NotAllowedError', message: 'VaultConnect could not complete the request.' }); },
    );
    return true;
  }
  if (sender.id === chrome.runtime.id && sender.tab && typeof msg?.type === 'string' && msg.type.startsWith('page:')
      && !sender.url?.startsWith(EXT_ORIGIN)) {
    handlePageMessage(msg, sender).then(
      (r) => sendResponse({ ok: true, data: r }),
      (e) => { dlog('page', `${msg.type} failed`, { error: e?.message }); sendResponse({ ok: false, error: e?.message ?? String(e) }); },
    );
    return true;
  }
  // Only our own extension pages may talk to the background (no content scripts exist, but be strict).
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(EXT_ORIGIN)) return false;
  const h = Object.hasOwn(handlers, msg?.type) ? handlers[msg.type] : null;
  if (!h) return false;
  const from = sender.url?.includes('/popup/') ? 'popup' : sender.url?.includes('/options/') ? 'settings' : sender.url?.includes('/passkey/') ? 'passkey window' : 'extension';
  const t0 = Date.now();
  (async () => {
    await initDebug();
    if (NEEDS_UNLOCK.has(msg.type)) {
      if (!(await ensureRestored())) throw new Error('Locked');
      // passive: a page redraws because of a background event; only user actions reset the auto-lock timer
      if (!msg.passive) await touch();
    }
    return h(msg);
  })().then(
    (r) => {
      if (!QUIET.has(msg.type)) dlog('msg', `${from} → ${msg.type}`, { ok: true, ms: Date.now() - t0 });
      sendResponse({ ok: true, data: r });
    },
    (e) => {
      dlog('msg', `${from} → ${msg.type}`, { ok: false, error: e?.message ?? String(e), ms: Date.now() - t0 });
      sendResponse({ ok: false, error: e?.message ?? String(e) });
    },
  );
  return true;
});

// Shortcut "add login": remember the intent briefly, then open the popup (it asks for the intent).
async function openPopupWith(intent, id = null) {
  // The command grants activeTab, so the current page's address is readable now; keep it for prefilling,
  // in case the form ends up in a separate window (where the "active tab" is that window).
  const tab = await activeTab().catch(() => null);
  if (intent) await session.set({ popupIntent: { intent, id, at: Date.now(), pageUrl: tab?.url ?? null, tabId: tab?.id ?? null } });
  try {
    await chrome.action.openPopup();
    dlog('msg', 'popup opened for shortcut', { intent });
  } catch (e) {
    // Chromium may refuse (no focused window, older versions): open the popup page as a small window.
    dlog('msg', 'could not open the popup, using a window instead', { error: e?.message });
    await openWindow('popup');
  }
}

setOpenPopupHook(openPopupWith);

chrome.commands.onCommand.addListener((cmd) => {
  if (cmd === 'add-login') openPopupWith('add').catch(() => {});
  dlog('msg', `keyboard command ${cmd}`);
  if (cmd === 'fill-login') fillCommand().catch((e) => dlog('msg', 'fill command failed', { error: e?.message }));
  if (cmd === 'lock-vault') lock('locked by keyboard shortcut');
});

// ---------- auto-lock ----------

// Created once: create() would replace a running alarm and push its first firing out by another period,
// so a worker woken more often than that would never get to lock. The deadline itself is also checked
// in ensureRestored() (store.js lockDue), whenever the vault is about to be used.
chrome.alarms.get('autolock').then((a) => a || chrome.alarms.create('autolock', { periodInMinutes: 1 })).catch(() => {});
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === 'clipboard-clear') { await clearClipboardHere(); return; }
  if (a.name !== 'autolock') return;
  // A captured login must not outlive PENDING_TTL_MS when nobody opens the popup for that tab.
  await sweepPending();
  // ensureRestored() locks when the deadline has passed (lockDue); no unlocked state means nothing to do.
  await ensureRestored();
});

chrome.runtime.onInstalled.addListener(({ reason }) => {
  if (reason === 'install') chrome.runtime.openOptionsPage();
});

// Worker (re)start while unlocked: restore state and reconnect live sync.
initDebug().then(() => dlog('debug', 'background worker started'));
ensureRestored().then((ok) => ok && startLive()).catch(() => {}).finally(() => updateIcon().catch(() => {}));
chrome.runtime.onStartup.addListener(() => updateIcon().catch(() => {}));

promptUnlockOnStartup().catch((e) => dlog('lock', 'startup unlock prompt failed', { error: e?.message }));
syncContentScript().catch(() => {});
// Permission granted/removed in chrome://extensions: follow it.
chrome.permissions.onAdded?.addListener(() => syncContentScript().catch(() => {}));
chrome.permissions.onRemoved?.addListener(() => syncContentScript().catch(() => {}));
