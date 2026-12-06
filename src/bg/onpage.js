// SPDX-License-Identifier: AGPL-3.0-or-later
// On-page features: the key in login fields and the "save login" prompt (toolbar +).
// All decisions use sender.origin / sender.url from Chromium, never data claimed by the page.

import { state, session, getSettings, getStoredSettings, patchSettings, ensureRestored } from './store.js';
import { loginSecrets } from '../core/vault.js';
import { entryMatches, isInsecurePage } from '../core/match.js';
import { needsReprompt } from './reprompt.js';
import { generatePassword, normalizeGenerator } from '../core/generator.js';
import { fillInto, item, save } from './items.js';
import { dlog } from './debug.js';

export const ALL_SITES = ['https://*/*', 'http://*/*'];
let openPopupHook = null;
export const setOpenPopupHook = (fn) => { openPopupHook = fn; };
const SCRIPT_ID = 'vaultconnect-page';
const PENDING_TTL_MS = 10 * 60 * 1000;
const MAX_MENU_ITEMS = 5;
const ACCENT = '#175ddc'; // Bitwarden blue

const hostOf = (url) => { try { return new URL(url).hostname; } catch { return ''; } };

// Calls run one after another: each checks what is registered and then changes it, so overlapping calls (a
// settings change together with permissions.onAdded, the start-up sync) would register the same id twice.
let syncQueue = Promise.resolve();

/** Register / unregister the on-page script to match the settings and granted permission. */
export function syncContentScript() {
  const run = syncQueue.then(syncNow);
  syncQueue = run.catch(() => {});
  return run;
}

async function syncNow() {
  const s = await getSettings();
  const want = s.keyInFields || s.savePrompt;
  const granted = await chrome.permissions.contains({ origins: ALL_SITES });
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] });
  dlog('page', 'on-page script', { want, granted, registered: existing.length > 0 });
  if (want && granted && !existing.length) {
    await chrome.scripting.registerContentScripts([{
      id: SCRIPT_ID, matches: ALL_SITES, js: ['src/content/page.js'], runAt: 'document_idle', allFrames: false, persistAcrossSessions: true,
    }]);
  } else if ((!want || !granted) && existing.length) {
    await chrome.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  }
  await syncPasskeyScripts(s.passkeys && granted);
  return { active: want && granted, granted, passkeys: s.passkeys && granted };
}

const PK_IDS = ['vaultconnect-pk-page', 'vaultconnect-pk-bridge'];
const PK_MATCHES = ['https://*/*', 'http://localhost/*'];

/** Passkey scripts: page-world shim + isolated bridge, top frames only, before the page's own scripts. */
async function syncPasskeyScripts(want) {
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: PK_IDS });
  if (want && existing.length !== PK_IDS.length) {
    if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: existing.map((x) => x.id) });
    await chrome.scripting.registerContentScripts([
      { id: PK_IDS[0], matches: PK_MATCHES, js: ['src/content/passkey-page.js'], runAt: 'document_start', allFrames: false, world: 'MAIN', persistAcrossSessions: true },
      { id: PK_IDS[1], matches: PK_MATCHES, js: ['src/content/passkey-bridge.js'], runAt: 'document_start', allFrames: false, persistAcrossSessions: true },
    ]);
    dlog('passkey', 'passkey scripts registered');
  } else if (!want && existing.length) {
    await chrome.scripting.unregisterContentScripts({ ids: existing.map((x) => x.id) });
    dlog('passkey', 'passkey scripts removed');
  }
}

// On plain-http pages the on-page list offers nothing (the popup and the shortcut ask first instead).
function matchesFor(url) {
  if (isInsecurePage(url)) return [];
  return state.index.filter((e) => !e.archived && entryMatches(e, url))
    .sort((a, b) => Number(b.favorite) - Number(a.favorite) || (a.name ?? '').localeCompare(b.name ?? ''));
}

// ---------- pending saves (RAM only: storage.session) ----------

async function getPending() { return (await session.get('pending')).pending ?? {}; }
async function setPending(p) { await session.set({ pending: p }); }

// Every pending-save mutation goes through this queue. A lock's clear must not be undone by an older
// read-modify-write, and a sweep must not write a snapshot back after the lock cleared it. Work that
// started before a lock is additionally stopped by the epoch check before it can write.
let pendingQueue = Promise.resolve();
let pendingEpoch = 0;
function withPending(fn) {
  const run = pendingQueue.then(fn, fn);
  pendingQueue = run.catch(() => {});
  return run;
}
function withPendingEpoch(fn, epoch = pendingEpoch) {
  return withPending(() => (epoch === pendingEpoch ? fn() : undefined));
}

async function setBadge(tabId, on) {
  await chrome.action.setBadgeText({ tabId, text: on ? '+' : '' }).catch(() => {});
  if (on) {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: ACCENT }).catch(() => {});
    await chrome.action.setBadgeTextColor?.({ tabId, color: '#ffffff' }).catch(() => {});
  }
}

/** Decide whether a submitted login is new, changed, or already saved. Needs the vault unlocked. */
async function classify(p) {
  for (const e of matchesFor(p.url)) {
    const s = await loginSecrets(state.ciphers.get(e.id), state.ring);
    if ((s.username ?? '') === (p.username ?? '')) {
      if (s.password === p.password) return { kind: 'known' };
      if (e.readOnly || e.hidePasswords) return { kind: 'known' };
      return { kind: 'update', id: e.id, name: e.name };
    }
  }
  return { kind: 'add' };
}

async function dropPendingLocked(tabId, token) {
  const all = await getPending();
  if (!all[tabId] || (token && all[tabId].token !== token)) return false;
  delete all[tabId];
  await setPending(all);
  await setBadge(tabId, false);
  return true;
}

/** The pending entry shown by the popup; also enforces the TTL on every access. */
async function shownPendingLocked(tabId, token) {
  const all = await getPending();
  const p = all[tabId];
  if (!p) return null;
  if (Date.now() - p.at > PENDING_TTL_MS) {
    delete all[tabId];
    await setPending(all);
    await setBadge(tabId, false);
    return null;
  }
  if (!token || p.token !== token) throw new Error('The login on this page changed in the meantime. Open VaultConnect again to see it.');
  return p;
}

async function pendingForLocked(tabId) {
  const all = await getPending();
  const p = all[tabId];
  if (!p) return null;
  if (Date.now() - p.at > PENDING_TTL_MS) {
    delete all[tabId];
    await setPending(all);
    await setBadge(tabId, false);
    return null;
  }
  if (p.kind === 'unknown' && state.ring) {
    Object.assign(p, await classify(p));
    if (p.kind === 'known') { delete all[tabId]; await setPending(all); await setBadge(tabId, false); return null; }
    await setPending(all);
  }
  return { kind: p.kind, host: p.host, url: p.origin, username: p.username, name: p.name ?? null, id: p.id ?? null, hasPassword: !!p.password, token: p.token };
}

/** Pending save for a tab (re-evaluated once the vault is unlocked). */
export async function pendingFor(tabId) {
  return (await withPendingEpoch(() => pendingForLocked(tabId))) ?? null;
}

async function sweepLocked() {
  const all = await getPending();
  let changed = false;
  for (const [tabId, p] of Object.entries(all)) {
    if (Date.now() - p.at > PENDING_TTL_MS) {
      delete all[tabId];
      await setBadge(Number(tabId), false);
      changed = true;
    }
  }
  if (changed) await setPending(all);
  return changed;
}

/** Drop captured logins whose TTL has passed, even when nobody opens the popup for them. */
export function sweepPending() {
  return withPending(sweepLocked);
}

/** Lock / logout: drop every captured login (it holds a password) and the "+" badges. */
export function clearAllPending() {
  // Bump the epoch at call time, not when the queued clear eventually runs: work that started before
  // a lock must stop even if a network operation ahead of it is slow.
  pendingEpoch++;
  return withPending(async () => {
    const all = await getPending();
    for (const tabId of Object.keys(all)) await setBadge(Number(tabId), false);
    await session.remove('pending');
  });
}

export function dismissPending(tabId, token) {
  return withPendingEpoch(() => dropPendingLocked(tabId, token));
}

/** Values for the "Add login" form (includes the password: popup is a trusted extension page). */
export function pendingDraft(tabId, token) {
  return withPendingEpoch(async () => {
    const p = await shownPendingLocked(tabId, token);
    if (!p) throw new Error('Nothing to save');
    return { name: p.host.replace(/^www\./, ''), username: p.username, password: p.password, uris: [{ uri: p.origin, match: null }] };
  });
}

/** Apply a pending password change to the existing login. */
export async function applyPendingUpdate(tabId, token) {
  const p = await withPendingEpoch(() => shownPendingLocked(tabId, token));
  if (!p || p.kind !== 'update') throw new Error('Nothing to update');
  // Network work stays outside the pending queue: auto-lock must not wait for Vaultwarden.
  const current = await item({ id: p.id });
  await save({ id: p.id, item: { ...current, password: p.password } });
  await withPending(() => dropPendingLocked(tabId, token)).catch(() => {});
  return { ok: true };
}

// ---------- messages from the on-page script ----------

export async function handlePageMessage(msg, sender) {
  const tabId = sender.tab?.id;
  const url = sender.url ?? '';
  const origin = sender.origin ?? new URL(url).origin;
  if (tabId == null || sender.frameId !== 0 || !/^https?:/.test(origin)) throw new Error('Unsupported frame');
  const epoch = pendingEpoch; // work that started before a lock must not write after it
  const s = await getSettings();
  const host = hostOf(url);
  const blocked = s.blockedHosts.includes(host);
  const unlocked = await ensureRestored();
  dlog('page', msg.type, { host, blocked, unlocked });

  switch (msg.type) {
    case 'page:info':
      return { key: s.keyInFields && !blocked, locked: !unlocked, hasMatches: unlocked && matchesFor(url).length > 0 };

    case 'page:matches': {
      if (!s.keyInFields || blocked) return { items: [], locked: !unlocked };
      if (!unlocked) return { items: [], locked: true };
      // A one-time code field: only logins with a TOTP secret can fill it.
      const list = matchesFor(url).filter((e) => msg.kind !== 'otp' || e.hasTotp).slice(0, MAX_MENU_ITEMS);
      const items = [];
      for (const e of list) {
        const sec = await loginSecrets(state.ciphers.get(e.id), state.ring);
        items.push({ id: e.id, name: e.name, username: sec.username });
      }
      return { items, locked: false };
    }

    case 'page:fill': {
      if (!s.keyInFields || blocked || !unlocked) throw new Error('Not available');
      // Re-check: the item must match this frame's real URL.
      const e = state.index.find((x) => x.id === msg.id);
      if (!e || !entryMatches(e, url)) throw new Error('Login does not belong to this site');
      if (isInsecurePage(url)) throw new Error('Not on an insecure (http) page');
      // Asks for the master password again: the popup asks and fills (nothing can be asked inside the page).
      if (needsReprompt(e.id)) { await openPopupHook?.('fill', e.id); return { reprompt: true }; }
      return fillInto({ tabId, frameId: sender.frameId, origin, id: e.id });
    }

    case 'page:generate':
      if (!s.keyInFields || blocked) throw new Error('Not available');
      return { password: generatePassword(normalizeGenerator(s.generator)) };

    case 'page:block':
      if (host && !blocked) {
        // storage.local keeps the user's personal list; policy hosts are merged in only when read.
        const stored = await getStoredSettings();
        await patchSettings({ blockedHosts: [...stored.blockedHosts, host].sort() });
      }
      return { ok: true };

    case 'page:openPopup':
      // Firefox only opens the popup directly after user input; openPopupWith falls back to a window.
      await openPopupHook?.(null);
      return { ok: true };

    case 'page:submit': {
      if (!s.savePrompt || blocked) return { ok: false };
      const password = typeof msg.password === 'string' ? msg.password.slice(0, 1024) : '';
      const username = typeof msg.username === 'string' ? msg.username.slice(0, 512) : null;
      if (!password) return { ok: false };
      const result = await withPendingEpoch(async () => {
        // token: the popup acts only on the entry it showed (a page cannot swap it before the click)
        const p = { url, origin, host, username, password, at: Date.now(), kind: 'unknown', token: crypto.randomUUID() };
        if (unlocked && state.ring) {
          Object.assign(p, await classify(p));
          if (p.kind === 'known') { dlog('page', 'submitted login already saved', { host }); return { ok: true }; }
        }
        dlog('page', 'save offer pending', { host, kind: p.kind });
        const all = await getPending();
        all[tabId] = p;
        await setPending(all);
        await setBadge(tabId, true);
        return { ok: true };
      }, epoch);
      return result ?? { ok: false };
    }
    default:
      throw new Error('Unknown request');
  }
}

// Chromium resets per-tab badges when the tab navigates, and a login submit usually navigates.
// Re-apply the + while a save is pending for that tab.
chrome.tabs?.onUpdated.addListener((tabId, info) => {
  if (!info.status) return undefined;
  return withPending(async () => {
    const p = (await getPending())[tabId];
    if (!p) return;
    if (Date.now() - p.at > PENDING_TTL_MS) { await sweepLocked(); return; }
    await setBadge(tabId, true);
  });
});

chrome.tabs?.onRemoved.addListener((tabId) => withPending(async () => {
  const all = await getPending();
  if (all[tabId]) { delete all[tabId]; await setPending(all); }
}));
