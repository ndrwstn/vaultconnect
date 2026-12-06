// SPDX-License-Identifier: AGPL-3.0-or-later
// Background state: account, settings, sync cache, unlocked key ring and decrypted index.
//
// Storage rules:
//   storage.local   – account     { server, email, device, unlock }  (unlock = user key wrapped by the master key)
//                     rememberToken { server, email, enc }  2FA "remember device", encrypted with a key derived
//                                 from the master key; kept across logout
//                     device      this browser's device id for the server (kept across logout)
//                     tokens      server tokens, EncString encrypted with the user key (unreadable while locked)
//                     keyUnlock   [{ id, salt, wrapped, name, created }]  (user key wrapped by a security key)
//                     vault       ENCRYPTED sync data;  settings, kdfSeen
//   storage.session – the unlocked user key (RAM only, cleared on browser restart / lock)
//   JS heap         – key ring + decrypted index (names/URIs) and structure; rebuilt after a worker restart
// Nothing decrypted is ever written to storage.local.

import { VaultwardenApi } from '../core/api.js';
import { KeyRing } from '../core/account.js';
import { SymmetricKey, decryptString, encrypt } from '../core/crypto.js';
import { indexEntry, CipherType } from '../core/vault.js';
import { mergeSettings, withoutManaged } from '../core/managed.js';
import { getManagedSettings } from './managed.js';
import { dlog } from './debug.js';
import { DEFAULT_GENERATOR } from '../core/generator.js';

export const local = chrome.storage.local;
export const session = chrome.storage.session;
// The user key lives in storage.session: never expose it to content scripts (Chrome's default; made explicit).
session.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

export const DEFAULT_SETTINGS = Object.freeze({
  lockMinutes: 15,
  clipboardSeconds: 30,
  liveSync: true,
  newItemOrg: null, // null = personal vault, else organisation id
  newItemCollections: [], // collection ids used when newItemOrg is set
  keyInFields: false, // show the key in login fields on sites with saved logins
  savePrompt: false, // offer to save new / changed logins (toolbar +)
  blockedHosts: [], // hosts where the key is never shown
  debugLog: false, // record background communication (no secrets), memory only
  passkeys: false, // offer VaultConnect when websites create or use passkeys
  generator: DEFAULT_GENERATOR, // password generator: length and character sets
  preferKeyUnlock: true, // with a registered security key, the popup asks for it first
  unlockOnStartup: false, // open the unlock prompt when the browser starts
});

export const OrgUserType = Object.freeze({ Owner: 0, Admin: 1, User: 2, Manager: 3, Custom: 4 });

/**
 * @type {{ ring: KeyRing|null, index: any[], ciphers: Map<string, any>, failures: number,
 *          api: VaultwardenApi|null, lastSync: number, userId: string|null,
 *          folders: {id:string,name:string}[], orgs: any[], collections: any[] }}
 */
export const state = {
  ring: null, index: [], ciphers: new Map(), failures: 0, api: null, lastSync: 0, userId: null,
  folders: [], orgs: [], collections: [],
};
const listeners = new Set();
export const onVaultChanged = (fn) => listeners.add(fn);

export const getAccount = async () => (await local.get('account')).account ?? null;
/** Settings as stored locally (the user's own values, without policy overrides). */
export const getStoredSettings = async () => ({
  ...DEFAULT_SETTINGS,
  ...(await local.get('settings')).settings,
});
export const getSettings = async () => mergeSettings(
  DEFAULT_SETTINGS,
  (await local.get('settings')).settings,
  await getManagedSettings(),
);
/**
 * Writes a settings patch to storage.local. Managed scalar keys are dropped (the policy wins).
 * blockedHosts is the user's personal list; the policy hosts are added back when settings are read.
 */
export async function patchSettings(patch) {
  const clean = withoutManaged(patch, await getManagedSettings());
  const stored = { ...(await getStoredSettings()), ...clean };
  await local.set({ settings: stored });
  return getSettings();
}

// ---------- secrets kept apart from the account ----------

/** Security keys registered for unlocking. */
export async function getKeyUnlock() {
  return (await local.get('keyUnlock')).keyUnlock ?? [];
}

export async function setKeyUnlock(list) {
  await local.set({ keyUnlock: list });
}

/** Encrypt the server tokens with the user key: a copied browser profile cannot use them while locked. */
export async function saveTokens(tokens, userKey = state.ring?.userKey) {
  if (!userKey) throw new Error('Locked');
  await local.set({ tokens: await encrypt(JSON.stringify(tokens), userKey) });
}

async function loadTokens() {
  const { tokens } = await local.get('tokens');
  return typeof tokens === 'string' ? JSON.parse(await decryptString(tokens, state.ring.userKey)) : null;
}

let apiPending = null;
/** API client with the account's tokens. Needs the vault unlocked (the tokens are encrypted with the user key). */
export async function apiFor(account) {
  if (state.api && state.api.base === account.server) return state.api;
  if (!(await ensureRestored())) throw new Error('Locked');
  apiPending ??= (async () => {
    const api = new VaultwardenApi({ baseUrl: account.server, device: account.device });
    api.tokens = await loadTokens();
    api.log = (what, d) => dlog('api', what, d);
    api.onTokens = (tokens) => {
      dlog('api', 'access token refreshed');
      return saveTokens(tokens).catch((e) => dlog('api', 'saving refreshed tokens failed', { error: e.message }));
    };
    return (state.api = api);
  })().finally(() => { apiPending = null; });
  return apiPending;
}

export async function touch() { await session.set({ lastActivity: Date.now() }); }

const byName = (a, b) => (a.name ?? '').localeCompare(b.name ?? '', undefined, { sensitivity: 'base' });

/**
 * Lock generation: clearUnlocked() increments it. Work that started unlocked (restore, sync, index build)
 * checks it before writing keys back into `state`, so a lock in the middle of it cannot be undone.
 */
let lockGeneration = 0;
export const currentLockGeneration = () => lockGeneration;

/**
 * Decrypt index + structure from (encrypted) sync data and make it the unlocked state. Returns false
 * (and changes nothing) if the vault was locked since `generation` was taken.
 */
export async function buildIndex(sync, userKey = state.ring?.userKey, generation = lockGeneration) {
  if (!userKey || generation !== lockGeneration) return false;
  const ring = new KeyRing(userKey);
  await ring.loadFromSync(sync);
  const index = [];
  const ciphers = new Map();
  let failures = 0;
  for (const c of sync.ciphers ?? []) {
    if (c.type !== CipherType.Login || c.deletedDate) continue;
    try {
      const entry = await indexEntry(c, ring);
      failures += entry.uriFailures;
      index.push(entry);
      ciphers.set(c.id, c);
    } catch {
      failures++;
    }
  }
  index.sort(byName);

  const folders = [];
  for (const f of sync.folders ?? []) {
    try { folders.push({ id: f.id, name: await decryptString(f.name, ring.userKey) }); } catch { failures++; }
  }
  const orgs = (sync.profile?.organizations ?? [])
    .filter((o) => ring.orgKeys.has(o.id) && o.enabled !== false && (o.status ?? 2) === 2)
    .map((o) => ({ id: o.id, name: o.name, type: o.type, canManageAll: o.type === OrgUserType.Owner || o.type === OrgUserType.Admin }))
    .sort(byName);
  const collections = [];
  for (const c of sync.collections ?? []) {
    const key = ring.orgKeys.get(c.organizationId);
    if (!key) continue;
    try {
      collections.push({
        id: c.id, organizationId: c.organizationId, name: await decryptString(c.name, key),
        readOnly: !!c.readOnly, hidePasswords: !!c.hidePasswords, manage: !!c.manage, type: c.type ?? 0,
      });
    } catch { failures++; }
  }
  collections.sort(byName);

  if (generation !== lockGeneration) {
    dlog('lock', 'locked while the vault was being decrypted: result dropped');
    return false;
  }
  Object.assign(state, { ring, index, ciphers, failures, folders, orgs, collections, userId: sync.profile?.id ?? null });
  dlog('sync', 'index built', { logins: index.length, failures, folders: folders.length, orgs: orgs.length, collections: collections.length });
  for (const fn of listeners) fn();
  return true;
}

export async function storeSync(sync) {
  // Only server-encrypted data: the same content the server sends.
  const { ciphers, folders, collections, profile } = sync;
  await local.set({ vault: { ciphers, folders, collections, profile, syncedAt: Date.now() } });
  state.lastSync = Date.now();
}

let syncing = null;
let queued = null;
async function runSync() {
  const account = await getAccount();
  if (!account) throw new Error('Not set up');
  dlog('sync', 'sync started');
  const sync = await (await apiFor(account)).sync();
  dlog('sync', 'sync received', { items: sync.ciphers?.length ?? 0 });
  await storeSync(sync);
  if (state.ring) await buildIndex(sync);  // dropped if a lock happens meanwhile
  return sync;
}
/**
 * Pull /api/sync. A call while a sync is running must not reuse that (older) request: it may have
 * started before the change the caller wants to see. So it queues exactly one follow-up sync, which
 * all further callers share.
 */
export function doSync() {
  if (!syncing) {
    syncing = runSync().finally(() => { syncing = null; });
    return syncing;
  }
  if (!queued) dlog('sync', 'sync requested while one is running: follow-up queued');
  queued ??= syncing.catch(() => {}).then(() => { queued = null; return doSync(); });
  return queued;
}

export async function setUnlocked(userKey, sync) {
  const generation = lockGeneration;
  await session.set({ userKey: userKey.toB64(), lastActivity: Date.now() });
  if (generation !== lockGeneration || !(await buildIndex(sync, userKey, generation))) {
    await session.remove(['userKey', 'lastActivity', 'editDraft']); // a lock came in between: it wins
    throw new Error('Locked');
  }
}

/**
 * The auto-lock deadline. Checked wherever the vault is about to be used (ensureRestored), not only by
 * the alarm: a worker that keeps restarting could postpone an alarm, never this check. A missing
 * lastActivity while a key is there counts as due (fail closed).
 */
export async function lockDue(now = Date.now()) {
  const { lockMinutes } = await getSettings();
  if (!lockMinutes) return false; // 0 = only on browser restart
  const { lastActivity } = await session.get('lastActivity');
  return !lastActivity || now - lastActivity > lockMinutes * 60_000;
}
let autoLock = () => clearUnlocked(); // auth.js installs lock() (also clears pending saves, icon)
export const setAutoLockHandler = (fn) => { autoLock = fn; };

let restoring = null;
let locking = null; // the session-key removal of a lock in progress; restores wait for it
/** After a service-worker restart: rebuild in-memory state from storage.session + cached vault. */
export async function ensureRestored() {
  if (state.ring || (await session.get('userKey')).userKey) {
    if (await lockDue()) { await autoLock(); return false; }
  }
  if (state.ring) return true;
  if (locking) await locking;
  const generation = lockGeneration;
  const run = (restoring ??= (async () => {
    const { userKey } = await session.get('userKey');
    const { vault } = await local.get('vault');
    if (!userKey || !vault) return false;
    const ok = await buildIndex(vault, SymmetricKey.fromB64(userKey), generation);
    if (ok) state.lastSync = vault.syncedAt ?? 0;
    return ok;
  })().finally(() => { if (restoring === run) restoring = null; }));
  return run;
}

export async function clearUnlocked() {
  // Synchronously first: restores and syncs already running see the new generation and drop their result.
  lockGeneration++;
  restoring = null;
  // state.api goes too: it holds the decrypted tokens.
  Object.assign(state, { ring: null, api: null, index: [], ciphers: new Map(), failures: 0, folders: [], orgs: [], collections: [] });
  const removal = (locking = session.remove(['userKey', 'lastActivity', 'editDraft']));
  try { await removal; } finally { if (locking === removal) locking = null; }
}

/** Collections in an organisation the user may add items to. */
export function writableCollections(orgId) {
  return state.collections.filter((c) => c.organizationId === orgId && !c.readOnly);
}

/** Structure for the UI: folders, organisations with their collections. */
export function structure() {
  return {
    folders: state.folders,
    orgs: state.orgs.map((o) => ({
      ...o,
      collections: state.collections.filter((c) => c.organizationId === o.id)
        .map(({ id, name, readOnly, hidePasswords }) => ({ id, name, readOnly, hidePasswords })),
    })),
  };
}
