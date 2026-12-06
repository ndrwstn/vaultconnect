// Registering the on-page and passkey scripts: overlapping syncs (settings change, permissions.onAdded, start-up)
// must not register the same id twice. The fake chrome.scripting rejects duplicate ids, as the browser does, and
// answers asynchronously, so unserialised calls interleave between "check" and "register".
import { test } from 'node:test';
import assert from 'node:assert/strict';

const local = {}, sess = {};
const store = (mem) => ({
  get: async (k) => Object.fromEntries([k].flat().map((x) => [x, mem[x]])),
  set: async (o) => { Object.assign(mem, o); },
  remove: async (k) => { for (const x of [k].flat()) delete mem[x]; },
});
const tick = () => new Promise((r) => setTimeout(r, 1));
const registered = new Map();
const badges = new Map();
let badgeGate = null, badgeHeld = false, badgeStarted = null;
let granted = true;
globalThis.chrome = {
  storage: { local: store(local), session: { ...store(sess), setAccessLevel: async () => {} } },
  action: {
    setBadgeText: async ({ tabId, text }) => {
      if (badgeGate && tabId === 1 && !badgeHeld) { badgeHeld = true; badgeStarted?.(); await badgeGate; }
      badges.set(tabId, text);
    },
    setBadgeBackgroundColor: async () => {},
    setBadgeTextColor: async () => {},
  },
  permissions: { contains: async () => { await tick(); return granted; } },
  scripting: {
    getRegisteredContentScripts: async ({ ids }) => { await tick(); return ids.filter((id) => registered.has(id)).map((id) => registered.get(id)); },
    registerContentScripts: async (scripts) => {
      await tick();
      for (const s of scripts) if (registered.has(s.id)) throw new Error(`Duplicate script ID '${s.id}'`);
      for (const s of scripts) registered.set(s.id, s);
    },
    unregisterContentScripts: async ({ ids }) => {
      await tick();
      for (const id of ids) if (!registered.has(id)) throw new Error(`Nonexistent script ID '${id}'`);
      for (const id of ids) registered.delete(id);
    },
  },
};

const { syncContentScript, sweepPending, clearAllPending, pendingFor, pendingDraft, handlePageMessage } = await import('../src/bg/onpage.js');
const ALL = ['vaultconnect-page', 'vaultconnect-pk-page', 'vaultconnect-pk-bridge'];

test('overlapping syncs register each script once', async () => {
  local.settings = { keyInFields: true, passkeys: true };
  const results = await Promise.all(Array.from({ length: 5 }, () => syncContentScript()));
  for (const r of results) assert.deepEqual(r, { active: true, granted: true, passkeys: true });
  assert.deepEqual([...registered.keys()].sort(), [...ALL].sort());
});

test('overlapping syncs after switching off remove the scripts without errors', async () => {
  local.settings = { keyInFields: false, savePrompt: false, passkeys: false };
  await Promise.all(Array.from({ length: 5 }, () => syncContentScript()));
  assert.equal(registered.size, 0);
});

test('a later sync sees the settings saved after an earlier one started', async () => {
  local.settings = {};
  const first = syncContentScript(); // e.g. permissions.onAdded, before the setting is saved
  local.settings = { savePrompt: true };
  const second = syncContentScript(); // the settings change itself
  await first;
  assert.equal((await second).active, true);
  assert.ok(registered.has('vaultconnect-page'));
});

test('a failed sync does not block the following ones', async () => {
  const orig = chrome.permissions.contains;
  chrome.permissions.contains = async () => { throw new Error('boom'); };
  await assert.rejects(syncContentScript(), /boom/);
  chrome.permissions.contains = orig;
  granted = false;
  assert.equal((await syncContentScript()).active, false);
  assert.equal(registered.size, 0);
});

test('expired pending logins are dropped without a popup read', async () => {
  sess.pending = {
    1: { at: Date.now() - 11 * 60_000, password: 'old', host: 'old.example' },
    2: { at: Date.now(), password: 'new', host: 'new.example' },
  };
  assert.equal(await sweepPending(), true);
  assert.deepEqual(Object.keys(sess.pending), ['2']);
  assert.equal(badges.get(1), '');
  assert.equal(await sweepPending(), false);
  assert.deepEqual(Object.keys(sess.pending), ['2']);
});

test('a lock during a sweep cannot resurrect pending logins', async () => {
  sess.pending = {
    1: { at: Date.now() - 11 * 60_000, password: 'old', host: 'old.example' },
    2: { at: Date.now(), password: 'new', host: 'new.example' },
  };
  let release, started;
  badgeGate = new Promise((r) => { release = r; });
  badgeHeld = false;
  const startedP = new Promise((r) => { started = r; });
  badgeStarted = started;
  const sweeping = sweepPending();
  await startedP;
  const clearing = clearAllPending();
  await tick();
  release();
  badgeGate = null;
  badgeStarted = null;
  await Promise.all([sweeping, clearing]);
  assert.deepEqual(Object.keys(sess.pending ?? {}), []);
  assert.equal(badges.get(1), '');
});

test('pendingDraft refuses an expired entry even with its token', async () => {
  sess.pending = {
    3: { at: Date.now() - 11 * 60_000, token: 't', host: 'a.example', origin: 'https://a.example', username: 'u', password: 'p', kind: 'add' },
  };
  await assert.rejects(pendingDraft(3, 't'), /Nothing to save/);
  assert.deepEqual(Object.keys(sess.pending ?? {}), []);
});

test('a lock clears a submitted login and aborts work that started before it', async () => {
  local.settings = { savePrompt: true };
  sess.pending = {};
  const sender = { tab: { id: 9 }, frameId: 0, url: 'https://a.example', origin: 'https://a.example' };
  const submitting = handlePageMessage({ type: 'page:submit', username: 'u', password: 'p' }, sender);
  const clearing = clearAllPending();
  const [result] = await Promise.all([submitting, clearing]);
  assert.equal(result.ok, false, 'the pre-lock submit must not win');
  assert.deepEqual(Object.keys(sess.pending ?? {}), []);
  delete local.settings;
});

test('clear wins over a concurrent pending read', async () => {
  sess.pending = {
    4: { at: Date.now(), token: 't', host: 'a.example', origin: 'https://a.example', username: 'u', password: 'p', kind: 'add' },
  };
  await Promise.all([pendingFor(4), clearAllPending()]);
  assert.deepEqual(Object.keys(sess.pending ?? {}), []);
});
