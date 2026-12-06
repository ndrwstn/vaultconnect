// A lock must win against work that started while unlocked: restore after a worker
// restart, an index build after a sync, and an unlock that is still finishing.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const local = {}, sess = {};
let gate = null; // when set, local.get waits for it (simulates slow storage / decryption)
const store = (mem) => ({
  get: async (k) => { if (gate && mem === local) await gate; return Object.fromEntries([k].flat().map((x) => [x, mem[x]])); },
  set: async (o) => { Object.assign(mem, o); },
  remove: async (k) => { for (const x of [k].flat()) delete mem[x]; },
});
globalThis.chrome = { storage: { local: store(local), session: { ...store(sess), setAccessLevel: async () => {} } } };
// Decryption waits for the gate too, so an index build can be held in the middle.
const subtleDecrypt = crypto.subtle.decrypt.bind(crypto.subtle);
crypto.subtle.decrypt = async (...a) => { if (gate) await gate; return subtleDecrypt(...a); };

const { state, ensureRestored, clearUnlocked, buildIndex, setUnlocked } = await import('../src/bg/store.js');
const { SymmetricKey, randomBytes, encrypt } = await import('../src/core/crypto.js');

const userKey = SymmetricKey.fromBytes(randomBytes(64));
// one login, so building the index has something to decrypt (where the gate can hold it)
const vault = { ciphers: [{ id: 'c1', type: 1, name: await encrypt('Bank', userKey), login: { uris: [] } }], folders: [], collections: [], profile: { id: 'u', organizations: [] }, syncedAt: 1 };
local.account = { server: 'https://vault.test', email: 'a@example.com' };
local.vault = vault;
const hold = () => { let open; gate = new Promise((r) => { open = r; }); return () => { gate = null; open(); }; };
const tick = () => new Promise((r) => setTimeout(r, 5));

test('a lock during a restore is not undone by the restore', async () => {
  sess.userKey = userKey.toB64(); sess.lastActivity = Date.now();
  const release = hold();
  const restoring = ensureRestored();
  await tick();
  await clearUnlocked(); // the auto-lock alarm fires while the restore is still decrypting
  release();
  assert.equal(await restoring, false);
  assert.equal(state.ring, null);
  assert.equal(sess.userKey, undefined);
  assert.equal(await ensureRestored(), false, 'nothing left to restore from');
});

test('a lock during an index build after a sync is not undone', async () => {
  await setUnlocked(userKey, vault);
  assert.ok(state.ring);
  const release = hold();
  const building = buildIndex(vault);
  await tick();
  await clearUnlocked();
  release();
  assert.equal(await building, false);
  assert.equal(state.ring, null);
});

test('a lock while an unlock is finishing wins: the unlock fails and leaves no key behind', async () => {
  const release = hold();
  const unlocking = setUnlocked(userKey, vault);
  await tick();
  await clearUnlocked();
  release();
  await assert.rejects(unlocking, /Locked/);
  assert.equal(state.ring, null);
  assert.equal(sess.userKey, undefined);
});

test('normal restore still works', async () => {
  sess.userKey = userKey.toB64(); sess.lastActivity = Date.now();
  assert.equal(await ensureRestored(), true);
  assert.ok(state.ring);
  await clearUnlocked();
});

// The auto-lock deadline is enforced where the vault is used, not only by a (postponable) alarm.
test('an expired auto-lock deadline locks instead of restoring', async () => {
  sess.userKey = userKey.toB64(); sess.lastActivity = Date.now() - 16 * 60_000; // default: 15 minutes
  assert.equal(await ensureRestored(), false);
  assert.equal(sess.userKey, undefined);
  assert.equal(state.ring, null);
});

test('an expired deadline also locks a vault that is unlocked in memory', async () => {
  await setUnlocked(userKey, vault);
  assert.equal(await ensureRestored(), true);
  sess.lastActivity = Date.now() - 16 * 60_000;
  assert.equal(await ensureRestored(), false);
  assert.equal(state.ring, null);
});

test('a key without any recorded activity counts as expired', async () => {
  sess.userKey = userKey.toB64(); delete sess.lastActivity;
  assert.equal(await ensureRestored(), false);
  assert.equal(sess.userKey, undefined);
});

test('lockMinutes 0 never locks on idle', async () => {
  local.settings = { lockMinutes: 0 };
  sess.userKey = userKey.toB64(); sess.lastActivity = Date.now() - 999 * 60_000;
  assert.equal(await ensureRestored(), true);
  await clearUnlocked();
  delete local.settings;
});

test('the auto-lock alarm is created only when missing', async () => {
  const { readFile } = await import('node:fs/promises');
  const main = await readFile(new URL('../src/bg/main.js', import.meta.url), 'utf8');
  assert.doesNotMatch(main, /^chrome\.alarms\.create\('autolock'/m);
  assert.match(main, /chrome\.alarms\.get\('autolock'\)\.then\(\(a\) => a \|\| chrome\.alarms\.create\('autolock'/);
});

const { issueUvGrant, useUvGrant, dropUvGrants, pruneGrants, clearGrants } = await import('../src/bg/reprompt.js');

test('passkey UV grants are for one request, used once, and cleared by a lock', () => {
  assert.throws(() => useUvGrant('req-2', issueUvGrant('req-1')), /Confirm your identity first/);
  const grant = issueUvGrant('req-1');
  useUvGrant('req-1', grant);
  assert.throws(() => useUvGrant('req-1', grant), /Confirm your identity first/);
  const pending = issueUvGrant('req-1');
  clearGrants();
  assert.throws(() => useUvGrant('req-1', pending), /Confirm your identity first/);
});

test('a finished passkey request drops its UV grants', () => {
  const grant = issueUvGrant('req-1');
  dropUvGrants('req-1');
  assert.throws(() => useUvGrant('req-1', grant), /Confirm your identity first/);
});

test('expired grants are pruned', () => {
  issueUvGrant('req-1');
  issueUvGrant('req-2');
  assert.equal(pruneGrants(Date.now() + 61_000), 2);
});

test('the auto-lock deadline is checked before pending-save cleanup', async () => {
  const { readFile } = await import('node:fs/promises');
  const main = await readFile(new URL('../src/bg/main.js', import.meta.url), 'utf8');
  const alarm = main.slice(main.indexOf('chrome.alarms.onAlarm'), main.indexOf('chrome.runtime.onInstalled'));
  const lock = alarm.indexOf('await ensureRestored();');
  const sweep = alarm.indexOf('await sweepPending();');
  assert.ok(lock >= 0 && sweep >= 0 && lock < sweep, JSON.stringify({ lock, sweep }));
});
