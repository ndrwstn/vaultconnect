// "Fill anyway?" counts only for the tab and site the warning named.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const mem = {};
let tab = { id: 1, url: 'https://other.example/login' };
const injected = [];
let lastArgs = null;
let nextResult = null;
globalThis.chrome = {
  storage: {
    local: { get: async (k) => Object.fromEntries([k].flat().map((x) => [x, mem[x]])), set: async (o) => Object.assign(mem, o), remove: async () => {} },
    session: { get: async () => ({ lastActivity: Date.now() }), set: async () => {}, remove: async () => {}, setAccessLevel: async () => {} },
  },
  tabs: { query: async () => [tab] },
  scripting: { executeScript: async ({ args }) => { injected.push(args[0]); lastArgs = args; return [{ result: nextResult ?? { user: true, password: true } }]; } },
};

const { state } = await import('../src/bg/store.js');
const { fill } = await import('../src/bg/items.js');
const { KeyRing } = await import('../src/core/account.js');
const { SymmetricKey, encrypt, randomBytes } = await import('../src/core/crypto.js');

const userKey = SymmetricKey.fromBytes(randomBytes(64));
state.ring = new KeyRing(userKey);
state.ciphers = new Map([['c1', { id: 'c1', type: 1, login: { username: await encrypt('alice', userKey), password: await encrypt('pw', userKey) } }]]);
state.index = [{ id: 'c1', uris: [{ uri: 'https://bank.com', match: null }] }];

test('a confirmation names the tab and origin it is about', async () => {
  const r = await fill({ id: 'c1' });
  assert.deepEqual(r, { confirm: 'mismatch', host: 'other.example', tabId: 1, origin: 'https://other.example' });
  assert.equal(injected.length, 0);
});

test('the tab moved to another site after the warning: nothing is filled, the user is asked again', async () => {
  const ok = { tabId: 1, origin: 'https://other.example' };
  tab = { id: 1, url: 'https://attacker.example/' };
  const r = await fill({ id: 'c1', confirmed: ok });
  assert.equal(r.confirm, 'mismatch');
  assert.equal(r.origin, 'https://attacker.example');
  assert.equal(injected.length, 0);
  tab = { id: 2, url: 'https://other.example/login' }; // same site, other tab
  assert.equal((await fill({ id: 'c1', confirmed: ok })).confirm, 'mismatch');
  assert.equal((await fill({ id: 'c1', confirmed: true })).confirm, 'mismatch', 'a bare true (older popup) is not a confirmation');
  assert.equal(injected.length, 0);
});

test('confirmed for this tab and origin: fills there, with that origin re-checked in the page', async () => {
  tab = { id: 1, url: 'https://other.example/login' };
  const r = await fill({ id: 'c1', confirmed: { tabId: 1, origin: 'https://other.example' } });
  assert.equal(r.ok, true);
  assert.deepEqual(injected, ['https://other.example']);
});

test('a login with a TOTP secret hands the current one-time code to the page, one without hands none', async () => {
  state.ciphers.set('c2', { id: 'c2', type: 1, login: {
    username: await encrypt('bob', userKey), password: await encrypt('pw2', userKey), totp: await encrypt('JBSWY3DPEHPK3PXP', userKey),
  } });
  state.index.push({ id: 'c2', uris: [{ uri: 'https://bank.com', match: null }] });
  tab = { id: 3, url: 'https://bank.com/login' };
  assert.equal((await fill({ id: 'c2' })).ok, true);
  assert.equal(lastArgs[0], 'https://bank.com');
  assert.match(lastArgs[3], /^\d{6}$/);
  assert.equal((await fill({ id: 'c1' })).ok, true);
  assert.equal(lastArgs[3], null);
});

test('custom fields: text and hidden values reach the page; booleans, linked and empty ones do not', async () => {
  state.ciphers.set('c4', { id: 'c4', type: 1, login: { username: await encrypt('carol', userKey), password: await encrypt('pw4', userKey) }, fields: [
    { type: 1, name: await encrypt('pin', userKey), value: await encrypt('4821', userKey) },
    { type: 0, name: await encrypt('note', userKey), value: await encrypt('n', userKey) },
    { type: 2, name: await encrypt('bool', userKey), value: await encrypt('true', userKey) },
    { type: 3, name: await encrypt('linked', userKey), value: await encrypt('x', userKey) },
    { type: 1, name: await encrypt('empty', userKey), value: null },
    { type: 0, name: await encrypt('long', userKey), value: await encrypt('x'.repeat(2000), userKey) },
  ] });
  state.index.push({ id: 'c4', uris: [{ uri: 'https://bank.com', match: null }] });
  tab = { id: 4, url: 'https://bank.com/login' };
  assert.equal((await fill({ id: 'c4' })).ok, true);
  assert.deepEqual(lastArgs[4], [{ name: 'pin', value: '4821' }, { name: 'note', value: 'n' }, { name: 'long', value: 'x'.repeat(2000) }]);
  assert.equal(lastArgs[4][2].value.length, 2000, 'custom field values are never truncated');
});

test('custom fields stay in the vault when the item hides its passwords', async () => {
  state.ciphers.set('c5', { id: 'c5', type: 1, viewPassword: false, login: { username: await encrypt('dave', userKey), password: await encrypt('pw5', userKey) }, fields: [
    { type: 1, name: await encrypt('pin', userKey), value: await encrypt('9999', userKey) },
  ] });
  state.index.push({ id: 'c5', uris: [{ uri: 'https://bank.com', match: null }] });
  tab = { id: 5, url: 'https://bank.com/login' };
  assert.equal((await fill({ id: 'c5' })).ok, true);
  assert.deepEqual(lastArgs[4], []);
  assert.equal(lastArgs[2], null);
});

test('an extra field counts as filled, with or without a matching custom field', async () => {
  tab = { id: 6, url: 'https://bank.com/login' };
  nextResult = { user: true, password: true, extra: true, found: { user: true, password: true, extra: true } };
  let r = await fill({ id: 'c4' });
  assert.equal(r.ok, true);
  assert.equal(r.extra, true);
  nextResult = { user: true, password: true, extra: false, found: { user: true, password: true, extra: true } };
  r = await fill({ id: 'c4' });
  assert.equal(r.ok, true, 'a PIN field without a custom field is not an error');
  assert.equal(r.extra, false);
  nextResult = { user: false, password: false, otp: false, extra: false, clearedExtra: true, found: { user: false, password: false, otp: false, extra: true } };
  r = await fill({ id: 'c4' });
  assert.equal(r.ok, true, 'clearing a stale extra field alone is a successful fill');
  assert.equal(r.clearedExtra, true);
  nextResult = null;
});

test('a username field on the page but no username in the login: the error says so', async () => {
  state.ciphers.set('c3', { id: 'c3', type: 1, login: { password: await encrypt('pw3', userKey) } });
  state.index.push({ id: 'c3', uris: [{ uri: 'https://bank.com', match: null }] });
  tab = { id: 3, url: 'https://bank.com/login' };
  nextResult = { user: false, password: false, otp: false, found: { user: true, password: false, otp: false } };
  await assert.rejects(fill({ id: 'c3' }), /This login has no username for the fields on this page/);
  nextResult = { user: false, password: false, otp: false, found: { user: false, password: false, otp: false } };
  await assert.rejects(fill({ id: 'c3' }), /No login fields found on this page/);
  nextResult = null;
});
