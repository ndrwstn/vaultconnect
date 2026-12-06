// End-to-end test: VaultConnect as passkey provider in headless Firefox (via WebDriver BiDi) against a
// local test site on http://localhost: create a passkey, sign in with it, verify like a relying party, cancel.
// Credentials from env: VAULTCONNECT_SERVER, VAULTCONNECT_EMAIL, VAULTCONNECT_PASSWORD.
// Usage: node tests/e2e-passkey-firefox.mjs [path-to-firefox]
import http from 'node:http';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { KeyRing } from '../src/core/account.js';
import { decryptPasskeys, indexEntry, loginSecrets, encryptLoginUpdate } from '../src/core/vault.js';
import { decryptString } from '../src/core/crypto.js';
import { retryLogin } from './lib/ratelimit.mjs';
import { credentials, reporter, sleep, extensionCopy, secondClient } from './lib/common.mjs';
import { launchFirefox } from './lib/firefox.mjs';

const { server, email, password } = credentials();
const RP_NAME = `VaultConnect Passkey Test FF ${Date.now()}`;
const { check, finish } = reporter();
const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');

/** Minimal CBOR decoder, enough for attestation objects and COSE keys. */
function cborDecode(buf) {
  let i = 0;
  const len = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[i++];
    if (ai === 25) { const v = buf.readUInt16BE(i); i += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(i); i += 4; return v; }
    throw new Error('CBOR length');
  };
  const item = () => {
    const b = buf[i++], major = b >> 5, n = len(b & 31);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2) { const v = buf.subarray(i, i + n); i += n; return v; }
    if (major === 3) { const v = buf.subarray(i, i + n).toString('utf8'); i += n; return v; }
    if (major === 4) return Array.from({ length: n }, item);
    if (major === 5) { const m = new Map(); for (let k = 0; k < n; k++) m.set(item(), item()); return m; }
    throw new Error(`CBOR major ${major}`);
  };
  const v = item();
  return { value: v, rest: buf.subarray(i) };
}

// ---------- vault access like a second device (verification + cleanup) ----------
const other = await secondClient({ server, email, password }, 'vaultconnect-e2e-passkey')();
async function findTestItems() {
  const sync = await other.api.sync();
  const ring = new KeyRing(other.userKey);
  await ring.loadFromSync(sync);
  const out = [];
  for (const c of sync.ciphers ?? []) {
    if (c.type !== 1 || c.deletedDate) continue;
    const name = await decryptString(c.name, await ring.cipherKey(c)).catch(() => '');
    if (name.startsWith('VaultConnect Passkey Test')) out.push({ c, name, passkeys: await decryptPasskeys(c, ring) });
  }
  return out;
}

const site = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>RP</title><h1>Test RP</h1>'); }).listen(0, '127.0.0.1');
await new Promise((r) => site.once('listening', r));
const ORIGIN = `http://localhost:${site.address().port}`;

// ---------- extension copy + Firefox ----------
const { work, ext, manifest, cleanup } = await extensionCopy({ server, allSites: true, prefix: 'vaultconnect-ff-' });
const GECKO_ID = manifest.browser_specific_settings.gecko.id;
const browser = await launchFirefox({ ext, work, geckoId: GECKO_ID });
const { bidi, evalIn, waitFor } = browser;

const SER = `(c) => ({ id: c.id, isPKC: c instanceof PublicKeyCredential,
  clientDataJSON: new TextDecoder().decode(c.response.clientDataJSON),
  attestationObject: c.response.attestationObject ? btoa(String.fromCharCode(...new Uint8Array(c.response.attestationObject))) : null,
  publicKey: c.response.getPublicKey ? btoa(String.fromCharCode(...new Uint8Array(c.response.getPublicKey()))) : null,
  authenticatorData: c.response.authenticatorData ? btoa(String.fromCharCode(...new Uint8Array(c.response.authenticatorData))) : null,
  signature: c.response.signature ? btoa(String.fromCharCode(...new Uint8Array(c.response.signature))) : null })`;
const bytesJs = (b64url) => `Uint8Array.from(atob('${fromB64u(b64url).toString('base64')}'), c => c.charCodeAt(0))`;
const challenge = () => b64u(crypto.getRandomValues(new Uint8Array(32)));
const USER_ID = b64u(Buffer.from('ff-user-42'));
const createCall = (ch) => `navigator.credentials.create({ publicKey: {
  rp: { id: 'localhost', name: ${JSON.stringify(RP_NAME)} }, user: { id: ${bytesJs(USER_ID)}, name: 'bob@example.test', displayName: 'Bob' },
  challenge: ${bytesJs(ch)}, pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } })`;

const createUVCall = (ch) => `navigator.credentials.create({ publicKey: {
  rp: { id: 'localhost', name: ${JSON.stringify(`${RP_NAME} UV`)} },
  user: { id: ${bytesJs(b64u(Buffer.from('ff-uv-user')))}, name: 'carol@example.test', displayName: 'Carol' },
  challenge: ${bytesJs(ch)}, pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  authenticatorSelection: { residentKey: 'required', userVerification: 'required' } } })`;

try {
  const inst = await browser.install();
  check('Firefox: extension installed', inst.id === GECKO_ID);
  const opts = inst.opts;
  const passkeyWindow = async (ms = 8000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(200)) {
      const { contexts } = await bidi('browsingContext.getTree', {});
      const c = contexts.find((x) => x.url.includes('/src/passkey/passkey.html'))?.context;
      if (c && await waitFor(c, `document.readyState === 'complete' && !!document.getElementById('site').textContent`, 3000)) return c;
    }
    return null;
  };
  const msg = (type, payload = {}) => evalIn(opts, `chrome.runtime.sendMessage(${JSON.stringify({ type, ...payload })})`);
  const r = await retryLogin(() => msg('login', { server, email, password }));
  check('login', r?.ok && r.data.ok, r?.error ?? '');
  const st = await msg('setSettings', { settings: { passkeys: true } });
  check('passkeys enabled', st.ok && st.data.passkeys === true);

  const { context: rp } = await bidi('browsingContext.create', { type: 'tab' });
  await bidi('browsingContext.navigate', { context: rp, url: `${ORIGIN}/`, wait: 'complete' });
  const start = (call) => evalIn(rp, `(window.__out = null, (${call}).then((c) => { window.__out = { ok: (${SER})(c) }; },
    (e) => { window.__out = { err: e.name + ': ' + e.message }; }), true)`);
  const outcome = (ms) => waitFor(rp, 'window.__out', ms);
  check('page script active (platform authenticator reported)', await evalIn(rp, 'PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()'));

  const ch1 = challenge();
  await start(createCall(ch1));
  let win = await passkeyWindow();
  check('create: VaultConnect window opens', !!win);
  const head = win && await evalIn(win, `document.getElementById('headline').textContent + document.getElementById('site').textContent`);
  check('create: window names the site', head === 'Save a passkey for localhost', head);
  if (win) { await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`); }
  const c1 = await outcome(20000);
  check('create: page receives a credential', !!c1?.ok, c1?.err ?? '');
  const cred = c1.ok;
  const cd1 = JSON.parse(cred.clientDataJSON);
  check('create: clientDataJSON origin/challenge', cd1.type === 'webauthn.create' && cd1.origin === ORIGIN && cd1.challenge === ch1);
  check('create: instanceof PublicKeyCredential', cred.isPKC);
  const ad = cborDecode(Buffer.from(cred.attestationObject, 'base64')).value.get('authData');
  check('create: rpIdHash + flags (no UV for preferred)', ad.subarray(0, 32).equals(createHash('sha256').update('localhost').digest()) && ad[32] === 0x59);
  const pub = createPublicKey({ key: Buffer.from(cred.publicKey, 'base64'), format: 'der', type: 'spki' });
  const stored = (await findTestItems()).find((x) => x.name === RP_NAME);
  check('vault: passkey stored', stored?.passkeys?.[0]?.rpId === 'localhost' && stored.passkeys[0].userName === 'bob@example.test');
  await sleep(1500);

  const ch2 = challenge();
  await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(ch2)}, rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: ${bytesJs(cred.id)} }] } })`);
  win = await passkeyWindow();
  check('get: VaultConnect window opens', !!win);
  if (win) { await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`); }
  const g1 = await outcome(20000);
  check('get: page receives an assertion', !!g1?.ok, g1?.err ?? '');
  const a = g1.ok;
  const ad2 = Buffer.from(a.authenticatorData, 'base64');
  const signed = Buffer.concat([ad2, createHash('sha256').update(a.clientDataJSON).digest()]);
  check('get: signature verifies', verify('sha256', signed, pub, Buffer.from(a.signature, 'base64')) && JSON.parse(a.clientDataJSON).challenge === ch2);

  await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  if (win) await evalIn(win, `document.getElementById('cancel').click()`);
  const g2 = await outcome(10000);
  check('cancel: NotAllowedError', g2?.err?.startsWith('NotAllowedError'), g2?.err ?? '');

  // Locked: Firefox unlocks only in the unlock window (a normal window); the passkey window's "Unlock" opens it
  // and continues with the passkey list after unlocking.
  await msg('lock');
  await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  check('locked: passkey window offers "Unlock" without a password field', win && await evalIn(win, `!document.getElementById('unlock').hidden && document.getElementById('pw').hidden`));
  if (win) {
    await evalIn(win, `(document.querySelector('#unlock button').click(), true)`);
    let uw = null;
    for (let i = 0; i < 40 && !uw; i++) {
      uw = (await bidi('browsingContext.getTree', {})).contexts.find((c) => c.url.includes('startup=1'))?.context ?? null;
      if (!uw) await sleep(250);
    }
    check('locked: "Unlock" opens the unlock window', !!uw);
    if (uw) {
      await waitFor(uw, `!document.getElementById('v-locked').hidden`);
      await evalIn(uw, `(document.getElementById('unlock-pw').value = ${JSON.stringify(password)}, document.getElementById('unlock-btn').click(), true)`);
    }
    const listed = await waitFor(win, `!document.getElementById('choose').hidden && [...document.querySelectorAll('.choice')].map((e) => e.textContent).join()`, 20000);
    check('locked: after unlocking the passkey window lists the passkey', listed?.includes('bob@example.test'), listed ?? '');
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`);
  }
  const g4 = await outcome(20000);
  check('locked: sign-in completes after unlock', !!g4?.ok, g4?.err ?? '');

  // Item that asks for the master password again: the window asks before signing in.
  {
    const item = (await findTestItems()).find((x) => x.name === RP_NAME);
    const sync = await other.api.sync();
    const ring = new KeyRing(other.userKey);
    await ring.loadFromSync(sync);
    const c = sync.ciphers.find((x) => x.id === item.c.id);
    const e = await indexEntry(c, ring), sec = await loginSecrets(c, ring);
    const req = await encryptLoginUpdate(c, { name: e.name, username: sec.username, password: sec.password, totp: sec.totp,
      notes: sec.notes, uris: e.uris, folderId: e.folderId, favorite: e.favorite }, ring, { userId: other.userId });
    await other.api.updateCipher(c.id, { ...req, reprompt: 1 }); // as another client would
    await msg('sync');
  }
  await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  if (win) {
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
    await evalIn(win, `document.getElementById('ok').click()`);
    check('re-prompt item: the passkey window asks for the master password', !!(await waitFor(win, `document.querySelector('dialog.reprompt')?.open === true`, 5000)));
    check('re-prompt item: nothing signed before confirming', (await outcome(600)) == null);
    await evalIn(win, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`).catch(() => {});
  }
  const g3 = await outcome(20000);
  check('re-prompt item: confirmed, then signed in', !!g3?.ok, g3?.err ?? '');

  // Popup: the item's passkeys with details; a marked one is deleted with Save, the other stays.
  {
    const item = (await findTestItems()).find((x) => x.name === RP_NAME);
    const sync = await other.api.sync();
    const ring = new KeyRing(other.userKey);
    await ring.loadFromSync(sync);
    const c = sync.ciphers.find((x) => x.id === item.c.id);
    const e = await indexEntry(c, ring), sec = await loginSecrets(c, ring);
    const req = await encryptLoginUpdate(c, { name: e.name, username: sec.username, password: sec.password, totp: sec.totp,
      notes: sec.notes, uris: e.uris, folderId: e.folderId, favorite: e.favorite, passkey: { credentialId: crypto.randomUUID(),
        keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: 'unused', rpId: 'localhost', rpName: RP_NAME,
        userHandle: b64u(Buffer.from('second')), userName: 'second@example.test', userDisplayName: 'Second', counter: 0,
        discoverable: 'true', creationDate: '2026-03-03T14:05:00.000Z' } }, ring, { userId: other.userId });
    await other.api.updateCipher(c.id, { ...req, reprompt: 1 });
    await msg('sync');
    const base = await evalIn(opts, 'location.origin');
    const { context: pop } = await bidi('browsingContext.create', { type: 'tab' });
    await bidi('browsingContext.navigate', { context: pop, url: `${base}/src/popup/popup.html`, wait: 'complete' });
    await waitFor(pop, `!!document.querySelector('#items li[data-id="${item.c.id}"]')`, 10000);
    await evalIn(pop, `(document.querySelector('#items li[data-id="${item.c.id}"] .a-edit').click(), true)`);
    await waitFor(pop, `document.querySelector('dialog.reprompt')?.open === true || !document.getElementById('v-item').hidden`, 5000);
    if (await evalIn(pop, `document.querySelector('dialog.reprompt')?.open === true`)) {
      await evalIn(pop, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`);
    }
    await waitFor(pop, `!document.getElementById('v-item').hidden && document.querySelectorAll('#f-pk-list li').length > 0`, 8000);
    const rows = await evalIn(pop, `[...document.querySelectorAll('#f-pk-list li')].map((li) => ({ name: li.querySelector('.pk-name').textContent,
      meta: li.querySelector('.pk-meta').textContent, canRemove: !li.querySelector('button').hidden }))`);
    check('popup: both passkeys listed with account and details', rows?.length === 2 && rows.some((r) => r.name === 'bob@example.test')
      && rows.some((r) => r.name === 'second@example.test') && rows.every((r) => /^Created .*localhost · ECDSA P-256/.test(r.meta) && r.canRemove), JSON.stringify(rows));
    await evalIn(pop, `([...document.querySelectorAll('#f-pk-list li')].find((li) => li.querySelector('.pk-name').textContent === 'bob@example.test').querySelector('button').click(), true)`);
    check('popup: marked passkey struck through, note shown', await evalIn(pop,
      `document.querySelectorAll('#f-pk-list li.removed').length === 1 && !document.getElementById('f-pk-note').hidden`));
    await evalIn(pop, `(document.getElementById('f-save').click(), true)`);
    await waitFor(pop, `!document.getElementById('v-list').hidden`, 10000);
    const left = (await findTestItems()).find((x) => x.name === RP_NAME)?.passkeys ?? [];
    check('popup: after Save only the other passkey is stored', left.length === 1 && left[0].userName === 'second@example.test', JSON.stringify(left.map((x) => x.userName)));
    await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: ${bytesJs(cred.id)} }] } })`);
    check('removed passkey: VaultConnect no longer offers it (no window)', !(await passkeyWindow(2000)));
  }

  // ---- required user verification: wrong password, then a real confirmation ----
  const ch5 = challenge();
  await start(createUVCall(ch5));
  win = await passkeyWindow();
  check('uv required create: window asks for the master password', !!win && await evalIn(win,
    `!document.getElementById('uv').hidden && document.getElementById('choose').hidden`));
  if (win) {
    await evalIn(win, `(document.getElementById('uv-pw').value = 'wrong-password', document.getElementById('uv').requestSubmit(), true)`);
    await sleep(500);
    const wrong = await evalIn(win, `document.getElementById('err').textContent`);
    check('uv required create: wrong password refused', /wrong master password|not the key/i.test(wrong) && await evalIn(win, `document.getElementById('choose').hidden`), wrong);
    check('uv required create: nothing signed after wrong password', (await outcome(600)) == null);
    await evalIn(win, `(document.getElementById('uv-pw').value = ${JSON.stringify(password)}, document.getElementById('uv').requestSubmit(), true)`);
    await evalIn(win, `(window.dispatchEvent(new Event('focus')), true)`).catch(() => {});
    await waitFor(win, `!document.getElementById('choose').hidden`, 5000);
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
    await evalIn(win, `document.getElementById('ok').click()`);
  }
  const c5 = await outcome(20000);
  check('uv required create: page receives a credential', !!c5?.ok, c5?.err ?? '');
  const ad5 = c5?.ok && cborDecode(Buffer.from(c5.ok.attestationObject, 'base64')).value.get('authData');
  check('uv required create: UV flag set', ad5?.[32] === 0x5d, ad5 ? `0x${ad5[32].toString(16)}` : 'no authData');
  if (c5?.ok) {
    await start(`navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost', userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: ${bytesJs(c5.ok.id)} }] } })`);
    win = await passkeyWindow();
    check('uv required get: window asks for the master password', !!win && await evalIn(win,
      `!document.getElementById('uv').hidden && document.getElementById('choose').hidden`));
    if (win) {
      await evalIn(win, `(document.getElementById('uv-pw').value = 'wrong-password', document.getElementById('uv').requestSubmit(), true)`);
      await sleep(500);
      const wrong = await evalIn(win, `document.getElementById('err').textContent`);
      check('uv required get: wrong password refused', /wrong master password|not the key/i.test(wrong) && await evalIn(win, `document.getElementById('choose').hidden`), wrong);
      check('uv required get: nothing signed after wrong password', (await outcome(600)) == null);
      await evalIn(win, `(document.getElementById('uv-pw').value = ${JSON.stringify(password)}, document.getElementById('uv').requestSubmit(), true)`);
      await evalIn(win, `(window.dispatchEvent(new Event('focus')), true)`).catch(() => {});
      await waitFor(win, `!document.getElementById('choose').hidden`, 5000);
      await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
      await evalIn(win, `document.getElementById('ok').click()`);
    }
    const g5 = await outcome(20000);
    check('uv required get: page receives an assertion', !!g5?.ok, g5?.err ?? '');
    const ad5g = g5?.ok && Buffer.from(g5.ok.authenticatorData, 'base64');
    check('uv required get: UV flag set', ad5g?.[32] === 0x1d, ad5g ? `0x${ad5g[32].toString(16)}` : 'no authData');
  }
} catch (e) {
  check('no exception', false, e.stack);
} finally {
  for (const x of await findTestItems().catch(() => [])) {
    await other.api.deleteCipherPermanently(x.c.id).then(() => console.log(`cleanup: deleted ${x.name}`), (e) => console.error(`cleanup failed: ${e.message}`));
  }
  site.close();
  await browser.close();
  await cleanup();
}
finish();
