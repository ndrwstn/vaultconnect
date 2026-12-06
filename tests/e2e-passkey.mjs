// End-to-end test: VaultConnect as passkey provider in headless Chromium against a local test site on
// http://localhost. Creates a passkey (stored in the vault, Bitwarden format), signs in with it and checks
// every response like a relying party would; also checks fallback, cancel, exclusion and rpId checks.
// Credentials from env: VAULTCONNECT_SERVER, VAULTCONNECT_EMAIL, VAULTCONNECT_PASSWORD.
// Usage: node tests/e2e-passkey.mjs [path-to-chromium]
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import http from 'node:http';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { KeyRing } from '../src/core/account.js';
import { decryptPasskeys, indexEntry, loginSecrets, encryptLoginUpdate } from '../src/core/vault.js';
import { decryptString } from '../src/core/crypto.js';
import { retryLogin } from './lib/ratelimit.mjs';
import { credentials, reporter, sleep, extensionCopy, secondClient } from './lib/common.mjs';
import { launchChromium, profileIn } from './lib/chromium.mjs';

const { server, email, password } = credentials();
const RP_NAME = `VaultConnect Passkey Test ${Date.now()}`;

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

// ---------- test site ----------
const site = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>RP</title><h1>Test RP</h1>'); }).listen(0, '127.0.0.1');
await new Promise((r) => site.once('listening', r));
const ORIGIN = `http://localhost:${site.address().port}`;

// ---------- Chromium ----------
const { work, ext, cleanup } = await extensionCopy({ server, allSites: true, prefix: 'vaultconnect-pk-' });
const browser = await launchChromium({ ext, profile: profileIn(work) });
const { cdp, attach, open, evalIn, waitFor, extId } = browser;
const passkeyWindow = async (ms = 8000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(200)) {
    const { targetInfos } = await cdp('Target.getTargets');
    const t = targetInfos.find((x) => x.type === 'page' && x.url.includes('/src/passkey/passkey.html'));
    if (t) { const s = await attach(t.targetId); await waitFor(s, `document.readyState === 'complete' && !!document.getElementById('site').textContent`); return s; }
  }
  return null;
};
// VAULTCONNECT_SHOTS=<dir>: save screenshots of the passkey window.
const shot = async (s, name) => {
  if (!process.env.VAULTCONNECT_SHOTS || !s) return;
  const { data } = await cdp('Page.captureScreenshot', { format: 'png' }, s.sessionId);
  await writeFile(join(process.env.VAULTCONNECT_SHOTS, `${name}.png`), Buffer.from(data, 'base64'));
};
const windowCount = async () => (await cdp('Target.getTargets')).targetInfos.filter((x) => x.url.includes('/src/passkey/passkey.html')).length;

// Page helpers: start a WebAuthn call without awaiting it, then collect the outcome.
const SER = `(c) => ({ id: c.id, type: c.type, attachment: c.authenticatorAttachment, isPKC: c instanceof PublicKeyCredential,
  rawId: btoa(String.fromCharCode(...new Uint8Array(c.rawId))), ext: c.getClientExtensionResults(),
  json: JSON.parse(JSON.stringify(c)),
  clientDataJSON: new TextDecoder().decode(c.response.clientDataJSON),
  attestationObject: c.response.attestationObject ? btoa(String.fromCharCode(...new Uint8Array(c.response.attestationObject))) : null,
  publicKey: c.response.getPublicKey ? btoa(String.fromCharCode(...new Uint8Array(c.response.getPublicKey()))) : null,
  alg: c.response.getPublicKeyAlgorithm ? c.response.getPublicKeyAlgorithm() : null,
  authenticatorData: c.response.authenticatorData ? btoa(String.fromCharCode(...new Uint8Array(c.response.authenticatorData))) : null,
  signature: c.response.signature ? btoa(String.fromCharCode(...new Uint8Array(c.response.signature))) : null,
  userHandle: c.response.userHandle ? btoa(String.fromCharCode(...new Uint8Array(c.response.userHandle))) : null })`;
const start = (s, call) => evalIn(s, `window.__out = null; (${call}).then((c) => { window.__out = { ok: (${SER})(c) }; },
  (e) => { window.__out = { err: e.name + ': ' + e.message }; }); true`);
const outcome = (s, ms) => waitFor(s, 'window.__out', ms);

const USER_ID = b64u(Buffer.from('user-1234-abcd'));
const challenge = () => b64u(crypto.getRandomValues(new Uint8Array(32)));
const createCall = (ch, extra = '') => `navigator.credentials.create({ publicKey: {
  rp: { id: 'localhost', name: ${JSON.stringify(RP_NAME)} }, user: { id: Uint8Array.from(atob('${Buffer.from(fromB64u(USER_ID)).toString('base64')}'), c => c.charCodeAt(0)), name: 'alice@example.test', displayName: 'Alice' },
  challenge: Uint8Array.from(atob('${Buffer.from(fromB64u(ch)).toString('base64')}'), c => c.charCodeAt(0)),
  pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
  authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' }, extensions: { credProps: true }${extra} } })`;
const bytesJs = (b64url) => `Uint8Array.from(atob('${Buffer.from(fromB64u(b64url)).toString('base64')}'), c => c.charCodeAt(0))`;

let createdId = null;
try {
  check('extension loaded', !!extId);
  const opts = await open(`chrome-extension://${extId}/src/options/options.html`);
  const msg = (type, payload = {}) => evalIn(opts, `chrome.runtime.sendMessage(${JSON.stringify({ type, ...payload })})`);
  await msg('setSettings', { settings: { debugLog: true } });
  const login = await retryLogin(() => msg('login', { server, email, password }));
  check('logged in', login.ok && login.data.ok, login.error ?? '');
  const st = await msg('setSettings', { settings: { passkeys: true } });
  check('passkeys enabled (scripts registered)', st.ok && st.data.passkeys === true);

  const rp = await open(`${ORIGIN}/`);
  await cdp('Emulation.setFocusEmulationEnabled', { enabled: true }, rp.sessionId);
  check('page sees a platform authenticator', await evalIn(rp, 'PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()'));

  // ---- create ----
  const ch1 = challenge();
  await start(rp, createCall(ch1));
  let win = await passkeyWindow();
  check('create: VaultConnect window opens', !!win);
  const head = await evalIn(win, `document.getElementById('headline').textContent + document.getElementById('site').textContent + ' | ' + document.getElementById('who').textContent`);
  check('create: window names site and account', head === 'Save a passkey for localhost | Account: alice@example.test', head);
  check('create: "New login item" preselected', await evalIn(win, `document.querySelector('input[name=pick]:checked')?.value === 'new'`));
  // A key the user was typing must not approve. Not armed at first, focus on Cancel.
  check('create: confirm not armed right away, focus on Cancel',
    await evalIn(win, `document.getElementById('ok').disabled && document.activeElement?.id === 'cancel'`),
    await evalIn(win, `document.getElementById('ok').disabled + ' ' + document.activeElement?.id`));
  await shot(win, 'passkey-create');
  await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`);
  const c1 = await outcome(rp, 20000);
  check('create: page receives a credential', !!c1?.ok, c1?.err ?? '');
  const cred = c1.ok;
  createdId = cred.id;
  check('create: credential looks native', cred.isPKC && cred.type === 'public-key' && cred.attachment === 'platform' && cred.alg === -7);
  check('create: credProps.rk = true', cred.ext?.credProps?.rk === true);
  check('create: toJSON() works', cred.json?.id === cred.id && cred.json?.response?.attestationObject);
  const cd1 = JSON.parse(cred.clientDataJSON);
  check('create: clientDataJSON (type, challenge, origin from browser)', cd1.type === 'webauthn.create' && cd1.challenge === ch1 && cd1.origin === ORIGIN && cd1.crossOrigin === false, cred.clientDataJSON);
  const att = cborDecode(Buffer.from(cred.attestationObject, 'base64')).value;
  check('create: attestation "none"', att.get('fmt') === 'none' && att.get('attStmt').size === 0);
  const ad = att.get('authData');
  check('create: rpIdHash = sha256("localhost")', ad.subarray(0, 32).equals(createHash('sha256').update('localhost').digest()));
  check('create: flags UP BE BS AT (no UV for preferred)', ad[32] === 0x59, `0x${ad[32].toString(16)}`);
  const idLen = ad.readUInt16BE(53);
  const credIdBytes = ad.subarray(55, 55 + idLen);
  check('create: credential id in authData = id = rawId', b64u(credIdBytes) === cred.id && Buffer.from(cred.rawId, 'base64').equals(credIdBytes));
  const cose = cborDecode(ad.subarray(55 + idLen)).value;
  check('create: COSE key EC2 / ES256 / P-256', cose.get(1) === 2 && cose.get(3) === -7 && cose.get(-1) === 1);
  const pub = createPublicKey({ key: Buffer.from(cred.publicKey, 'base64'), format: 'der', type: 'spki' });
  const jwk = pub.export({ format: 'jwk' });
  check('create: getPublicKey() matches COSE key', b64u(cose.get(-2)) === jwk.x && b64u(cose.get(-3)) === jwk.y);
  check('create: window closed', (await windowCount()) === 0);

  // Stored in the vault in Bitwarden's format, readable by another client
  const items = await findTestItems();
  const stored = items.find((x) => x.name === RP_NAME);
  const p = stored?.passkeys?.[0];
  check('vault: new login item with the passkey', !!p && stored.passkeys.length === 1);
  check('vault: Bitwarden fido2Credentials fields', p && p.rpId === 'localhost' && p.keyType === 'public-key' && p.keyAlgorithm === 'ECDSA'
    && p.keyCurve === 'P-256' && p.userName === 'alice@example.test' && p.userDisplayName === 'Alice' && p.counter === '0'
    && p.discoverable === 'true' && p.userHandle === USER_ID && p.rpName === RP_NAME && !!p.creationDate, JSON.stringify({ ...p, keyValue: '…' }));
  check('vault: credentialId stored as GUID of the raw id', p && p.credentialId.replace(/-/g, '') === credIdBytes.toString('hex'));
  check('vault: login has username and site URI', stored && (await decryptString(stored.c.login.username, await (async () => { const r = new KeyRing(other.userKey); await r.loadFromSync(await other.api.sync()); return r.cipherKey(stored.c); })())) === 'alice@example.test');
  await sleep(1500); // let VaultConnect's own sync settle

  // ---- get (with allowCredentials) ----
  const ch2 = challenge();
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(ch2)}, rpId: 'localhost', userVerification: 'preferred',
    allowCredentials: [{ type: 'public-key', id: ${bytesJs(cred.id)} }] } })`);
  win = await passkeyWindow();
  check('get: VaultConnect window opens', !!win);
  const opt = await evalIn(win, `[...document.querySelectorAll('.choice')].map((e) => e.textContent).join(' / ')`);
  check('get: window lists the passkey', opt.includes('alice@example.test') && opt.includes(RP_NAME), opt);
  await shot(win, 'passkey-get');
  await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`);
  const g1 = await outcome(rp, 20000);
  check('get: page receives an assertion', !!g1?.ok, g1?.err ?? '');
  const a = g1.ok;
  const cd2 = JSON.parse(a.clientDataJSON);
  check('get: clientDataJSON', cd2.type === 'webauthn.get' && cd2.challenge === ch2 && cd2.origin === ORIGIN);
  const ad2 = Buffer.from(a.authenticatorData, 'base64');
  check('get: authData rpIdHash, flags UP BE BS (no UV for preferred), counter 0', ad2.subarray(0, 32).equals(createHash('sha256').update('localhost').digest())
    && ad2[32] === 0x19 && ad2.readUInt32BE(33) === 0 && ad2.length === 37);
  const signed = Buffer.concat([ad2, createHash('sha256').update(a.clientDataJSON).digest()]);
  check('get: signature verifies with the registered public key', verify('sha256', signed, pub, Buffer.from(a.signature, 'base64')));
  check('get: userHandle = user.id', a.userHandle && b64u(Buffer.from(a.userHandle, 'base64')) === USER_ID);
  check('get: id = credential id', a.id === cred.id && a.isPKC);

  // ---- confirming before the button is armed does nothing; a stray Enter cancels ----
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  // Deterministic, also on a slow machine: disarm first (the window disarms on blur), then confirm at once.
  const early = await evalIn(win, `(() => {
    window.dispatchEvent(new Event('blur'));
    const ok = document.getElementById('ok'), disarmed = ok.disabled;
    ok.click(); document.getElementById('choose').requestSubmit();
    return { disarmed, focus: document.activeElement?.id };
  })()`);
  check('early confirm: nothing signed before the button is armed', early.disarmed && (await outcome(rp, 600)) == null, JSON.stringify(early));
  await evalIn(win, `(window.dispatchEvent(new Event('focus')), true)`); // back in front: re-arms after 800 ms
  // In front first: Chromium may never finish delivering a key event to a window in the background, and the
  // call would hang (seen when several browsers run in parallel). Capped, so a problem fails instead of hanging.
  await cdp('Target.activateTarget', { targetId: win.targetId }).catch(() => {});
  await cdp('Page.bringToFront', {}, win.sessionId).catch(() => {});
  await cdp('Emulation.setFocusEmulationEnabled', { enabled: true }, win.sessionId).catch(() => {}); // focused even under load
  const capped = (p) => Promise.race([p, sleep(5000).then(() => { throw new Error('key event not delivered within 5 s'); })]);
  await capped(cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' }, win.sessionId));
  // Enter activates Cancel already on key down and the window closes: the key up may find no window any more.
  await capped(cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, win.sessionId)).catch(() => {});
  const stray = await outcome(rp, 10000);
  check('stray Enter in the new window cancels instead of signing', stray?.err?.startsWith('NotAllowedError'), stray?.err ?? JSON.stringify(stray));

  // ---- get (discoverable, no allowCredentials) → cancel ----
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  check('discoverable get: window opens', !!win);
  await evalIn(win, `document.getElementById('cancel').click()`);
  const g2 = await outcome(rp, 10000);
  check('cancel: page gets NotAllowedError', g2?.err?.startsWith('NotAllowedError'), g2?.err ?? JSON.stringify(g2));

  // ---- create with the existing credential excluded → InvalidStateError ----
  await start(rp, createCall(challenge(), `, excludeCredentials: [{ type: 'public-key', id: ${bytesJs(cred.id)} }]`));
  win = await passkeyWindow();
  const note = win && await evalIn(win, `document.getElementById('note').textContent`);
  check('exclude: window says the passkey exists', /already has a passkey/.test(note ?? ''), note);
  if (win) { await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`); }
  const c2 = await outcome(rp, 10000);
  check('exclude: page gets InvalidStateError', c2?.err?.startsWith('InvalidStateError'), c2?.err ?? '');

  // ---- wrong rpId → SecurityError, no window ----
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'example.com' } })`);
  const g3 = await outcome(rp, 5000);
  check('foreign rpId: SecurityError without a window', g3?.err?.startsWith('SecurityError') && (await windowCount()) === 0, g3?.err ?? '');

  // ---- unknown credential → handed to the browser (no VaultConnect window) ----
  await cdp('WebAuthn.enable', { enableUI: false }, rp.sessionId);
  await cdp('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } }, rp.sessionId);
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost', timeout: 3000,
    allowCredentials: [{ type: 'public-key', id: new Uint8Array(16).fill(9) }] } })`);
  const g4 = await outcome(rp, 15000);
  check('unknown credential: browser handles it (no VaultConnect window)', !!g4 && (await windowCount()) === 0, g4?.err ?? 'resolved');

  // ---- "Use browser or security key" → browser's own authenticator creates the credential ----
  await start(rp, createCall(challenge()));
  win = await passkeyWindow();
  if (win) await evalIn(win, `document.getElementById('fallback').click()`);
  const c3 = await outcome(rp, 15000);
  const viaBrowser = c3?.ok && JSON.parse(c3.ok.clientDataJSON).origin === ORIGIN && c3.ok.id !== cred.id;
  check('fallback: browser authenticator answers', viaBrowser, c3?.err ?? '');
  const after = await findTestItems();
  check('fallback: nothing stored in the vault', after.filter((x) => x.name === RP_NAME).length === 1);

  // ---- locked vault: the window asks for the master password first, then lists the passkey ----
  await msg('lock');
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  check('locked: window asks to unlock', win && await evalIn(win, `!document.getElementById('unlock').hidden && document.getElementById('choose').hidden`));
  if (win) {
    await evalIn(win, `(() => { document.getElementById('pw').value = ${JSON.stringify(password)}; document.getElementById('unlock').requestSubmit(); })()`);
    const listed = await waitFor(win, `!document.getElementById('choose').hidden && [...document.querySelectorAll('.choice')].map((e) => e.textContent).join()`, 20000);
    check('locked: after unlock the passkey is listed', listed?.includes('alice@example.test'), listed ?? '');
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000); await evalIn(win, `document.getElementById('ok').click()`);
  }
  const g5 = await outcome(rp, 20000);
  check('locked: sign-in completes after unlock', !!g5?.ok, g5?.err ?? '');

  // ---- item that asks for the master password again: the window asks before signing in ----
  const rpItem = (await findTestItems()).find((x) => x.name === RP_NAME);
  { // as another client would: the same update VaultConnect sends when saving, with "ask again" switched on
    const sync = await other.api.sync();
    const ring = new KeyRing(other.userKey);
    await ring.loadFromSync(sync);
    const c = sync.ciphers.find((x) => x.id === rpItem.c.id);
    const e = await indexEntry(c, ring), sec = await loginSecrets(c, ring);
    const req = await encryptLoginUpdate(c, { name: e.name, username: sec.username, password: sec.password, totp: sec.totp,
      notes: sec.notes, uris: e.uris, folderId: e.folderId, favorite: e.favorite }, ring, { userId: other.userId });
    await other.api.updateCipher(c.id, { ...req, reprompt: 1 });
  }
  await msg('sync');
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost' } })`);
  win = await passkeyWindow();
  if (win) {
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
    await evalIn(win, `document.getElementById('ok').click()`);
    check('re-prompt item: the passkey window asks for the master password', !!(await waitFor(win, `document.querySelector('dialog.reprompt')?.open === true`, 5000)));
    check('re-prompt item: nothing signed before confirming', (await outcome(rp, 600)) == null);
    await evalIn(win, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`).catch(() => {});
  }
  const g6 = await outcome(rp, 20000);
  check('re-prompt item: confirmed, then signed in', !!g6?.ok, g6?.err ?? '');

  // ---- popup: the item's passkeys with details; a marked one is deleted with Save, the other stays ----
  { // a second passkey on the same item, added as another client would
    const sync = await other.api.sync();
    const ring = new KeyRing(other.userKey);
    await ring.loadFromSync(sync);
    const c = sync.ciphers.find((x) => x.id === rpItem.c.id);
    const e = await indexEntry(c, ring), sec = await loginSecrets(c, ring);
    const req = await encryptLoginUpdate(c, { name: e.name, username: sec.username, password: sec.password, totp: sec.totp,
      notes: sec.notes, uris: e.uris, folderId: e.folderId, favorite: e.favorite, passkey: { credentialId: crypto.randomUUID(),
        keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: 'unused', rpId: 'localhost', rpName: RP_NAME,
        userHandle: b64u(Buffer.from('second')), userName: 'second@example.test', userDisplayName: 'Second', counter: 0,
        discoverable: 'true', creationDate: '2026-03-03T14:05:00.000Z' } }, ring, { userId: other.userId });
    await other.api.updateCipher(c.id, req);
  }
  await msg('sync');
  const pop = await open(`chrome-extension://${extId}/src/popup/popup.html`);
  await waitFor(pop, `!!document.querySelector('#items li[data-id="${rpItem.c.id}"]')`, 10000);
  await evalIn(pop, `document.querySelector('#items li[data-id="${rpItem.c.id}"] .a-edit').click(), true`);
  if (await waitFor(pop, `document.querySelector('dialog.reprompt')?.open === true || !document.getElementById('v-item').hidden`, 5000)
    && await evalIn(pop, `document.querySelector('dialog.reprompt')?.open === true`)) {
    await evalIn(pop, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`);
  }
  await waitFor(pop, `!document.getElementById('v-item').hidden && document.querySelectorAll('#f-pk-list li').length > 0`, 8000);
  const rows = await evalIn(pop, `[...document.querySelectorAll('#f-pk-list li')].map((li) => ({ name: li.querySelector('.pk-name').textContent,
    meta: li.querySelector('.pk-meta').textContent, canRemove: !li.querySelector('button').hidden }))`);
  check('popup: both passkeys listed with account and details', rows?.length === 2 && rows.some((r) => r.name === 'alice@example.test')
    && rows.some((r) => r.name === 'second@example.test') && rows.every((r) => /^Created .*localhost · ECDSA P-256/.test(r.meta) && r.canRemove), JSON.stringify(rows));
  await evalIn(pop, `[...document.querySelectorAll('#f-pk-list li')].find((li) => li.querySelector('.pk-name').textContent === 'alice@example.test').querySelector('button').click(), true`);
  check('popup: marked passkey struck through, note about the website shown', await evalIn(pop,
    `document.querySelectorAll('#f-pk-list li.removed').length === 1 && !document.getElementById('f-pk-note').hidden`));
  const stillTwo = (await findTestItems()).find((x) => x.name === RP_NAME)?.passkeys.length;
  check('popup: nothing deleted before Save', stillTwo === 2, String(stillTwo));
  await evalIn(pop, `document.getElementById('f-save').click(), true`);
  await waitFor(pop, `!document.getElementById('v-list').hidden`, 10000);
  const left = (await findTestItems()).find((x) => x.name === RP_NAME)?.passkeys ?? [];
  check('popup: after Save only the other passkey is stored', left.length === 1 && left[0].userName === 'second@example.test', JSON.stringify(left.map((x) => x.userName)));
  await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: ${bytesJs(cred.id)} }] } })`);
  await sleep(1500);
  check('removed passkey: VaultConnect no longer offers it (no window)', (await windowCount()) === 0);

  // ---- userVerification: required: a fresh master-password check before create and get ----
  const uvRpName = `${RP_NAME} UV`;
  const uvCall = (ch, extra = '') => createCall(ch, extra)
    .replace(JSON.stringify(RP_NAME), JSON.stringify(uvRpName))
    .replace("userVerification: 'preferred'", "userVerification: 'required'");
  const ch4 = challenge();
  await start(rp, uvCall(ch4));
  win = await passkeyWindow();
  check('uv required create: window asks for the master password', !!win && await evalIn(win,
    `!document.getElementById('uv').hidden && document.getElementById('choose').hidden`));
  if (win) {
    await evalIn(win, `(document.getElementById('uv-pw').value = 'wrong-password', document.getElementById('uv').requestSubmit(), true)`);
    await sleep(500);
    const wrong = await evalIn(win, `document.getElementById('err').textContent`);
    check('uv required create: wrong password refused', /wrong master password|not the key/i.test(wrong) && await evalIn(win, `document.getElementById('choose').hidden`), wrong);
    check('uv required create: nothing signed after wrong password', (await outcome(rp, 600)) == null);
    await evalIn(win, `(document.getElementById('uv-pw').value = ${JSON.stringify(password)}, document.getElementById('uv').requestSubmit(), true)`);
    await cdp('Target.activateTarget', { targetId: win.targetId }).catch(() => {});
    await cdp('Page.bringToFront', {}, win.sessionId).catch(() => {});
    await cdp('Emulation.setFocusEmulationEnabled', { enabled: true }, win.sessionId).catch(() => {});
    await evalIn(win, `(window.dispatchEvent(new Event('focus')), true)`).catch(() => {});
    await waitFor(win, `!document.getElementById('choose').hidden`, 5000);
    await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
    await evalIn(win, `document.getElementById('ok').click()`);
  }
  const c4 = await outcome(rp, 20000);
  check('uv required create: page receives a credential', !!c4?.ok, c4?.err ?? '');
  const ad4 = c4?.ok && cborDecode(Buffer.from(c4.ok.attestationObject, 'base64')).value.get('authData');
  check('uv required create: UV flag set', ad4?.[32] === 0x5d, ad4 ? `0x${ad4[32].toString(16)}` : 'no authData');
  if (c4?.ok) {
    await start(rp, `navigator.credentials.get({ publicKey: { challenge: ${bytesJs(challenge())}, rpId: 'localhost', userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: ${bytesJs(c4.ok.id)} }] } })`);
    win = await passkeyWindow();
    check('uv required get: window asks for the master password', !!win && await evalIn(win,
      `!document.getElementById('uv').hidden && document.getElementById('choose').hidden`));
    if (win) {
      await evalIn(win, `(document.getElementById('uv-pw').value = 'wrong-password', document.getElementById('uv').requestSubmit(), true)`);
      await sleep(500);
      const wrong = await evalIn(win, `document.getElementById('err').textContent`);
      check('uv required get: wrong password refused', /wrong master password|not the key/i.test(wrong) && await evalIn(win, `document.getElementById('choose').hidden`), wrong);
      check('uv required get: nothing signed after wrong password', (await outcome(rp, 600)) == null);
      await evalIn(win, `(document.getElementById('uv-pw').value = ${JSON.stringify(password)}, document.getElementById('uv').requestSubmit(), true)`);
      await cdp('Target.activateTarget', { targetId: win.targetId }).catch(() => {});
      await cdp('Page.bringToFront', {}, win.sessionId).catch(() => {});
      await cdp('Emulation.setFocusEmulationEnabled', { enabled: true }, win.sessionId).catch(() => {});
      await evalIn(win, `(window.dispatchEvent(new Event('focus')), true)`).catch(() => {});
      await waitFor(win, `!document.getElementById('choose').hidden`, 5000);
      await waitFor(win, `!document.getElementById('ok').disabled`, 5000);
      await evalIn(win, `document.getElementById('ok').click()`);
    }
    const g7 = await outcome(rp, 20000);
    check('uv required get: page receives an assertion', !!g7?.ok, g7?.err ?? '');
    const ad7 = g7?.ok && Buffer.from(g7.ok.authenticatorData, 'base64');
    check('uv required get: UV flag set', ad7?.[32] === 0x1d, ad7 ? `0x${ad7[32].toString(16)}` : 'no authData');
  }

  // ---- debug log: requests recorded, no key material or challenges ----
  const log = JSON.stringify((await msg('debugLog')).data);
  check('debug log records passkey requests', log.includes('create requested') && log.includes('get finished'));
  check('debug log has no key material or challenge', !log.includes('keyValue') && !log.includes(ch1) && !log.includes(ch2) && !log.includes('MIG'));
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
