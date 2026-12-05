// SPDX-License-Identifier: AGPL-3.0-or-later
// Login (master password, two-step login, "remember this device"), unlock (master password or security
// key), security-key registration, lock and logout.

import { VaultwardenApi, DeviceType, TwoFactorRequiredError, TwoFactorProvider } from '../core/api.js';
import { deriveLogin, unwrapUserKey, masterPasswordUnlockData } from '../core/account.js';
import { makeMasterKey, kdfStrength, checkKdf, purposeKey, encrypt, decryptString } from '../core/crypto.js';
import { wrapKeyFromPrf, wrapUserKey as wrapWithKey, unwrapUserKey as unwrapWithKey } from '../core/keyunlock.js';
import { b64u, fromB64u } from '../core/fido2.js';
import {
  state, local, session, getAccount, storeSync, doSync, setUnlocked, clearUnlocked, getKeyUnlock, setKeyUnlock,
  saveTokens, setAutoLockHandler, getSettings,
} from './store.js';
import { IS_FIREFOX } from '../core/env.js';
import { serverAllowed } from '../core/managed.js';
import { getManagedSettings, managedLoaded, managedStatus, refreshManaged } from './managed.js';
import { clearAllPending } from './onpage.js';
import { clearGrants } from './reprompt.js';
import { live, startLive, updateIcon, setServerLogoutHandler } from './status.js';
import { dlog } from './debug.js';

const describeKdf = (k) => (k.kdfType === 1
  ? `Argon2id, ${k.memory} MiB, ${k.iterations} iterations, ${k.parallelism} threads`
  : `PBKDF2, ${k.iterations.toLocaleString('en')} iterations`);

const normKdf = (k) => ({ t: k.kdfType, i: k.iterations, m: k.memory ?? null, p: k.parallelism ?? null });

const TFA_SUPPORTED = [TwoFactorProvider.WebAuthn, TwoFactorProvider.Authenticator];

/** Normalises the second factor sent by the settings page: { provider, token }. */
function secondFactor(tfa) {
  if (!tfa) return null;
  const provider = Number(tfa.provider);
  if (!TFA_SUPPORTED.includes(provider) || typeof tfa.token !== 'string' || !tfa.token) throw new Error('Invalid two-factor input');
  if (tfa.token.length > 8192) throw new Error('Invalid two-factor input');
  const token = provider === TwoFactorProvider.Authenticator ? tfa.token.replace(/\s/g, '') : tfa.token;
  return { provider, token };
}

// ---------- "remember this device" (2FA) ----------
// Kept across logout (that is what "remember this device" means), encrypted with a key derived from the master
// key: on its own the stored token is useless, and it only skips the second factor after the right password.
const REMEMBER_PURPOSE = 'vaultconnect remember-device token v1';
const isEnc = (v) => typeof v === 'string' && /^2\.[^|]+\|[^|]+\|[^|]+$/.test(v);

async function loadRememberToken(server, email, key) {
  const { rememberToken: r } = await local.get('rememberToken');
  if (!r || r.server !== server || r.email !== email || !isEnc(r.enc)) return null;
  // Fails after a master-password change: then the server simply asks for the second factor again.
  return decryptString(r.enc, key).catch(() => null);
}

async function saveRememberToken(server, email, token, key) {
  if (token) await local.set({ rememberToken: { server, email, enc: await encrypt(token, key) } });
  else await local.remove('rememberToken');
}

// A login waiting for its second factor: kept in memory only (never stored), for a few minutes. Lets the second
// step run in another page (e.g. the security-key window) without asking for the master password again.
let pendingTfa = null;
const PENDING_TFA_MS = 5 * 60_000;

/** A managed server policy must also hold for a login that was prepared earlier. */
async function assertManagedServer(server) {
  let managed = await getManagedSettings();
  if (!managedLoaded() && managedStatus() === 'initialising') {
    // One immediate retry instead of refusing a login during a short Firefox start-up race;
    // still fail closed if the browser cannot produce a definitive answer.
    managed = await refreshManaged();
  }
  if (!managedLoaded()) {
    // No policy has ever been confirmed (initialising, or every read failed): fail closed for a
    // new authentication instead of guessing that there is no managed server.
    throw new Error('Managed settings are unavailable. Please try again.');
  }
  if (!serverAllowed(server, managed)) {
    throw new Error('The server is managed by your organization');
  }
}

/** Forget a prepared login and any half-finished two-factor step (policy changes). */
export async function clearPendingLogin() {
  pendingTfa = null;
  await session.remove('pendingLogin');
}

export async function login({ server, email, password, remember, acceptKdfChange = false }) {
  email = String(email).trim().toLowerCase();
  pendingTfa = null;
  await assertManagedServer(server);
  const prev = await getAccount();
  // This browser's device identity (not secret) survives logout: the server binds "remember this device" to it.
  const device = prev?.device ?? (await local.get('device')).device ?? {
    type: IS_FIREFOX ? DeviceType.FirefoxExtension : DeviceType.ChromeExtension,
    identifier: crypto.randomUUID(),
    name: IS_FIREFOX ? 'firefox' : 'chrome',
  };
  await local.set({ device });
  const api = new VaultwardenApi({ baseUrl: server, device });
  api.log = (what, d) => dlog('api', what, d);
  dlog('lock', 'login started');
  const pre = await api.prelogin(email);
  dlog('lock', 'prelogin', { kdfType: pre.kdf.kdfType, iterations: pre.kdf.iterations, memoryMiB: pre.kdf.memory ?? null, parallelism: pre.kdf.parallelism ?? null });
  checkKdf(pre.kdf);
  // KDF downgrade protection: refuse settings weaker than the last ones seen for this account,
  // unless the user confirms they changed them (a malicious server could otherwise get a cheap hash).
  const kdfKey = `${api.base}|${email}`;
  const { kdfSeen = {} } = await local.get('kdfSeen');
  const prevKdf = kdfSeen[kdfKey];
  if (prevKdf && kdfStrength(pre.kdf) < kdfStrength(prevKdf) && !acceptKdfChange) {
    dlog('lock', 'login stopped: server asks for weaker KDF settings than before');
    return { kdfWeaker: { from: describeKdf(prevKdf), to: describeKdf(pre.kdf) } };
  }
  const { masterKey, serverHash } = await deriveLogin(email, password, pre);
  const rememberKey = await purposeKey(masterKey, REMEMBER_PURPOSE);
  const rememberToken = await loadRememberToken(api.base, email, rememberKey);
  const ctx = { api, email, pre, prev, kdfSeen, kdfKey, masterKey, serverHash, rememberToken, rememberKey };

  let tok;
  try {
    if (rememberToken) {
      tok = await api.login(email, serverHash, { token: rememberToken, provider: TwoFactorProvider.Remember }).catch((e) => {
        if (e instanceof TwoFactorRequiredError) return api.login(email, serverHash);
        throw e;
      });
    } else tok = await api.login(email, serverHash);
  } catch (e) {
    if (e instanceof TwoFactorRequiredError) return askSecondFactor(ctx, e);
    throw e;
  }
  return completeLogin(ctx, tok, password);
}

function askSecondFactor(ctx, e) {
  dlog('lock', 'two-factor required', { providers: e.providers });
  const providers = TFA_SUPPORTED.filter((p) => e.providers.includes(p));
  // The WebAuthn challenge is handed to the server's own connector page (popup/login.js).
  const webauthn = providers.includes(TwoFactorProvider.WebAuthn) ? e.providerData[TwoFactorProvider.WebAuthn] ?? null : null;
  pendingTfa = { ...ctx, at: Date.now(), twoFactor: { providers, webauthn } };
  return { twoFactor: pendingTfa.twoFactor };
}

/** Second step of a login (authenticator code or security key), from the popup or the security-key window. */
export async function loginSecondFactor({ tfa, remember }) {
  const ctx = pendingTfa;
  if (!ctx || Date.now() - ctx.at > PENDING_TFA_MS) {
    pendingTfa = null;
    throw new Error('The login timed out. Please enter your master password again.');
  }
  const second = secondFactor(tfa);
  if (!second) throw new Error('Invalid two-factor input');
  try {
    await assertManagedServer(ctx.api.base);
  } catch (e) {
    pendingTfa = null; // the policy changed after the first step: start over under the managed server
    throw e;
  }
  dlog('lock', 'sending second factor', { provider: second.provider });
  let tok;
  try {
    tok = await ctx.api.login(ctx.email, ctx.serverHash, { ...second, remember });
  } catch (e) {
    if (e instanceof TwoFactorRequiredError) return askSecondFactor(ctx, e); // fresh challenge
    throw e; // e.g. wrong code: the pending login stays for another try
  }
  pendingTfa = null;
  return completeLogin(ctx, tok, null);
}

/** What the security-key window needs to continue a pending login (no secrets). */
export function pendingSecondFactor() {
  const ctx = pendingTfa;
  if (!ctx || Date.now() - ctx.at > PENDING_TFA_MS) return null;
  return { server: ctx.api.base, email: ctx.email, ...ctx.twoFactor };
}

async function completeLogin(ctx, tok, password) {
  // Final check after the network round-trip, before any account/token is persisted.
  await assertManagedServer(ctx.api.base);
  const { api, email, pre, prev, kdfSeen, kdfKey, masterKey, rememberToken, rememberKey } = ctx;
  const fromToken = masterPasswordUnlockData(tok, email);
  const unlockData = fromToken ?? { salt: pre.salt ?? email, kdf: pre.kdf, wrappedUserKey: tok.key };
  const sameKdf = unlockData.salt === (pre.salt ?? email) && JSON.stringify(normKdf(unlockData.kdf)) === JSON.stringify(normKdf(pre.kdf));
  if (!sameKdf && password == null) throw new Error('Please log in again with your master password.');
  const mk = sameKdf ? masterKey : await makeMasterKey(password, unlockData.salt, unlockData.kdf);
  const userKey = await unwrapUserKey(mk, unlockData.wrappedUserKey);

  // Security keys stay valid while the user key is the same (same account on the same server).
  const sameAccount = prev?.email === email && prev?.server === api.base;
  if (!sameAccount) await local.remove(['keyUnlock']);
  await local.set({
    kdfSeen: { ...kdfSeen, [kdfKey]: unlockData.kdf },
    account: {
      server: api.base, email, device: api.device, unlock: unlockData,
    },
  });
  await saveRememberToken(api.base, email, tok.twoFactorToken ?? rememberToken ?? null, rememberKey);
  await saveTokens(api.tokens, userKey);
  api.onTokens = (tokens) => saveTokens(tokens).catch(() => {});
  state.api = api;
  const sync = await api.sync();
  await storeSync(sync);
  await setUnlocked(userKey, sync);
  await session.remove('pendingLogin');
  await startLive();
  await updateIcon();
  dlog('lock', 'logged in and unlocked', { logins: state.index.length, v2: state.ring.v2 });
  return { ok: true, items: state.index.length, failures: state.failures, v2: state.ring.v2 };
}

/** The user key from the master password, checked locally against the stored unlock data (nothing is sent). */
async function userKeyFromPassword(password) {
  const account = await getAccount();
  if (!account) throw new Error('Not set up');
  const mk = await makeMasterKey(String(password ?? ''), account.unlock.salt, account.unlock.kdf);
  try {
    return await unwrapUserKey(mk, account.unlock.wrappedUserKey);
  } catch (e) {
    if (/MAC mismatch/.test(e.message)) throw new Error('Wrong master password');
    throw e;
  }
}

/** The user key from a registered security key's answer ({ credentialId, prf }, after its PIN). */
async function userKeyFromKey({ credentialId, prf }) {
  if (!(await getAccount())) throw new Error('Not set up');
  const k = (await getKeyUnlock()).find((x) => x.id === credentialId);
  if (!k) throw new Error('This security key is not registered for unlocking');
  try {
    return await unwrapWithKey(k.wrapped, await wrapKeyFromPrf(fromB64u(prf), fromB64u(credentialId)));
  } catch {
    throw new Error('The security key could not unlock the vault. Use the master password (and register the key again if your vault key changed).');
  }
}

/**
 * The user confirms it is them again (master password or security key) while the vault is unlocked: true only
 * if that yields the same user key. For items that ask for the master password again (see bg/reprompt.js).
 */
export async function confirmIdentity({ password, keyAnswer }) {
  if (!state.ring) throw new Error('Locked');
  const userKey = keyAnswer ? await userKeyFromKey(keyAnswer) : await userKeyFromPassword(password);
  return userKey.toB64() === state.ring.userKey.toB64();
}

export async function unlock({ password }) {
  const { vault } = await local.get('vault');
  let userKey;
  try {
    userKey = await userKeyFromPassword(password);
  } catch (e) {
    if (e.message === 'Wrong master password') dlog('lock', 'unlock failed: wrong master password');
    throw e;
  }
  return finishUnlock(userKey, vault, 'unlocked');
}

async function finishUnlock(userKey, vault, how) {
  if (vault) await setUnlocked(userKey, vault);
  else await session.set({ userKey: userKey.toB64(), lastActivity: Date.now() });
  // Refresh in the background; offline unlock still works with the cached vault.
  doSync().catch(() => {});
  await startLive();
  await updateIcon();
  dlog('lock', how);
  return { ok: true };
}

// ---------- unlock with a security key (WebAuthn PRF; ceremonies run in extension pages) ----------

const MAX_UNLOCK_KEYS = 5;

/**
 * Relying party of the unlock credential. Chromium accepts the extension's own id (the default, no rp.id).
 * Firefox refuses WebAuthn for moz-extension origins ("The operation is insecure") but lets an extension act
 * for a site it has host access to: there the credential belongs to the Vaultwarden server's host, which
 * VaultConnect has access to since login. (Its pages cannot use it without the salt stored here, and the server is
 * trusted anyway, see docs/design.md "Trust model".)
 */
const keyRpId = (account) => (IS_FIREFOX ? new URL(account.server).hostname : null);

export async function keyUnlockOptions() {
  return (await getKeyUnlock()).map((k) => ({ id: k.id, salt: k.salt, rpId: k.rpId ?? null }));
}

export async function keyUnlockList() {
  return (await getKeyUnlock()).map((k) => ({ id: k.id, name: k.name, created: k.created }));
}

export async function keyEnrollBegin() {
  const account = await getAccount();
  const keys = await getKeyUnlock();
  if (keys.length >= MAX_UNLOCK_KEYS) throw new Error(`At most ${MAX_UNLOCK_KEYS} security keys`);
  return {
    email: account.email, userId: b64u(crypto.getRandomValues(new Uint8Array(16))),
    salt: b64u(crypto.getRandomValues(new Uint8Array(32))), exclude: keys.map((k) => k.id),
    rpId: keyRpId(account),
  };
}

export async function keyEnrollFinish({ credentialId, salt, prf, name }) {
  const account = await getAccount();
  const id = fromB64u(credentialId), saltBytes = fromB64u(salt);
  if (!id.length || id.length > 1023 || saltBytes.length !== 32) throw new Error('Invalid key data');
  const wrapKey = await wrapKeyFromPrf(fromB64u(prf), id);
  const rpId = keyRpId(account);
  const entry = {
    id: credentialId, salt, wrapped: await wrapWithKey(state.ring.userKey, wrapKey),
    name: String(name ?? '').trim().slice(0, 64) || 'Security key', created: new Date().toISOString(),
    ...(rpId ? { rpId } : {}),
  };
  const keys = (await getKeyUnlock()).filter((k) => k.id !== credentialId);
  if (keys.length >= MAX_UNLOCK_KEYS) throw new Error(`At most ${MAX_UNLOCK_KEYS} security keys`);
  await setKeyUnlock([...keys, entry]);
  dlog('lock', 'security key registered for unlock', { keys: keys.length + 1 });
  return { ok: true };
}

export async function keyRemove({ id }) {
  const account = await getAccount();
  if (!account) throw new Error('Not set up');
  await setKeyUnlock((await getKeyUnlock()).filter((k) => k.id !== id));
  dlog('lock', 'security key removed from unlock');
  return { ok: true };
}

export async function unlockWithKey({ credentialId, prf }) {
  let userKey;
  try {
    userKey = await userKeyFromKey({ credentialId, prf });
  } catch (e) {
    dlog('lock', 'unlock with security key failed');
    throw e;
  }
  const { vault } = await local.get('vault');
  return finishUnlock(userKey, vault, 'unlocked with security key');
}

export async function lock(reason = 'locked') {
  dlog('lock', reason);
  live.stop();
  await clearUnlocked();
  clearGrants(); // confirmations for items that ask for the master password again
  await clearAllPending(); // a captured login for the "+" save prompt must not outlive the unlocked state
  await updateIcon();
}

export async function logout() {
  pendingTfa = null;
  await lock('logged out');
  await local.remove(['account', 'vault', 'tokens', 'keyUnlock']);
  state.api = null;
  await updateIcon();
  return { ok: true };
}

/** Settings page: remember server + email for the login window (no secrets; RAM only). */
export async function prepareLogin({ server, email }) {
  const u = new URL(String(server));
  if (!/^https?:$/.test(u.protocol)) throw new Error('Invalid server URL');
  const target = u.origin + u.pathname.replace(/\/$/, '');
  await assertManagedServer(target);
  const e = String(email ?? '').trim();
  if (!e || e.length > 254) throw new Error('Invalid email');
  await session.set({ pendingLogin: { server: target, email: e, at: Date.now() } });
  return { ok: true };
}

export async function pendingLogin() {
  const { pendingLogin: p } = await session.get('pendingLogin');
  return p && Date.now() - p.at < 30 * 60_000 ? { server: p.server, email: p.email } : null;
}

setServerLogoutHandler(logout);
setAutoLockHandler(async () => lock(`auto-lock after ${(await getSettings()).lockMinutes} min without activity`));
