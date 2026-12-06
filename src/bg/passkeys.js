// SPDX-License-Identifier: AGPL-3.0-or-later
// Passkeys on websites. The page script hands navigator.credentials requests to VaultConnect; the origin
// always comes from the browser (sender.origin / sender.url), never from the page. Every create and every
// sign-in needs a click in VaultConnect's own window. Anything VaultConnect does not handle goes back to the browser.

import { openWindow } from '../ui/windows.js';
import { state, getSettings, ensureRestored, writableCollections } from './store.js';
import { useGrant, issueUvGrant, useUvGrant, dropUvGrants, RepromptAction } from './reprompt.js';
import { confirmIdentity } from './auth.js';
import { decryptPasskeys } from '../core/vault.js';
import { entryMatches } from '../core/match.js';
import {
  b64u, fromB64u, credentialIdToBytes, credentialIdToStored, validRpId, clientDataJSON, makeCredential,
  getAssertion, sha256, ES256,
} from '../core/fido2.js';
import { item, save, entry } from './items.js';
import { dlog } from './debug.js';

const MIN_TIMEOUT = 30_000, MAX_TIMEOUT = 600_000, DEFAULT_TIMEOUT = 300_000;
const reqs = new Map(); // request id → request (memory only)

const str = (v, max = 256) => (typeof v === 'string' ? v.slice(0, max) : '');
const b64uField = (v, maxBytes) => {
  const b = fromB64u(String(v ?? ''));
  if (!b.length || b.length > maxBytes) throw new Error('Invalid field');
  return b;
};
const idList = (list) => (Array.isArray(list) ? list.slice(0, 64) : [])
  .filter((c) => c?.type === 'public-key' && typeof c.id === 'string')
  .map((c) => b64u(fromB64u(c.id)));
const NotAllowed = { result: 'error', name: 'NotAllowedError', message: 'The operation either timed out or was not allowed.' };
const FALLBACK = { result: 'fallback' };

/** Origin the browser reports for the requesting frame; only top frames on https (or http://localhost). */
function senderOrigin(sender) {
  if (sender.tab?.id == null || sender.frameId !== 0) return null;
  let u;
  try { u = new URL(sender.origin ?? sender.url); } catch { return null; }
  if (u.protocol === 'https:' || (u.protocol === 'http:' && u.hostname === 'localhost')) return { origin: u.origin, host: u.hostname };
  return null;
}

/** Stored passkeys for an rpId (optionally limited to allowed credential ids). Vault must be unlocked. */
async function passkeysFor(rpId, allow = null) {
  const out = [];
  for (const e of state.index) {
    if (!e.passkeys || e.archived) continue;
    for (const p of await decryptPasskeys(state.ciphers.get(e.id), state.ring)) {
      if (p.rpId !== rpId) continue;
      let id;
      try { id = b64u(credentialIdToBytes(p.credentialId)); } catch { continue; }
      if (allow && !allow.has(id)) continue;
      out.push({ cipherId: e.id, index: p.index, id, name: e.name, reprompt: e.reprompt !== 0, userName: p.userName, userDisplayName: p.userDisplayName,
        orgName: state.orgs.find((o) => o.id === e.organizationId)?.name ?? null });
    }
  }
  return out;
}

function finish(req, response) {
  if (!reqs.has(req.id)) return;
  reqs.delete(req.id);
  dropUvGrants(req.id);
  clearTimeout(req.timer);
  if (req.windowId != null) chrome.windows.remove(req.windowId).catch(() => {});
  dlog('passkey', `${req.kind} finished`, { result: response.result, name: response.name ?? null });
  req.resolve(response);
}

async function openPasskeyWindow(req) {
  const w = await openWindow('passkey', { req: req.id });
  req.windowId = w.id;
}

chrome.windows.onRemoved.addListener((windowId) => {
  for (const r of reqs.values()) if (r.windowId === windowId) { r.windowId = null; finish(r, NotAllowed); }
});
chrome.tabs.onRemoved.addListener((tabId) => { for (const r of reqs.values()) if (r.tabId === tabId) finish(r, NotAllowed); });
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (!info.url) return;
  let origin = null;
  try { origin = new URL(info.url).origin; } catch { /* treat as navigation away */ }
  for (const r of reqs.values()) if (r.tabId === tabId && origin !== r.origin) finish(r, NotAllowed);
});

/** Parse and check a create/get request from the page. Returns null when the browser should handle it.
 * Only userVerification: "required" asks for a fresh check. "preferred" deliberately stays UP-only:
 * a click on an already unlocked vault is not verification, and UV is never asserted without one. */
function parseRequest(kind, o, host) {
  const challenge = b64u(b64uField(o.challenge, 1024));
  const timeout = Math.min(MAX_TIMEOUT, Math.max(MIN_TIMEOUT, Number(o.timeout) || DEFAULT_TIMEOUT));
  if (kind === 'create') {
    const rpId = str(o.rp?.id) || host;
    if (!validRpId(rpId, host)) throw Object.assign(new Error('Invalid rp.id'), { domName: 'SecurityError' });
    if (!(Array.isArray(o.pubKeyCredParams) ? o.pubKeyCredParams : []).some((p) => p?.type === 'public-key' && p.alg === ES256)) return null;
    if (o.authenticatorSelection?.authenticatorAttachment === 'cross-platform') return null; // site wants a security key
    const userId = b64u(b64uField(o.user?.id, 64));
    return {
      kind, challenge, timeout, rpId, rpName: str(o.rp?.name) || rpId,
      user: { id: userId, name: str(o.user?.name), displayName: str(o.user?.displayName) },
      exclude: new Set(idList(o.excludeCredentials)), credProps: !!o.extensions?.credProps,
      uvRequired: o.authenticatorSelection?.userVerification === 'required',
    };
  }
  const rpId = str(o.rpId) || host;
  if (!validRpId(rpId, host)) throw Object.assign(new Error('Invalid rpId'), { domName: 'SecurityError' });
  const allowList = idList(o.allowCredentials);
  return { kind, challenge, timeout, rpId, allow: allowList.length ? new Set(allowList) : null,
    uvRequired: o.userVerification === 'required' };
}

/** From the bridge content script: pk:create / pk:get. Resolves when the user has decided. */
export async function handlePasskeyMessage(msg, sender) {
  const s = await getSettings();
  const from = senderOrigin(sender);
  if (!s.passkeys || !from || s.blockedHosts.includes(from.host)) return FALLBACK;
  const kind = msg.type === 'pk:create' ? 'create' : msg.type === 'pk:get' ? 'get' : null;
  if (!kind) throw new Error('Unknown request');
  let parsed;
  try { parsed = parseRequest(kind, msg.options ?? {}, from.host); } catch (e) {
    dlog('passkey', `${kind} refused`, { host: from.host, error: e.message });
    return { result: 'error', name: e.domName ?? 'NotAllowedError', message: e.message };
  }
  if (!parsed) { dlog('passkey', `${kind}: handed to the browser`, { host: from.host }); return FALLBACK; }

  // Sign-in with nothing stored for this site: let the browser (security key, phone) handle it silently.
  if (kind === 'get' && (await ensureRestored()) && !(await passkeysFor(parsed.rpId, parsed.allow)).length) {
    dlog('passkey', 'get: no stored passkey, handed to the browser', { host: from.host });
    return FALLBACK;
  }

  // One request per tab: a new one replaces the previous.
  for (const r of reqs.values()) if (r.tabId === sender.tab.id) finish(r, NotAllowed);
  const req = { ...parsed, id: crypto.randomUUID(), tabId: sender.tab.id, origin: from.origin, host: from.host, windowId: null };
  dlog('passkey', `${kind} requested`, { host: from.host, rpId: parsed.rpId });
  return new Promise((resolve) => {
    req.resolve = resolve;
    req.timer = setTimeout(() => finish(req, NotAllowed), req.timeout);
    reqs.set(req.id, req);
    openPasskeyWindow(req).catch((e) => { dlog('passkey', 'window failed', { error: e.message }); finish(req, NotAllowed); });
  });
}

/** From the bridge when the page aborts (AbortSignal) or unloads. */
export function abortFromPage(sender) {
  for (const r of reqs.values()) if (r.tabId === sender.tab?.id) finish(r, { result: 'error', name: 'AbortError', message: 'Aborted' });
}

function getReq(id) {
  const r = reqs.get(id);
  if (!r) throw new Error('This request is no longer active');
  return r;
}

function newItemOwner(settings) {
  const org = settings.newItemOrg && state.orgs.find((o) => o.id === settings.newItemOrg);
  if (!org) return { organizationId: null, collectionIds: [], ownerName: null };
  const writable = new Set(writableCollections(org.id).map((c) => c.id));
  return { organizationId: org.id, collectionIds: settings.newItemCollections.filter((id) => writable.has(id)), ownerName: org.name };
}

// ---------- handlers for the VaultConnect passkey window (extension page) ----------

export const passkeyWindowHandlers = {
  /** What the window shows. Works while locked (then only origin and kind). */
  async pkInfo({ req: id }) {
    const r = getReq(id);
    const base = { kind: r.kind, origin: r.origin, host: r.host, rpId: r.rpId, rpName: r.rpName ?? null, user: r.user ?? null,
      uvRequired: !!r.uvRequired };
    if (!(await ensureRestored())) return { ...base, locked: true };
    if (r.kind === 'get') return { ...base, passkeys: await passkeysFor(r.rpId, r.allow) };
    const existing = r.exclude.size ? await passkeysFor(r.rpId, r.exclude) : [];
    const url = `${r.origin}/`;
    const targets = state.index
      .filter((e) => !e.archived && !e.passkeys && !e.readOnly && entryMatches(e, url))
      .map((e) => ({ id: e.id, name: e.name, host: e.uris[0]?.uri ?? null }));
    return { ...base, existing: existing.length > 0, targets, newOwner: newItemOwner(await getSettings()).ownerName };
  },

  /** A fresh master-password / security-key check for a UV-required request; returns a one-time grant. */
  async pkUvConfirm({ req: id, password, keyAnswer }) {
    const r = getReq(id);
    if (!r.uvRequired) return { grant: null };
    if (!(await confirmIdentity({ password, keyAnswer }))) throw new Error('That is not the key of this vault');
    // The request may have timed out, been aborted or navigated away while the password/key was checked.
    if (reqs.get(r.id) !== r) throw new Error('This request has ended');
    return { grant: issueUvGrant(r.id) };
  },

  /** Create the passkey, save it to the vault, then answer the site. target: 'new' or an item id. */
  async pkCreate({ req: id, target, uvGrant }) {
    const r = getReq(id);
    if (r.kind !== 'create') throw new Error('Wrong request');
    if (r.uvRequired) useUvGrant(r.id, uvGrant);
    if (r.exclude.size && (await passkeysFor(r.rpId, r.exclude)).length) {
      finish(r, { result: 'error', name: 'InvalidStateError', message: 'A passkey for this account is already stored.' });
      return { ok: true };
    }
    const cd = clientDataJSON({ type: 'webauthn.create', challenge: r.challenge, origin: r.origin });
    const made = await makeCredential({ rpId: r.rpId, clientDataHash: await sha256(cd), uv: r.uvRequired });
    const passkey = {
      credentialId: credentialIdToStored(made.credentialId), keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256',
      keyValue: b64u(made.pkcs8), rpId: r.rpId, rpName: r.rpName, userHandle: r.user.id, userName: r.user.name,
      userDisplayName: r.user.displayName, counter: '0', discoverable: 'true', creationDate: new Date().toISOString(),
    };
    // Save first: the site must never register a passkey that VaultConnect failed to store.
    if (target === 'new') {
      const owner = newItemOwner(await getSettings());
      await save({ item: {
        name: r.rpName || r.host, username: r.user.name, uris: [{ uri: r.origin, match: null }],
        organizationId: owner.organizationId, collectionIds: owner.collectionIds,
      } }, { passkey });
    } else {
      const { e } = entry(target);
      if (e.passkeys || e.readOnly || !entryMatches(e, `${r.origin}/`)) throw new Error('This item cannot take the passkey');
      await save({ id: target, item: await item({ id: target }) }, { passkey });
    }
    const id64 = b64u(made.credentialId);
    finish(r, { result: 'credential', credential: {
      id: id64, rawId: id64, clientDataJSON: b64u(cd), attestationObject: b64u(made.attestationObject),
      authenticatorData: b64u(made.authData), publicKey: b64u(made.spki), publicKeyAlgorithm: ES256,
      transports: ['hybrid', 'internal'], extensions: r.credProps ? { credProps: { rk: true } } : {},
    } });
    return { ok: true };
  },

  /** Sign in with a chosen passkey. */
  async pkGet({ req: id, cipherId, index, grant, uvGrant }) {
    const r = getReq(id);
    if (r.kind !== 'get') throw new Error('Wrong request');
    if (r.uvRequired) useUvGrant(r.id, uvGrant);
    useGrant(cipherId, RepromptAction.Passkey, grant); // items that ask for the master password again
    const { c } = entry(cipherId);
    const p = (await decryptPasskeys(c, state.ring))[index];
    const credId = p && b64u(credentialIdToBytes(p.credentialId));
    if (!p || p.rpId !== r.rpId || (r.allow && !r.allow.has(credId))) throw new Error('Passkey does not belong to this site');
    const cd = clientDataJSON({ type: 'webauthn.get', challenge: r.challenge, origin: r.origin });
    const stored = Number.parseInt(p.counter ?? '0', 10) || 0;
    const counter = stored > 0 ? stored + 1 : 0; // synced passkeys keep 0; imported ones with a counter count up
    const key = fromB64u(String(p.keyValue).replace(/\+/g, '-').replace(/\//g, '_'));
    const a = await getAssertion({ rpId: r.rpId, pkcs8: key, clientDataHash: await sha256(cd), counter, uv: r.uvRequired });
    if (counter) {
      await save({ id: cipherId, item: await item({ id: cipherId }) }, { passkeyCounter: { index, counter } })
        .catch((e) => dlog('passkey', 'counter update failed', { error: e.message }));
    }
    finish(r, { result: 'credential', credential: {
      id: credId, rawId: credId, clientDataJSON: b64u(cd), authenticatorData: b64u(a.authData),
      signature: b64u(a.signature), userHandle: p.userHandle || null,
    } });
    return { ok: true };
  },

  /** Let the browser handle it (security key, phone, other provider). */
  async pkFallback({ req: id }) { finish(getReq(id), FALLBACK); return { ok: true }; },
  async pkCancel({ req: id }) { finish(getReq(id), NotAllowed); return { ok: true }; },
  async pkPing({ req: id }) { getReq(id); return { ok: true }; }, // keeps the background awake while the window is open
};

export const PASSKEY_NEEDS_UNLOCK = ['pkUvConfirm', 'pkCreate', 'pkGet'];
