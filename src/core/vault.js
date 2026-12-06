// SPDX-License-Identifier: AGPL-3.0-or-later
// Cipher (vault item) decryption and encryption.
// Index entries hold only name + URIs; secrets are decrypted on demand.

import { decryptString, decrypt, encrypt, SymmetricKey, randomBytes, b64encode, utf8, encStringType, EncType } from './crypto.js';

/** The background's answer when an action on an item that asks for the master password again needs a fresh
 * confirmation (bg/reprompt.js); the pages ask the user and repeat the action with the grant (ui/reprompt.js). */
export const REPROMPT_REQUIRED = 'This item asks for your master password again.';

export const CipherType = Object.freeze({ Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 });
const PASSWORD_HISTORY_MAX = 5;

const dec = (s, key) => (s ? decryptString(s, key) : Promise.resolve(null));
const enc = (v, key) => (v ? encrypt(v, key) : Promise.resolve(null));

const uriChecksum = async (uri) =>
  b64encode(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(uri))));

/** Decrypt only what search and URL matching need. */
export async function indexEntry(cipher, ring) {
  const key = await ring.cipherKey(cipher);
  // Modern items have a per-item key; Bitwarden clients write uriChecksum for every URI there. Treat a
  // missing checksum as tampering for them. Legacy items without a per-item key may predate checksums.
  // The checksum covers the URI text only: `match` and legacy whole-pair swaps remain unauthenticated.
  const requireChecksum = !!cipher.key;
  let uriFailures = 0;
  const uris = cipher.type === CipherType.Login
    ? (await Promise.all((cipher.login?.uris ?? []).map(async (u) => {
        const uri = await dec(u.uri, key);
        if (u.uriChecksum) {
          const checksum = await dec(u.uriChecksum, key);
          if (checksum !== await uriChecksum(uri)) { uriFailures++; return null; }
        } else if (requireChecksum) {
          uriFailures++;
          return null;
        }
        return { uri, match: u.match ?? null };
      }))).filter(Boolean)
    : [];
  return {
    id: cipher.id,
    type: cipher.type,
    organizationId: cipher.organizationId ?? null,
    folderId: cipher.folderId ?? null,
    collectionIds: cipher.collectionIds ?? [],
    favorite: !!cipher.favorite,
    deleted: !!cipher.deletedDate,
    archived: !!cipher.archivedDate,
    readOnly: cipher.edit === false,
    hidePasswords: cipher.viewPassword === false,
    reprompt: cipher.reprompt ?? 0,
    name: await dec(cipher.name, key),
    uris,
    uriFailures,
    hasTotp: !!cipher.login?.totp,
    passkeys: cipher.login?.fido2Credentials?.length ?? 0,
  };
}

/** Decrypt the secret parts of a login, for fill / copy / view / edit. */
export async function loginSecrets(cipher, ring) {
  const key = await ring.cipherKey(cipher);
  const l = cipher.login ?? {};
  return {
    username: await dec(l.username, key),
    password: cipher.viewPassword === false ? null : await dec(l.password, key),
    totp: await dec(l.totp, key),
    notes: await dec(cipher.notes, key),
    fields: await Promise.all((cipher.fields ?? []).map(async (f) => ({ type: f.type, name: await dec(f.name, key), value: await dec(f.value, key) }))),
  };
}

/**
 * Decrypt only what a fill needs: no notes, and only the text/hidden custom fields (their type is not encrypted,
 * so discarded ones are never decrypted). Items whose passwords are hidden for this user decrypt neither the
 * password nor any custom field.
 */
export async function loginFillSecrets(cipher, ring) {
  const key = await ring.cipherKey(cipher);
  const l = cipher.login ?? {};
  const hidden = cipher.viewPassword === false;
  return {
    username: await dec(l.username, key),
    password: hidden ? null : await dec(l.password, key),
    totp: await dec(l.totp, key),
    fields: hidden ? [] : await Promise.all((cipher.fields ?? [])
      .filter((f) => f.type === 0 || f.type === 1)
      .map(async (f) => ({ name: await dec(f.name, key), value: await dec(f.value, key) }))),
  };
}

// ---------- passkeys (login.fido2Credentials, Bitwarden format; every field but creationDate encrypted) ----------

const PASSKEY_FIELDS = ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'rpName',
  'userHandle', 'userName', 'userDisplayName', 'counter', 'discoverable'];

/** @param {object} p plain passkey record with the fields above (strings) and creationDate (ISO) */
export async function encryptPasskey(p, key) {
  const out = { creationDate: p.creationDate ?? new Date().toISOString() };
  for (const f of PASSKEY_FIELDS) out[f] = await enc(p[f] == null ? null : String(p[f]), key);
  return out;
}

/** A login's passkeys for display: every detail except the private key. */
export async function passkeyInfo(cipher, ring) {
  const list = cipher.login?.fido2Credentials ?? [];
  if (!list.length) return [];
  const key = await ring.cipherKey(cipher);
  return Promise.all(list.map(async (c) => ({
    credentialId: await dec(c.credentialId, key),
    rpId: await dec(c.rpId, key),
    rpName: await dec(c.rpName, key),
    userName: await dec(c.userName, key),
    userDisplayName: await dec(c.userDisplayName, key),
    counter: Number(await dec(c.counter, key)) || 0,
    discoverable: (await dec(c.discoverable, key)) === 'true',
    keyAlgorithm: await dec(c.keyAlgorithm, key),
    keyCurve: await dec(c.keyCurve, key),
    creationDate: c.creationDate ?? null,
  })));
}

/** The stored passkeys without the ones whose credential id is listed; null when none is left. */
async function withoutPasskeys(cipher, key, ids) {
  const drop = new Set(ids);
  const kept = [];
  for (const c of cipher.login?.fido2Credentials ?? []) {
    const id = await dec(c.credentialId, key);
    if (drop.delete(id)) continue;
    kept.push(c);
  }
  if (drop.size) throw new Error('The passkey to remove is no longer stored, sync and try again');
  return kept.length ? kept : null;
}

/** All passkeys of a login, decrypted (includes the private key: use, then drop). */
export async function decryptPasskeys(cipher, ring) {
  const list = cipher.login?.fido2Credentials ?? [];
  if (!list.length) return [];
  const key = await ring.cipherKey(cipher);
  return Promise.all(list.map(async (c, index) => {
    const out = { index, creationDate: c.creationDate ?? null };
    for (const f of PASSKEY_FIELDS) out[f] = await dec(c[f], key);
    return out;
  }));
}

async function encryptUris(uris, key) {
  const out = [];
  for (const u of uris ?? []) {
    const uri = String(u.uri ?? '').trim();
    if (!uri) continue;
    // Bitwarden clients verify this checksum (encrypted base64 SHA-256 of the URI).
    const checksum = await uriChecksum(uri);
    out.push({ uri: await encrypt(uri, key), uriChecksum: await encrypt(checksum, key), match: u.match ?? null });
  }
  return out;
}

/**
 * Create request for a new login, personal or in an organisation.
 * Uses a fresh per-item key (cipher.key) wrapped with the user key or the organisation key.
 * @param {object} item {name, username, password, totp, uris:[{uri,match}], notes, folderId, favorite}
 * @param {SymmetricKey} ownerKey user key (personal) or organisation key
 * @param {{userId:string, organizationId?:string|null}} ctx
 */
export async function encryptNewLogin(item, ownerKey, { userId, organizationId = null }) {
  const cipherKeyRaw = randomBytes(64);
  const key = SymmetricKey.fromBytes(cipherKeyRaw);
  return {
    type: CipherType.Login,
    encryptedFor: userId, // required by Vaultwarden; must equal the logged-in user
    organizationId,
    folderId: item.folderId ?? null,
    favorite: !!item.favorite,
    reprompt: 0,
    key: await encrypt(cipherKeyRaw, ownerKey),
    name: await encrypt(item.name, key),
    notes: await enc(item.notes, key),
    login: {
      username: await enc(item.username, key),
      password: await enc(item.password, key),
      totp: await enc(item.totp, key),
      uris: await encryptUris(item.uris, key),
      passwordRevisionDate: null,
      fido2Credentials: item.passkey ? [await encryptPasskey(item.passkey, key)] : null,
    },
    fields: [],
    passwordHistory: null,
    lastKnownRevisionDate: null,
  };
}

/**
 * Update request for an existing login. Only the edited fields are re-encrypted; everything else
 * (custom fields, passkeys, attachments, unknown properties) is passed through unchanged.
 */
export async function encryptLoginUpdate(cipher, item, ring, { userId }) {
  const key = await ring.cipherKey(cipher);
  const old = await loginSecrets(cipher, ring);
  const canSeePassword = cipher.viewPassword !== false;
  const passwordChanged = canSeePassword && (old.password ?? '') !== (item.password ?? '');

  let passwordHistory = cipher.passwordHistory ?? null;
  if (passwordChanged && old.password) {
    passwordHistory = [{ password: await encrypt(old.password, key), lastUsedDate: new Date().toISOString() }, ...(passwordHistory ?? [])]
      .slice(0, PASSWORD_HISTORY_MAX);
  }

  const { id, revisionDate, creationDate, deletedDate, object, edit, viewPassword, permissions, collectionIds,
    organizationUseTotp, attachments, ...rest } = cipher;
  return {
    ...rest,
    encryptedFor: userId,
    folderId: item.folderId ?? null,
    favorite: !!item.favorite,
    name: await encrypt(item.name, key),
    notes: await enc(item.notes, key),
    login: {
      ...(cipher.login ?? {}),
      username: await enc(item.username, key),
      password: canSeePassword ? await enc(item.password, key) : cipher.login?.password ?? null,
      totp: await enc(item.totp, key),
      uris: await encryptUris(item.uris, key),
      passwordRevisionDate: passwordChanged ? new Date().toISOString() : cipher.login?.passwordRevisionDate ?? null,
      ...(item.passkey ? { fido2Credentials: [...(cipher.login?.fido2Credentials ?? []), await encryptPasskey(item.passkey, key)] } : {}),
      ...(item.passkeyCounter ? { fido2Credentials: await withCounter(cipher, key, item.passkeyCounter) } : {}),
      ...(item.removePasskeys?.length ? { fido2Credentials: await withoutPasskeys(cipher, key, item.removePasskeys) } : {}),
    },
    passwordHistory,
    lastKnownRevisionDate: revisionDate, // lets the server reject edits based on stale data
  };
}

/**
 * The stored item as an update request, unchanged (every field as the server sent it, still encrypted): the base
 * for moving it into an organisation with encryptForShare, so nothing (passkeys, custom fields, …) is lost.
 */
export function cipherRequest(cipher, { userId }) {
  const { id, revisionDate, creationDate, deletedDate, object, edit, viewPassword, permissions, collectionIds,
    organizationUseTotp, attachments, ...rest } = cipher;
  return { ...rest, encryptedFor: userId, lastKnownRevisionDate: revisionDate };
}

/** Same passkeys with one counter replaced: {index, counter}. */
async function withCounter(cipher, key, { index, counter }) {
  return Promise.all((cipher.login?.fido2Credentials ?? []).map(async (c, i) => (i === index ? { ...c, counter: await encrypt(String(counter), key) } : c)));
}

const isSymEnc = (v) => typeof v === 'string' && /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/.test(v);

/** Recursively re-encrypt every type-2 EncString from one key to another. */
async function reencryptDeep(value, from, to) {
  if (isSymEnc(value)) return encrypt(await decrypt(value, from), to);
  if (Array.isArray(value)) return Promise.all(value.map((v) => reencryptDeep(v, from, to)));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = await reencryptDeep(v, from, to);
    return out;
  }
  return value;
}

/**
 * Give an item a new owner: a new per-item key wrapped with the owner's key (an organisation key, or the user key
 * for the personal vault: organizationId null), and every encrypted field re-encrypted with it. The caller must
 * refuse items with attachments (their keys would need re-encrypting too).
 * @param {object} request the item as a request (cipherRequest / encryptLoginUpdate), encrypted with the old key
 */
export async function encryptForShare(request, oldKey, orgKey, organizationId) {
  if (encStringType(request.key ?? '2.') === EncType.CoseEncrypt0) throw new Error('Unsupported item key');
  const newKeyRaw = randomBytes(64);
  const newKey = SymmetricKey.fromBytes(newKeyRaw);
  const { key, ...body } = request;
  const re = await reencryptDeep(body, oldKey, newKey);
  return { ...re, key: await encrypt(newKeyRaw, orgKey), organizationId };
}
