// SPDX-License-Identifier: AGPL-3.0-or-later
// VaultConnect crypto core: Bitwarden/Vaultwarden key derivation and EncString handling,
// implemented with WebCrypto only (works in extension pages, service workers and Node >= 20).

import { argon2id } from './argon2.js';

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

// ---------- encoding helpers ----------

export function b64encode(bytes) {
  let s = '';
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}

export function b64decode(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
  return u;
}

export const utf8 = (s) => te.encode(s);
export const fromUtf8 = (b) => td.decode(b);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

// ---------- KDF ----------

export const KdfType = Object.freeze({ PBKDF2_SHA256: 0, Argon2id: 1 });

async function pbkdf2(password, salt, iterations, bytes = 32) {
  const base = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, bytes * 8);
  return new Uint8Array(bits);
}

/**
 * Accepted KDF settings. Minimums block a KDF downgrade by a malicious server (weak settings would make
 * the password hash sent to that server cheap to brute-force); maximums stop absurd values from freezing
 * the browser. PBKDF2 minimum = Bitwarden's previous default; Argon2id bounds = Bitwarden's limits.
 */
export const KDF_LIMITS = Object.freeze({
  pbkdf2: { minIterations: 100_000, maxIterations: 2_000_000 },
  argon2id: { minIterations: 2, maxIterations: 10, minMemoryMiB: 16, maxMemoryMiB: 1024, minParallelism: 1, maxParallelism: 16 },
});

export class WeakKdfError extends Error {}

/** Throws if the KDF settings are outside the accepted range. */
export function checkKdf(kdf) {
  const int = (x) => Number.isInteger(x);
  if (kdf?.kdfType === KdfType.PBKDF2_SHA256) {
    const l = KDF_LIMITS.pbkdf2;
    if (!int(kdf.iterations) || kdf.iterations < l.minIterations) throw new WeakKdfError(`PBKDF2 with ${kdf.iterations} iterations is too weak (minimum ${l.minIterations}). Raise it in the web vault under Settings, Security, Keys.`);
    if (kdf.iterations > l.maxIterations) throw new Error(`PBKDF2 iterations ${kdf.iterations} out of range`);
    return;
  }
  if (kdf?.kdfType === KdfType.Argon2id) {
    const l = KDF_LIMITS.argon2id;
    const ok = int(kdf.iterations) && int(kdf.memory) && int(kdf.parallelism);
    if (!ok || kdf.iterations < l.minIterations || kdf.memory < l.minMemoryMiB || kdf.parallelism < l.minParallelism) {
      throw new WeakKdfError(`Argon2id settings are too weak (minimum ${l.minMemoryMiB} MiB, ${l.minIterations} iterations).`);
    }
    if (kdf.iterations > l.maxIterations || kdf.memory > l.maxMemoryMiB || kdf.parallelism > l.maxParallelism) {
      throw new Error('Argon2id settings out of range');
    }
    return;
  }
  throw new Error(`Unsupported KDF type ${kdf?.kdfType}`);
}

/** Rough cost of a KDF setting, to notice when a server suddenly asks for weaker settings. */
export function kdfStrength(kdf) {
  if (kdf.kdfType === KdfType.PBKDF2_SHA256) return kdf.iterations / 600_000;
  // Heuristic: Bitwarden's default Argon2id (64 MiB, 3) scores above PBKDF2 600k, but a minimum Argon2id does not.
  if (kdf.kdfType === KdfType.Argon2id) return (kdf.memory * kdf.iterations) / (64 * 3) * 4;
  return 0;
}

/** Whether the server's new KDF settings are weaker than the last ones seen. */
export function kdfDowngrade(prev, next, accepted = false) {
  return !!prev && !accepted && kdfStrength(next) < kdfStrength(prev);
}

/**
 * Derive the 32-byte master key.
 * @param {string} password master password
 * @param {string} salt  the account salt (MasterPasswordUnlock.Salt, else lower-cased trimmed email)
 * @param {{kdfType:number, iterations:number, memory?:number, parallelism?:number}} kdf
 */
export async function makeMasterKey(password, salt, kdf) {
  checkKdf(kdf);
  if (kdf.kdfType === KdfType.PBKDF2_SHA256) {
    return pbkdf2(utf8(password), utf8(salt), kdf.iterations);
  }
  // Argon2id. Bitwarden: salt = SHA-256(salt string), memory in MiB.
  const saltHash = new Uint8Array(await subtle.digest('SHA-256', utf8(salt)));
  return argon2id(utf8(password), saltHash, kdf.iterations, kdf.memory * 1024, kdf.parallelism, 32);
}

/** Server authentication hash: base64(PBKDF2(masterKey, password, 1)). */
export async function hashMasterPassword(masterKey, password) {
  return b64encode(await pbkdf2(masterKey, utf8(password), 1));
}

/** HKDF-Expand (RFC 5869, no extract step) with SHA-256, as used by Bitwarden to stretch the master key. */
async function hkdfExpand(prk, info, length) {
  const key = await subtle.importKey('raw', prk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0);
  for (let i = 0, off = 0; off < length; i++) {
    prev = new Uint8Array(await subtle.sign('HMAC', key, concat(prev, utf8(info), Uint8Array.of(i + 1))));
    out.set(prev.subarray(0, Math.min(prev.length, length - off)), off);
    off += prev.length;
  }
  return out;
}

/** Stretch a 32-byte master key into a 64-byte enc+mac key. */
export async function stretchMasterKey(masterKey) {
  return SymmetricKey.fromBytes(concat(await hkdfExpand(masterKey, 'enc', 32), await hkdfExpand(masterKey, 'mac', 32)));
}

// ---------- keys ----------

/** 64-byte AES-256-CBC + HMAC-SHA256 key (Bitwarden "SymmetricCryptoKey" type 2). */
/**
 * A 64-byte key (AES + HMAC) for one purpose, derived from the master key with HKDF-SHA256. Used for small
 * local secrets that are needed before the user key is available (e.g. the "remember device" token).
 */
export async function purposeKey(masterKey, purpose) {
  const base = await subtle.importKey('raw', masterKey, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: utf8('vaultconnect'), info: utf8(purpose) }, base, 512);
  return SymmetricKey.fromBytes(new Uint8Array(bits));
}

export class SymmetricKey {
  #raw; #enc; #mac;
  constructor(raw) {
    if (raw.length !== 64) throw new Error(`Unsupported symmetric key length ${raw.length}`);
    this.#raw = raw;
  }
  static fromBytes(raw) { return new SymmetricKey(new Uint8Array(raw)); }
  static fromB64(s) { return new SymmetricKey(b64decode(s)); }
  /** Raw bytes – only for storing the unlocked user key in storage.session. */
  toB64() { return b64encode(this.#raw); }
  async encKey() {
    return (this.#enc ??= subtle.importKey('raw', this.#raw.subarray(0, 32), 'AES-CBC', false, ['encrypt', 'decrypt']));
  }
  async macKey() {
    return (this.#mac ??= subtle.importKey('raw', this.#raw.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']));
  }
}

export async function importRsaPrivateKey(pkcs8, hash = 'SHA-1') {
  return subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash }, false, ['decrypt']);
}

// ---------- EncString ----------

export const EncType = Object.freeze({
  AesCbc256_B64: 0,
  AesCbc256_HmacSha256_B64: 2,
  Rsa2048_OaepSha256_B64: 3,
  Rsa2048_OaepSha1_B64: 4,
  Rsa2048_OaepSha256_HmacSha256_B64: 5,
  Rsa2048_OaepSha1_HmacSha256_B64: 6,
  CoseEncrypt0: 7,
});

export class UnsupportedEncryptionError extends Error {}

export function parseEncString(s) {
  const dot = s.indexOf('.');
  if (dot < 1) throw new Error('Malformed EncString');
  const type = Number(s.slice(0, dot));
  const parts = s.slice(dot + 1).split('|');
  switch (type) {
    case EncType.AesCbc256_HmacSha256_B64:
      return { type, iv: b64decode(parts[0]), data: b64decode(parts[1]), mac: b64decode(parts[2]) };
    case EncType.AesCbc256_B64:
      return { type, iv: b64decode(parts[0]), data: b64decode(parts[1]) };
    case EncType.Rsa2048_OaepSha256_B64:
    case EncType.Rsa2048_OaepSha1_B64:
    case EncType.Rsa2048_OaepSha256_HmacSha256_B64:
    case EncType.Rsa2048_OaepSha1_HmacSha256_B64:
      return { type, data: b64decode(parts[0]) };
    case EncType.CoseEncrypt0:
      throw new UnsupportedEncryptionError('EncString type 7 (COSE / XChaCha20-Poly1305) is not supported yet');
    default:
      throw new UnsupportedEncryptionError(`Unknown EncString type ${type}`);
  }
}

export const encStringType = (s) => Number(s.slice(0, s.indexOf('.')));

/** Decrypt a symmetric EncString to bytes. */
export async function decrypt(encString, key) {
  const e = parseEncString(encString);
  if (e.type === EncType.AesCbc256_B64) {
    throw new UnsupportedEncryptionError('Legacy EncString type 0 (no MAC) refused');
  }
  if (e.type !== EncType.AesCbc256_HmacSha256_B64) throw new Error(`EncString type ${e.type} is not symmetric`);
  const expected = new Uint8Array(await subtle.sign('HMAC', await key.macKey(), concat(e.iv, e.data)));
  if (!timingSafeEqual(expected, e.mac)) throw new Error('EncString MAC mismatch');
  return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: e.iv }, await key.encKey(), e.data));
}

export const decryptString = async (encString, key) => fromUtf8(await decrypt(encString, key));

/** Encrypt bytes or a string into a type-2 EncString. */
export async function encrypt(plain, key) {
  const data = typeof plain === 'string' ? utf8(plain) : plain;
  const iv = randomBytes(16);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, await key.encKey(), data));
  const mac = new Uint8Array(await subtle.sign('HMAC', await key.macKey(), concat(iv, ct)));
  return `2.${b64encode(iv)}|${b64encode(ct)}|${b64encode(mac)}`;
}

/** Decrypt an RSA EncString (org keys, shared keys) with an imported private key. */
export async function rsaDecrypt(encString, privateKeys) {
  const e = parseEncString(encString);
  const hash = (e.type === EncType.Rsa2048_OaepSha256_B64 || e.type === EncType.Rsa2048_OaepSha256_HmacSha256_B64) ? 'sha256' : 'sha1';
  if (!(e.type >= 3 && e.type <= 6)) throw new Error(`EncString type ${e.type} is not RSA`);
  return new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, await privateKeys[hash], e.data));
}
