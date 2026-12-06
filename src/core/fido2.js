// SPDX-License-Identifier: AGPL-3.0-or-later
// Passkey authenticator (WebAuthn level 3, "none" attestation, ES256 / ECDSA P-256) on WebCrypto.
// Pure functions: no extension APIs. The caller supplies the origin it verified and the user's decision.

import { suffixLike } from './match.js';

const te = new TextEncoder();

export const Flags = Object.freeze({ UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 });
export const ES256 = -7;
// "none" attestation carries no authenticator model; an all-zero AAGUID says exactly that.
const AAGUID = new Uint8Array(16);

// ---------- encodings ----------

export function b64u(bytes) {
  let s = '';
  for (const b of bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(str)) throw new Error('Invalid base64url');
  const b = atob(str.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Credential ids as Bitwarden stores them: a GUID string for 16-byte ids, else "b64." + base64url. */
export function credentialIdToBytes(stored) {
  if (GUID.test(stored)) return Uint8Array.from(stored.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
  if (stored.startsWith('b64.')) return fromB64u(stored.slice(4));
  throw new Error('Unknown credential id format');
}

export function credentialIdToStored(bytes) {
  if (bytes.length !== 16) return `b64.${b64u(bytes)}`;
  const h = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Minimal CBOR encoder (RFC 8949): integers, byte/text strings, arrays, maps (Map keeps key order). */
export function cbor(value) {
  const out = [];
  const head = (major, n) => {
    if (n < 24) out.push((major << 5) | n);
    else if (n < 0x100) out.push((major << 5) | 24, n);
    else if (n < 0x10000) out.push((major << 5) | 25, n >> 8, n & 0xff);
    else out.push((major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  };
  const enc = (v) => {
    if (Number.isInteger(v)) { if (v >= 0) head(0, v); else head(1, -1 - v); }
    else if (v instanceof Uint8Array) { head(2, v.length); out.push(...v); }
    else if (typeof v === 'string') { const b = te.encode(v); head(3, b.length); out.push(...b); }
    else if (Array.isArray(v)) { head(4, v.length); v.forEach(enc); }
    else if (v instanceof Map) { head(5, v.size); for (const [k, x] of v) { enc(k); enc(x); } }
    else throw new Error('CBOR: unsupported value');
  };
  enc(value);
  return new Uint8Array(out);
}

/** WebCrypto ECDSA signatures are raw r||s; WebAuthn wants ASN.1 DER. */
export function derSignature(raw) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = b.slice(i);
    return v[0] & 0x80 ? [0x02, v.length + 1, 0, ...v] : [0x02, v.length, ...v];
  };
  const half = raw.length / 2;
  const body = [...int(raw.slice(0, half)), ...int(raw.slice(half))];
  return new Uint8Array([0x30, body.length, ...body]);
}

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

// ---------- WebAuthn pieces ----------

/**
 * Is `rpId` valid for a page on `host`? It must be the host itself or a parent domain of it
 * (never a bare top-level domain). Origins are checked by the caller.
 */
export function validRpId(rpId, host) {
  if (typeof rpId !== 'string' || !rpId || rpId.length > 253) return false;
  rpId = rpId.toLowerCase();
  host = host.toLowerCase();
  if (rpId === host) return true;
  if (suffixLike(rpId)) return false; // a public suffix is not a registrable RP ID
  return host.endsWith(`.${rpId}`) && rpId.includes('.');
}

/** clientDataJSON as the browser would build it (member order as in the spec). */
export function clientDataJSON({ type, challenge, origin, crossOrigin = false }) {
  return te.encode(JSON.stringify({ type, challenge, origin, crossOrigin }));
}

async function authenticatorData(rpId, flags, counter, attested = null) {
  const c = new Uint8Array([(counter >>> 24) & 0xff, (counter >> 16) & 0xff, (counter >> 8) & 0xff, counter & 0xff]);
  return concat(await sha256(te.encode(rpId)), new Uint8Array([flags]), c, attested ?? new Uint8Array(0));
}

function coseKey(jwk) {
  return cbor(new Map([[1, 2], [3, ES256], [-1, 1], [-2, fromB64u(jwk.x)], [-3, fromB64u(jwk.y)]]));
}

/**
 * Create a passkey. Returns the response parts and the private key (PKCS#8) to store.
 * @param {{rpId:string, clientDataHash:Uint8Array, uv:boolean}} o
 */
export async function makeCredential({ rpId, clientDataHash, uv }) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const credentialId = crypto.getRandomValues(new Uint8Array(16));
  const attested = concat(AAGUID, new Uint8Array([0, credentialId.length]), credentialId, coseKey(jwk));
  const flags = Flags.UP | (uv ? Flags.UV : 0) | Flags.BE | Flags.BS | Flags.AT;
  const authData = await authenticatorData(rpId, flags, 0, attested);
  const attestationObject = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  void clientDataHash; // "none" attestation signs nothing; kept in the signature for clarity
  return { credentialId, pkcs8, spki, authData, attestationObject };
}

/**
 * Sign in with a stored passkey.
 * @param {{rpId:string, pkcs8:Uint8Array, clientDataHash:Uint8Array, counter:number, uv:boolean}} o
 */
export async function getAssertion({ rpId, pkcs8, clientDataHash, counter, uv }) {
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const flags = Flags.UP | (uv ? Flags.UV : 0) | Flags.BE | Flags.BS;
  const authData = await authenticatorData(rpId, flags, counter);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, concat(authData, clientDataHash)));
  return { authData, signature: derSignature(raw) };
}

export { sha256 };
