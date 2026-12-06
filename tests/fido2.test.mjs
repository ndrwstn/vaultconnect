import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import {
  cbor, derSignature, b64u, fromB64u, credentialIdToBytes, credentialIdToStored, validRpId, clientDataJSON,
  makeCredential, getAssertion, sha256, Flags,
} from '../src/core/fido2.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('CBOR encoding (RFC 8949 vectors)', () => {
  assert.equal(hex(cbor(0)), '00');
  assert.equal(hex(cbor(23)), '17');
  assert.equal(hex(cbor(24)), '1818');
  assert.equal(hex(cbor(1000)), '1903e8');
  assert.equal(hex(cbor(-1)), '20');
  assert.equal(hex(cbor(-7)), '26');
  assert.equal(hex(cbor(-1000)), '3903e7');
  assert.equal(hex(cbor('fmt')), '63666d74');
  assert.equal(hex(cbor(new Uint8Array([1, 2]))), '420102');
  assert.equal(hex(cbor(new Map([[1, 2], [3, 4]]))), 'a201020304');
  assert.equal(hex(cbor(new Map())), 'a0');
  assert.equal(hex(cbor([1, [2, 3]])), '8201820203');
});

test('DER signature conversion', () => {
  const raw = new Uint8Array(64);
  raw[0] = 0x80; raw[31] = 1; // r with high bit set → leading 0x00
  raw[63] = 5; // s = 5 → leading zeros stripped
  assert.equal(hex(derSignature(raw)), `3026022100${'80'.padEnd(62, '0')}01020105`);
});

test('base64url and credential id formats', () => {
  const b = new Uint8Array([251, 255, 0, 1]);
  assert.equal(b64u(b), '-_8AAQ');
  assert.deepEqual(fromB64u('-_8AAQ'), b);
  const id16 = Uint8Array.from({ length: 16 }, (_, i) => i * 17);
  const stored = credentialIdToStored(id16);
  assert.match(stored, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.deepEqual(credentialIdToBytes(stored), id16);
  const id32 = new Uint8Array(32).fill(7);
  assert.ok(credentialIdToStored(id32).startsWith('b64.'));
  assert.deepEqual(credentialIdToBytes(credentialIdToStored(id32)), id32);
});

test('rpId validation', () => {
  assert.ok(validRpId('example.com', 'example.com'));
  assert.ok(validRpId('example.com', 'login.example.com'));
  assert.ok(validRpId('localhost', 'localhost'));
  assert.ok(!validRpId('com', 'example.com'));
  assert.ok(!validRpId('github.io', 'a.github.io'));
  assert.ok(!validRpId('co.uk', 'x.co.uk'));
  assert.ok(!validRpId('ample.com', 'example.com'));
  assert.ok(!validRpId('other.com', 'example.com'));
  assert.ok(!validRpId('login.example.com', 'example.com'));
  assert.ok(!validRpId('', 'example.com'));
});

test('create + sign: attestation and assertion verify with the public key', async () => {
  const rpId = 'example.com';
  const cdCreate = clientDataJSON({ type: 'webauthn.create', challenge: 'abc', origin: 'https://example.com' });
  assert.equal(new TextDecoder().decode(cdCreate), '{"type":"webauthn.create","challenge":"abc","origin":"https://example.com","crossOrigin":false}');
  const c = await makeCredential({ rpId, clientDataHash: await sha256(cdCreate), uv: true });
  const rpHash = createHash('sha256').update(rpId).digest();
  assert.deepEqual(Buffer.from(c.authData.slice(0, 32)), rpHash);
  assert.equal(c.authData[32], Flags.UP | Flags.UV | Flags.BE | Flags.BS | Flags.AT);
  assert.equal(hex(c.authData.slice(33, 37)), '00000000');
  assert.equal(hex(c.authData.slice(37, 53)), '0'.repeat(32)); // AAGUID
  assert.equal(c.authData[53] * 256 + c.authData[54], 16);
  assert.deepEqual(c.authData.slice(55, 71), c.credentialId);
  // COSE key: a5 01 02 03 26 20 01 21 58 20 <x> 22 58 20 <y>
  const cose = c.authData.slice(71);
  assert.equal(hex(cose.slice(0, 10)), 'a5010203262001215820');
  const pub = createPublicKey({ key: Buffer.from(c.spki), format: 'der', type: 'spki' });
  const jwk = pub.export({ format: 'jwk' });
  assert.equal(b64u(cose.slice(10, 42)), jwk.x);
  assert.equal(b64u(cose.slice(45, 77)), jwk.y);
  // attestationObject = {"fmt":"none","attStmt":{},"authData":...}
  const head = `a3${hex(cbor('fmt'))}${hex(cbor('none'))}${hex(cbor('attStmt'))}a0${hex(cbor('authData'))}58${c.authData.length.toString(16)}`;
  assert.equal(hex(c.attestationObject.slice(0, head.length / 2)), head);
  assert.deepEqual(c.attestationObject.slice(head.length / 2), c.authData);

  const cd = clientDataJSON({ type: 'webauthn.get', challenge: 'xyz', origin: 'https://login.example.com' });
  const cdHash = await sha256(cd);
  const a = await getAssertion({ rpId, pkcs8: c.pkcs8, clientDataHash: cdHash, counter: 0, uv: true });
  assert.equal(a.authData.length, 37);
  assert.equal(a.authData[32], Flags.UP | Flags.UV | Flags.BE | Flags.BS);
  assert.ok(verify('sha256', Buffer.concat([a.authData, cdHash]), pub, Buffer.from(a.signature)), 'DER signature verifies');
  assert.ok(!verify('sha256', Buffer.concat([a.authData, cdHash.map((x) => x ^ 1)]), pub, Buffer.from(a.signature)));
});

test('uv: false leaves the UV flag clear', async () => {
  const rpId = 'example.com';
  const c = await makeCredential({ rpId, clientDataHash: await sha256(clientDataJSON({ type: 'webauthn.create', challenge: 'abc', origin: 'https://example.com' })), uv: false });
  assert.equal(c.authData[32], Flags.UP | Flags.BE | Flags.BS | Flags.AT);
  const a = await getAssertion({ rpId, pkcs8: c.pkcs8, clientDataHash: await sha256(clientDataJSON({ type: 'webauthn.get', challenge: 'xyz', origin: 'https://example.com' })), counter: 0, uv: false });
  assert.equal(a.authData[32], Flags.UP | Flags.BE | Flags.BS);
});
