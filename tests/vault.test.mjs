import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SymmetricKey, encrypt, decrypt, decryptString, randomBytes, b64encode } from '../src/core/crypto.js';
import { encryptForShare, encryptPasskey, encryptLoginUpdate, passkeyInfo, indexEntry, loginFillSecrets } from '../src/core/vault.js';

const key = () => SymmetricKey.fromBytes(randomBytes(64));

test('moving to an organisation re-encrypts every field with a new item key wrapped by the org key', async () => {
  const userKey = key(), orgKey = key();
  const request = {
    type: 1, encryptedFor: 'u1', folderId: null, favorite: false, lastKnownRevisionDate: 'r',
    name: await encrypt('Bank', userKey), notes: null,
    login: {
      username: await encrypt('alice', userKey), password: await encrypt('pw', userKey), totp: null,
      uris: [{ uri: await encrypt('https://bank.com', userKey), match: null }],
      fido2Credentials: [await encryptPasskey({ credentialId: 'abc', rpId: 'bank.com', counter: 1 }, userKey)],
    },
    fields: [{ type: 0, name: await encrypt('pin', userKey), value: await encrypt('1234', userKey) }],
    passwordHistory: [{ password: await encrypt('old', userKey), lastUsedDate: 'd' }],
    futureField: { x: await encrypt('kept', userKey) }, // fields VaultConnect does not know are kept too
  };
  const out = await encryptForShare(request, userKey, orgKey, 'org1');
  assert.equal(out.organizationId, 'org1');
  const itemKey = SymmetricKey.fromBytes(await decrypt(out.key, orgKey));
  assert.equal(await decryptString(out.name, itemKey), 'Bank');
  assert.equal(await decryptString(out.login.password, itemKey), 'pw');
  assert.equal(await decryptString(out.login.uris[0].uri, itemKey), 'https://bank.com');
  assert.equal(await decryptString(out.login.fido2Credentials[0].rpId, itemKey), 'bank.com');
  assert.equal(await decryptString(out.fields[0].value, itemKey), '1234');
  assert.equal(await decryptString(out.passwordHistory[0].password, itemKey), 'old');
  assert.equal(await decryptString(out.futureField.x, itemKey), 'kept');
  await assert.rejects(decryptString(out.name, userKey), /MAC mismatch/, 'nothing left under the user key');
});

test('passkey details leave out the private key; removing one keeps the others and every other field', async () => {
  const k = key();
  const ring = { cipherKey: async () => k };
  const pk = (credentialId, userName, extra = {}) => encryptPasskey({ credentialId, rpId: 'bank.com', rpName: 'Bank', userName,
    keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: 'PRIVATE', counter: 3, discoverable: 'true',
    creationDate: '2026-03-03T14:05:00.000Z', ...extra }, k);
  const cipher = {
    id: 'c1', type: 1, revisionDate: 'r1', edit: true, viewPassword: true, name: await encrypt('Bank', k), notes: null,
    login: { username: await encrypt('alice', k), password: await encrypt('pw', k), totp: null, uris: [],
      fido2Credentials: [await pk('id-1', 'alice'), await pk('id-2', 'alice.work')] },
    fields: [{ type: 0, name: await encrypt('pin', k), value: await encrypt('1234', k) }],
  };

  const info = await passkeyInfo(cipher, ring);
  assert.deepEqual(info.map((p) => [p.credentialId, p.userName, p.counter, p.discoverable, p.creationDate]),
    [['id-1', 'alice', 3, true, '2026-03-03T14:05:00.000Z'], ['id-2', 'alice.work', 3, true, '2026-03-03T14:05:00.000Z']]);
  assert.ok(info.every((p) => !('keyValue' in p)), 'no private key in the details');

  const item = { name: 'Bank', username: 'alice', password: 'pw', totp: null, notes: null, uris: [], favorite: false };
  const one = await encryptLoginUpdate(cipher, { ...item, removePasskeys: ['id-1'] }, ring, { userId: 'u1' });
  assert.equal(one.login.fido2Credentials.length, 1);
  assert.equal(one.login.fido2Credentials[0], cipher.login.fido2Credentials[1], 'the other passkey is passed through unchanged');
  assert.equal(one.fields, cipher.fields, 'custom fields unchanged');
  assert.equal(one.lastKnownRevisionDate, 'r1');

  const none = await encryptLoginUpdate(cipher, { ...item, removePasskeys: ['id-1', 'id-2'] }, ring, { userId: 'u1' });
  assert.equal(none.login.fido2Credentials, null, 'none left: null, as Bitwarden clients send');

  const kept = await encryptLoginUpdate(cipher, item, ring, { userId: 'u1' });
  assert.equal(kept.login.fido2Credentials, cipher.login.fido2Credentials, 'nothing marked: unchanged');

  await assert.rejects(encryptLoginUpdate(cipher, { ...item, removePasskeys: ['gone'] }, ring, { userId: 'u1' }), /no longer stored/);
});

test('fill decryption takes only text and hidden fields, no notes, and nothing for hidden passwords', async () => {
  const k = key();
  const long = 'k'.repeat(3000);
  const ring = { cipherKey: async () => k };
  const cipher = {
    id: 'c9', type: 1, name: await encrypt('Bank', k), notes: await encrypt('a note', k),
    login: { username: await encrypt('alice', k), password: await encrypt('pw', k), totp: await encrypt('JBSWY3DPEHPK3PXP', k), uris: [] },
    fields: [
      { type: 0, name: await encrypt('pin', k), value: await encrypt('4821', k) },
      { type: 1, name: await encrypt('long', k), value: await encrypt(long, k) },
      { type: 2, name: await encrypt('bool', k), value: await encrypt('true', k) },
      { type: 3, name: await encrypt('linked', k), value: await encrypt('x', k) },
    ],
  };
  const s = await loginFillSecrets(cipher, ring);
  assert.equal(s.username, 'alice');
  assert.equal(s.password, 'pw');
  assert.equal(s.totp, 'JBSWY3DPEHPK3PXP');
  assert.deepEqual(s.fields, [{ name: 'pin', value: '4821' }, { name: 'long', value: long }], 'long values stay intact');
  assert.equal('notes' in s, false, 'notes are not decrypted for a fill');

  const hidden = await loginFillSecrets({ ...cipher, viewPassword: false }, ring);
  assert.equal(hidden.password, null);
  assert.deepEqual(hidden.fields, [], 'no custom field is decrypted when passwords are hidden');
  assert.equal(hidden.username, 'alice');
});

test('indexing drops a URI whose checksum does not match', async () => {
  const k = key();
  const ring = { cipherKey: async () => k };
  const checksum = async (uri) => b64encode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(uri))));
  assert.equal(await checksum('https://test.com'), 'OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w='); // Bitwarden SDK vector
  const cipher = {
    id: 'c1', type: 1, name: await encrypt('https://evil.example', k),
    login: { uris: [
      { uri: await encrypt('https://bank.example', k), uriChecksum: await encrypt(await checksum('https://bank.example'), k), match: null },
      { uri: await encrypt('https://evil.example', k), uriChecksum: await encrypt(await checksum('https://bank.example'), k), match: null },
    ] },
  };
  const entry = await indexEntry(cipher, ring);
  assert.deepEqual(entry.uris, [{ uri: 'https://bank.example', match: null }]);
  assert.equal(entry.uriFailures, 1);
});

test('indexing keeps a URI without a checksum for legacy items', async () => {
  const k = key();
  const ring = { cipherKey: async () => k };
  const cipher = { id: 'c2', type: 1, name: await encrypt('Bank', k), login: { uris: [
    { uri: await encrypt('https://bank.example', k), match: null },
  ] } };
  const entry = await indexEntry(cipher, ring);
  assert.deepEqual(entry.uris, [{ uri: 'https://bank.example', match: null }]);
  assert.equal(entry.uriFailures, 0);
});

test('modern items require a URI checksum', async () => {
  const k = key();
  const ring = { cipherKey: async () => k };
  const cipher = { id: 'c3', type: 1, key: '2.item-key', name: await encrypt('Bank', k), login: { uris: [
    { uri: await encrypt('https://bank.example', k), match: null },
  ] } };
  const entry = await indexEntry(cipher, ring);
  assert.deepEqual(entry.uris, []);
  assert.equal(entry.uriFailures, 1);
});
