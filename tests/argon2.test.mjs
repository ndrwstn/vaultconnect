import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { argon2id } from '../src/core/argon2.js';
import { makeMasterKey, checkKdf, kdfStrength, kdfDowngrade, WeakKdfError, KdfType } from '../src/core/crypto.js';

const { createHash, randomBytes } = crypto;
const hasArgon2 = typeof crypto.argon2Sync === 'function';
const VENDOR_SHA256 = 'acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03';

test('vendored hash-wasm file is the reviewed one', () => {
  const sha = createHash('sha256').update(readFileSync(new URL('../vendor/hash-wasm/argon2.umd.min.js', import.meta.url))).digest('hex');
  assert.equal(sha, VENDOR_SHA256);
});

test('argon2id matches Node\'s reference implementation', { skip: !hasArgon2 && 'needs a Node with crypto.argon2Sync (24.7+)' }, async () => {
  const cases = [
    { t: 2, mKiB: 16 * 1024, p: 1, len: 32 },
    { t: 3, mKiB: 64 * 1024, p: 4, len: 32 }, // Bitwarden default
    { t: 2, mKiB: 32 * 1024, p: 3, len: 32 },
    { t: 4, mKiB: 8 * 1024, p: 2, len: 64 },
  ];
  for (const c of cases) {
    const pw = randomBytes(12), salt = randomBytes(32);
    const ours = await argon2id(pw, salt, c.t, c.mKiB, c.p, c.len);
    const ref = crypto.argon2Sync('argon2id', { message: pw, nonce: salt, passes: c.t, memory: c.mKiB, parallelism: c.p, tagLength: c.len });
    assert.equal(Buffer.from(ours).toString('hex'), ref.toString('hex'), JSON.stringify(c));
  }
});

test('Bitwarden master key: Argon2id(password, SHA-256(email), ...)', { skip: !hasArgon2 && 'needs a Node with crypto.argon2Sync (24.7+)' }, async () => {
  const email = 'user@example.com', password = 'correct horse battery staple';
  const kdf = { kdfType: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 4 };
  const t0 = performance.now();
  const mk = await makeMasterKey(password, email, kdf);
  const ms = performance.now() - t0;
  const ref = crypto.argon2Sync('argon2id', { message: Buffer.from(password), nonce: createHash('sha256').update(email).digest(), passes: 3, memory: 64 * 1024, parallelism: 4, tagLength: 32 });
  assert.equal(Buffer.from(mk).toString('hex'), ref.toString('hex'));
  console.log(`    argon2id 64 MiB / 3 / 4 in Node: ${Math.round(ms)} ms`);
});

test('KDF limits: weak settings from a server are refused', () => {
  assert.throws(() => checkKdf({ kdfType: 0, iterations: 5000 }), WeakKdfError);
  assert.throws(() => checkKdf({ kdfType: 1, iterations: 1, memory: 64, parallelism: 4 }), WeakKdfError);
  assert.throws(() => checkKdf({ kdfType: 1, iterations: 3, memory: 8, parallelism: 4 }), WeakKdfError);
  assert.throws(() => checkKdf({ kdfType: 1, iterations: 3, memory: 4096, parallelism: 4 }), /out of range/);
  assert.throws(() => checkKdf({ kdfType: 7 }), /Unsupported/);
  checkKdf({ kdfType: 0, iterations: 600000 });
  checkKdf({ kdfType: 1, iterations: 3, memory: 64, parallelism: 4 });
});

test('kdfStrength orders settings for downgrade detection', () => {
  const pb600 = { kdfType: 0, iterations: 600000 }, pb100 = { kdfType: 0, iterations: 100000 };
  const a64 = { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 }, a16 = { kdfType: 1, iterations: 2, memory: 16, parallelism: 1 };
  assert.ok(kdfStrength(pb100) < kdfStrength(pb600));
  assert.ok(kdfStrength(a16) < kdfStrength(a64));
  assert.ok(kdfStrength(pb600) < kdfStrength(a64)); // default Argon2id is an upgrade
  assert.ok(kdfStrength(pb600) > kdfStrength(a16)); // the metric is a heuristic: low Argon2id ranks below PBKDF2 600k
});

test('kdf downgrade detection covers both KDF types and an accepted change', () => {
  const pb600 = { kdfType: 0, iterations: 600000 }, pb100 = { kdfType: 0, iterations: 100000 };
  const a64 = { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 }, a16 = { kdfType: 1, iterations: 2, memory: 16, parallelism: 1 };
  assert.equal(kdfDowngrade(pb600, pb100), true);
  assert.equal(kdfDowngrade(a64, a16), true);
  assert.equal(kdfDowngrade(pb600, a16), true); // the heuristic's low-Argon2id case
  assert.equal(kdfDowngrade(a16, pb600), false);
  assert.equal(kdfDowngrade(pb600, pb100, true), false);
  assert.equal(kdfDowngrade(null, pb100), false);
});
