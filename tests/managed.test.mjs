// SPDX-License-Identifier: AGPL-3.0-or-later
// Managed (policy) settings: validation, precedence and the blocked-hosts union.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mergeSettings, normalizeManaged, normalizeServer, sameServer, withoutManaged,
} from '../src/core/managed.js';

const DEFAULTS = Object.freeze({
  lockMinutes: 15,
  clipboardSeconds: 30,
  liveSync: true,
  blockedHosts: [],
  debugLog: false,
  preferKeyUnlock: true,
  unlockOnStartup: false,
});

test('normalizeManaged keeps valid values and drops unknown keys', () => {
  assert.deepEqual(
    normalizeManaged({
      server: 'https://vault.example.org/',
      email: '  User@Example.org ',
      lockMinutes: 0,
      clipboardSeconds: 90,
      liveSync: false,
      debugLog: true,
      preferKeyUnlock: false,
      unlockOnStartup: true,
      blockedHosts: ['Example.com', 'example.com', 42, ''],
      somethingElse: 'ignored',
    }),
    {
      server: 'https://vault.example.org',
      email: 'User@Example.org',
      lockMinutes: 0,
      clipboardSeconds: 90,
      liveSync: false,
      debugLog: true,
      preferKeyUnlock: false,
      unlockOnStartup: true,
      blockedHosts: ['example.com'],
    },
  );
});

test('normalizeManaged ignores missing, invalid and wrongly typed values', () => {
  assert.deepEqual(normalizeManaged(null), {});
  assert.deepEqual(normalizeManaged('server'), {});
  assert.deepEqual(normalizeManaged([]), {});
  assert.deepEqual(
    normalizeManaged({
      server: 'ftp://vault.example.org',
      email: '',
      lockMinutes: -1,
      clipboardSeconds: 1.5,
      liveSync: 'yes',
      blockedHosts: 'example.com',
    }),
    {},
  );
});

test('mergeSettings: managed scalars win, blockedHosts is a union', () => {
  assert.deepEqual(
    mergeSettings(
      DEFAULTS,
      { lockMinutes: 10, blockedHosts: ['B.example', 'a.example'] },
      { lockMinutes: 0, liveSync: false, blockedHosts: ['A.example', 'managed.example'] },
    ),
    {
      lockMinutes: 0,
      clipboardSeconds: 30,
      liveSync: false,
      blockedHosts: ['a.example', 'b.example', 'managed.example'],
      debugLog: false,
      preferKeyUnlock: true,
      unlockOnStartup: false,
    },
  );
});

test('removing the policy restores local values', () => {
  assert.deepEqual(
    mergeSettings(DEFAULTS, { lockMinutes: 10, blockedHosts: ['local.example'] }, {}),
    { ...DEFAULTS, lockMinutes: 10, blockedHosts: ['local.example'] },
  );
});

test("withoutManaged strips policy keys but keeps the user's own blocked hosts", () => {
  assert.deepEqual(
    withoutManaged(
      { lockMinutes: 1, liveSync: true, blockedHosts: ['local.example', 'managed.example'], debugLog: true },
      { liveSync: false, blockedHosts: ['managed.example'] },
    ),
    { blockedHosts: ['local.example'] },
  );
  assert.deepEqual(withoutManaged({ blockedHosts: ['local.example'] }, {}), { blockedHosts: ['local.example'] });
});

test('server comparison ignores a trailing slash and rejects other URLs', () => {
  assert.equal(normalizeServer('https://vault.example.org/'), 'https://vault.example.org');
  assert.equal(normalizeServer('vault.example.org'), null);
  assert.equal(sameServer('https://vault.example.org/', 'https://vault.example.org'), true);
  assert.equal(sameServer('https://vault.example.org/sub/', 'https://vault.example.org/sub'), true);
  assert.equal(sameServer('https://vault.example.org', 'https://other.example.org'), false);
  assert.equal(sameServer('https://vault.example.org', null), false);
});
