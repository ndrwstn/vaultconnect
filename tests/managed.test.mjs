// SPDX-License-Identifier: AGPL-3.0-or-later
// Managed (policy) settings: validation, precedence, bounds and the personal blocked-host list.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mergeSettings, normalizeManaged, normalizeServer, removeBlockedHost, sameServer,
  serverAllowed, withoutManaged,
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

test('normalizeManaged rejects values outside the timer bounds', () => {
  assert.deepEqual(
    normalizeManaged({ lockMinutes: 1441, clipboardSeconds: 3601, email: 'user@example.org' }),
    { email: 'user@example.org' },
  );
  assert.deepEqual(normalizeManaged({ lockMinutes: Number.MAX_SAFE_INTEGER + 1 }), {});
  assert.equal(normalizeManaged({ lockMinutes: 1440 }).lockMinutes, 1440);
  assert.equal(normalizeManaged({ clipboardSeconds: 3600 }).clipboardSeconds, 3600);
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

test('mergeSettings replaces invalid stored timer values with the defaults', () => {
  assert.deepEqual(
    mergeSettings(DEFAULTS, { lockMinutes: 1e9, clipboardSeconds: -5 }, {}),
    { ...DEFAULTS },
  );
});

test('removing the policy restores local values', () => {
  assert.deepEqual(
    mergeSettings(DEFAULTS, { lockMinutes: 10, blockedHosts: ['local.example'] }, {}),
    { ...DEFAULTS, lockMinutes: 10, blockedHosts: ['local.example'] },
  );
});

test("withoutManaged leaves unmanaged settings alone", () => {
  const patch = {
    lockMinutes: 5,
    liveSync: false,
    blockedHosts: ['local.example'],
    debugLog: true,
  };
  assert.deepEqual(withoutManaged(patch, {}), patch);
});

test("withoutManaged strips only the keys the policy manages", () => {
  assert.deepEqual(
    withoutManaged(
      {
        lockMinutes: 1,
        liveSync: true,
        blockedHosts: ['local.example', 'managed.example'],
        debugLog: true,
      },
      { liveSync: false, blockedHosts: ['managed.example'] },
    ),
    { lockMinutes: 1, blockedHosts: ['local.example', 'managed.example'], debugLog: true },
  );
});

test("removing a personal host keeps the other personal entries", () => {
  // VC-04: the stored personal list is authoritative; a policy host with the same name does not
  // make the personal entry disappear when a different host is removed.
  const stored = ['example.com', 'another.com']; // example.com is also policy-blocked
  assert.deepEqual(removeBlockedHost(stored, 'another.com'), ['example.com']);
  assert.deepEqual(removeBlockedHost(['EXAMPLE.com', 'b.example'], 'b.example'), ['example.com']);
});

test('server comparison ignores a trailing slash and rejects other URLs', () => {
  assert.equal(normalizeServer('https://vault.example.org/'), 'https://vault.example.org');
  assert.equal(normalizeServer('vault.example.org'), null);
  assert.equal(sameServer('https://vault.example.org/', 'https://vault.example.org'), true);
  assert.equal(sameServer('https://vault.example.org/sub/', 'https://vault.example.org/sub'), true);
  assert.equal(sameServer('https://vault.example.org', 'https://other.example.org'), false);
  assert.equal(sameServer('https://vault.example.org', null), false);
});

test('serverAllowed applies a managed server to later login steps', () => {
  assert.equal(serverAllowed('https://vault.example.org', {}), true);
  assert.equal(serverAllowed('https://vault.example.org', { server: 'https://vault.example.org' }), true);
  assert.equal(serverAllowed('https://other.example.org', { server: 'https://vault.example.org' }), false);
  assert.equal(serverAllowed(null, { server: 'https://vault.example.org' }), false);
});
