// SPDX-License-Identifier: AGPL-3.0-or-later
// Background managed-storage reader: caching, error fallback, serialization and change notification.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';

let instance = 0;

after(() => { delete globalThis.chrome; });

/** Load a fresh module instance with a fake chrome.storage.managed implementation. */
async function load(get) {
  const changeListeners = new Set();
  globalThis.chrome = {
    storage: {
      managed: get ? { get } : undefined,
      onChanged: { addListener: (fn) => changeListeners.add(fn) },
    },
  };
  const mod = await import(`../src/bg/managed.js?test=${instance++}`);
  return { ...mod, fireChanged: () => { for (const fn of changeListeners) fn({}, 'managed'); } };
}

test('normalizes and caches a successful read', async () => {
  let calls = 0;
  const mod = await load(async () => {
    calls++;
    return { server: 'https://vault.example.org/', lockMinutes: 30 };
  });
  assert.deepEqual(await mod.getManagedSettings(), {
    server: 'https://vault.example.org',
    lockMinutes: 30,
  });
  assert.deepEqual(await mod.getManagedSettings(), {
    server: 'https://vault.example.org',
    lockMinutes: 30,
  });
  assert.equal(calls, 1, 'the policy is cached');
  assert.equal(mod.managedStatus(), 'ok');
});

test('concurrent first reads share one request', async () => {
  let calls = 0;
  const mod = await load(async () => {
    calls++;
    return { lockMinutes: 5 };
  });
  await Promise.all([mod.getManagedSettings(), mod.getManagedSettings()]);
  assert.equal(calls, 1);
});

test('a read error keeps the last successful policy and reports the error', async () => {
  let fail = false;
  const mod = await load(async () => {
    if (fail) throw new Error('boom');
    return { lockMinutes: 30, blockedHosts: ['example.com'] };
  });
  await mod.getManagedSettings();
  fail = true;
  await mod.refreshManaged();
  assert.equal(mod.managedStatus(), 'error');
  assert.deepEqual(await mod.getManagedSettings(), {
    lockMinutes: 30,
    blockedHosts: ['example.com'],
  });
});

test('a retry that discovers a policy notifies listeners', async () => {
  let value = {};
  const mod = await load(async () => value);
  const seen = [];
  mod.onManagedChanged((settings) => seen.push(settings));

  await mod.getManagedSettings(); // empty policy
  value = { lockMinutes: 30 };
  await mod.refreshManaged();

  assert.deepEqual(seen, [{ lockMinutes: 30 }]);
});

test('a storage event runs a read and notifies on change', async () => {
  let value = { lockMinutes: 5 };
  const mod = await load(async () => value);
  await mod.getManagedSettings();
  const seen = [];
  mod.onManagedChanged((settings) => seen.push(settings));

  value = { lockMinutes: 10 };
  mod.fireChanged();
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.deepEqual(seen, [{ lockMinutes: 10 }]);
});

test('missing managed storage is treated as no policy, not an error', async () => {
  const mod = await load(null);
  assert.deepEqual(await mod.getManagedSettings(), {});
  assert.equal(mod.managedStatus(), 'unsupported');
});
