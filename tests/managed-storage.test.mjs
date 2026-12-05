// SPDX-License-Identifier: AGPL-3.0-or-later
// Background managed-storage reader: caching, error fallback, serialization and change notification.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';

let instance = 0;

after(() => { delete globalThis.chrome; });

/** Load a fresh module instance with a fake chrome.storage.managed implementation. */
async function load(get, stored = {}) {
  const changeListeners = new Set();
  const session = { ...stored };
  globalThis.chrome = {
    storage: {
      managed: get ? { get } : undefined,
      session: {
        get: async (key) => (key in session ? { [key]: session[key] } : {}),
        set: async (values) => { Object.assign(session, values); },
        remove: async (key) => { delete session[key]; },
      },
      onChanged: { addListener: (fn) => changeListeners.add(fn) },
    },
  };
  const mod = await import(`../src/bg/managed.js?test=${instance++}`);
  return {
    ...mod,
    session,
    fireChanged: () => { for (const fn of changeListeners) fn({}, 'managed'); },
  };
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
  await mod.getManagedSettings(); // empty policy, initial status transition

  const seen = [];
  mod.onManagedChanged((settings) => seen.push(settings));
  value = { lockMinutes: 30 };
  await mod.refreshManaged();

  assert.deepEqual(seen, [{ lockMinutes: 30 }]);
});

test('status changes notify listeners even when the policy values stay the same', async () => {
  let fail = false;
  const mod = await load(async () => {
    if (fail) throw new Error('unavailable');
    return { lockMinutes: 30 };
  });
  await mod.getManagedSettings();

  const seen = [];
  mod.onManagedChanged(() => seen.push(mod.managedStatus()));
  fail = true;
  await mod.refreshManaged();
  assert.deepEqual(seen, ['error']);

  fail = false;
  await mod.refreshManaged();
  assert.deepEqual(seen, ['error', 'ok']);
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
  assert.equal(mod.managedLoaded(), true);
});

test('a successful read is persisted to session storage', async () => {
  const mod = await load(async () => ({ lockMinutes: 30 }));
  await mod.getManagedSettings();
  assert.deepEqual(mod.session.managedPolicy, { lockMinutes: 30 });
});

test('the last policy is restored from session when the browser read fails', async () => {
  const mod = await load(
    async () => { throw new Error('unavailable'); },
    { managedPolicy: { lockMinutes: 30, blockedHosts: ['example.com'] } },
  );
  assert.deepEqual(await mod.getManagedSettings(), {
    lockMinutes: 30,
    blockedHosts: ['example.com'],
  });
  assert.equal(mod.managedStatus(), 'error');
  assert.equal(mod.managedLoaded(), true);
});

test('a first-read failure with no cached policy stays unloaded', async () => {
  const mod = await load(async () => { throw new Error('unavailable'); });
  assert.deepEqual(await mod.getManagedSettings(), {});
  assert.equal(mod.managedStatus(), 'error');
  assert.equal(mod.managedLoaded(), false);
});

test('an empty initialization is retried automatically', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  let value;
  const mod = await load(async () => value);
  await mod.getManagedSettings();
  value = { lockMinutes: 30 };
  t.mock.timers.tick(5000);
  assert.deepEqual(await mod.getManagedSettings(), { lockMinutes: 30 });
  assert.equal(mod.managedLoaded(), true);
});

test('an undefined response keeps a previously loaded policy', async () => {
  let value = { lockMinutes: 30 };
  const mod = await load(async () => value);
  await mod.getManagedSettings();
  assert.deepEqual(mod.session.managedPolicy, { lockMinutes: 30 });

  value = undefined;
  await mod.refreshManaged();
  assert.equal(mod.managedStatus(), 'initialising');
  assert.deepEqual(await mod.getManagedSettings(), { lockMinutes: 30 });
  assert.deepEqual(mod.session.managedPolicy, { lockMinutes: 30 });

  value = { lockMinutes: 10 };
  await mod.refreshManaged();
  assert.deepEqual(await mod.getManagedSettings(), { lockMinutes: 10 });

  value = {};
  await mod.refreshManaged();
  assert.deepEqual(await mod.getManagedSettings(), {});
  assert.equal(mod.session.managedPolicy, undefined);
});

test('an undefined response after a valid policy retries automatically', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  let value = { lockMinutes: 30 };
  const mod = await load(async () => value);
  await mod.getManagedSettings();
  value = undefined;
  await mod.refreshManaged();
  assert.deepEqual(await mod.getManagedSettings(), { lockMinutes: 30 });

  value = { lockMinutes: 40 };
  t.mock.timers.tick(5000);
  assert.deepEqual(await mod.getManagedSettings(), { lockMinutes: 40 });
});

test('an empty hydrated policy does not count as loaded', async () => {
  const mod = await load(
    async () => { throw new Error('unavailable'); },
    { managedPolicy: {} },
  );
  assert.deepEqual(await mod.getManagedSettings(), {});
  assert.equal(mod.managedStatus(), 'error');
  assert.equal(mod.managedLoaded(), false);
});

test('a definitive empty policy clears the session cache', async () => {
  let value = { lockMinutes: 30 };
  const mod = await load(async () => value);
  await mod.getManagedSettings();
  assert.deepEqual(mod.session.managedPolicy, { lockMinutes: 30 });

  value = {};
  await mod.refreshManaged();
  assert.equal(mod.session.managedPolicy, undefined);
  assert.equal(mod.managedStatus(), 'ok');
  assert.equal(mod.managedLoaded(), true);
});

test('a manifest-less Firefox is no policy, not an error', async () => {
  const mod = await load(async () => { throw new Error('Managed storage manifest not found'); });
  assert.deepEqual(await mod.getManagedSettings(), {});
  assert.equal(mod.managedStatus(), 'ok');
  assert.equal(mod.managedLoaded(), true);
});

test('automatic empty retries stop after the budget', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  let calls = 0;
  const mod = await load(async () => { calls++; return undefined; });
  await mod.getManagedSettings();
  for (let i = 0; i < 10; i++) {
    t.mock.timers.tick(5000);
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.ok(calls <= 7, `expected at most 7 reads, got ${calls}`);
  assert.deepEqual(await mod.getManagedSettings(), {});
});
