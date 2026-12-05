// SPDX-License-Identifier: AGPL-3.0-or-later
// Read managed (enterprise) settings from chrome.storage.managed and keep them in memory.
//
// Firefox: values come from the `3rdparty` policy or a managed-storage manifest; a browser restart
// is needed for changes. Chrome: values are validated against managed-schema.json and can change at
// runtime (storage.onChanged).
//
// A failed read is NOT an empty policy: the last successfully loaded policy is kept. The last good
// policy is also saved in storage.session so a terminated Chrome service worker does not lose the
// enforcement while the next read is failing. Empty results are retried for a while because Firefox
// can return undefined while managed storage is still initialising.

import { normalizeManaged } from "../core/managed.js";

const RETRY_MS = 5000;
const READ_TIMEOUT_MS = 2000;
const EMPTY_RETRIES = 6;
const SESSION_KEY = "managedPolicy";

let settings = {};
let status = "unknown"; // unknown | ok | error | unsupported
let lastSuccessfulJson = "{}";
let lastAttempt = 0;
let everLoaded = false;
let emptyRetries = 0;
let inFlight = null;
let queued = false;
let retryTimer = null;
let hydrated = null;
const listeners = new Set();

const managedArea = () => globalThis.chrome?.storage?.managed;
const sessionArea = () => globalThis.chrome?.storage?.session;

function persist() {
  try {
    const area = sessionArea();
    if (!area?.set) return;
    Promise.resolve(area.set({ [SESSION_KEY]: settings })).catch(() => {});
  } catch {
    /* best effort */
  }
}

/** Restore the last policy from session storage (survives a service-worker restart). */
function hydrateSession() {
  if (hydrated) return hydrated;
  hydrated = (async () => {
    try {
      const area = sessionArea();
      if (!area?.get) return;
      const stored = (await area.get(SESSION_KEY))?.[SESSION_KEY];
      if (stored && typeof stored === "object") {
        settings = normalizeManaged(stored);
        lastSuccessfulJson = JSON.stringify(settings);
        everLoaded = true;
        status = "ok";
      }
    } catch {
      /* no session cache */
    }
  })();
  return hydrated;
}

const withTimeout = (promise) =>
  new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("managed storage read timed out")),
      READ_TIMEOUT_MS,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });

function scheduleEmptyRetry() {
  if (retryTimer || status !== "ok" || Object.keys(settings).length) return;
  if (emptyRetries >= EMPTY_RETRIES || typeof setTimeout !== "function") return;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    if (status === "ok" && !Object.keys(settings).length) refresh();
  }, RETRY_MS);
  retryTimer.unref?.(); // Node tests must not stay alive for this timer
}

async function read() {
  lastAttempt = Date.now();
  await hydrateSession();
  const area = managedArea();
  if (!area?.get) {
    // No managed storage in this browser/context: treat as "no policy" and stop asking.
    settings = {};
    status = "unsupported";
    everLoaded = true;
    return { changed: false };
  }
  try {
    const next = normalizeManaged((await withTimeout(area.get(null))) ?? {});
    const json = JSON.stringify(next);
    const changed = json !== lastSuccessfulJson;
    lastSuccessfulJson = json;
    settings = next;
    status = "ok";
    everLoaded = true;
    emptyRetries = 0;
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    persist();
    if (!Object.keys(settings).length) {
      emptyRetries++;
      scheduleEmptyRetry();
    }
    return { changed };
  } catch {
    // Keep the last successful policy; an error must not silently turn into "no policy".
    status = "error";
    return { changed: false };
  }
}

function notify() {
  for (const fn of listeners) {
    try {
      fn(settings);
    } catch {
      /* a listener must not break a storage event */
    }
  }
}

/** Serialized read; a change during a read schedules exactly one follow-up. */
function refresh() {
  if (inFlight) {
    queued = true;
    return inFlight;
  }
  inFlight = (async () => {
    do {
      queued = false;
      const { changed } = await read();
      if (changed) notify();
    } while (queued);
  })().finally(() => {
    inFlight = null;
  });
  return inFlight;
}

/**
 * Current managed settings. A read error keeps the last good policy; errors are retried after a
 * pause, and a successful empty result is rechecked for a short while (Firefox start-up race).
 */
export function getManagedSettings() {
  if (inFlight) return inFlight.then(() => settings);
  if (status === "unsupported") return Promise.resolve(settings);
  if (status === "ok") {
    if (Object.keys(settings).length || Date.now() - lastAttempt < RETRY_MS)
      return Promise.resolve(settings);
    return refresh().then(() => settings);
  }
  if (status === "error" && Date.now() - lastAttempt < RETRY_MS)
    return Promise.resolve(settings);
  return refresh().then(() => settings);
}

/** Force a read (storage event, tests). Resolves to the current settings. */
export const refreshManaged = () => refresh().then(() => settings);

/** "unknown" until the first read; "error" means the last read failed (a cached policy may apply). */
export const managedStatus = () => status;

/** True once a policy (including an explicit empty one) has been read or restored from session. */
export const managedLoaded = () => everLoaded;

/** Registers a listener that runs after a normalized managed-settings change. */
export const onManagedChanged = (fn) => {
  listeners.add(fn);
};

globalThis.chrome?.storage?.onChanged?.addListener((_changes, areaName) => {
  if (areaName === "managed") refreshManaged();
});
