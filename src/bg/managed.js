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
let emptyFinal = false; // a definitive empty policy (no retry needed)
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
    if (!area) return;
    if (!Object.keys(settings).length) {
      // An empty policy is not useful across a worker restart and must not count as "loaded"
      // when a real policy may have been added while the worker was gone.
      if (area.remove) Promise.resolve(area.remove(SESSION_KEY)).catch(() => {});
      return;
    }
    if (!area.set) return;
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
        if (Object.keys(stored).length) {
          settings = normalizeManaged(stored);
          lastSuccessfulJson = JSON.stringify(settings);
          everLoaded = true;
          status = "ok";
        } else if (area.remove) {
          // Empty policies are deliberately not cached: they must not count as a loaded policy
          // after a worker restart when an administrator may have added one in between.
          Promise.resolve(area.remove(SESSION_KEY)).catch(() => {});
        }
      }
    } catch {
      /* no session cache */
    }
  })();
  return hydrated;
}

const isMissingPolicy = (error) =>
  /managed storage.*not found|manifest not found/i.test(String(error?.message ?? error ?? ""));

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
  if (retryTimer || emptyFinal) return;
  if (status === "ok" && Object.keys(settings).length) return;
  if (status !== "ok" && status !== "initialising") return;
  if (emptyRetries >= EMPTY_RETRIES || typeof setTimeout !== "function") return;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    if (status === "ok" ? !Object.keys(settings).length : status === "initialising") refresh();
  }, RETRY_MS);
  retryTimer.unref?.(); // Node tests must not stay alive for this timer
}

async function read() {
  const beforeStatus = status;
  lastAttempt = Date.now();
  await hydrateSession();
  const area = managedArea();
  if (!area?.get) {
    // No managed storage in this browser/context: treat as "no policy" and stop asking.
    settings = {};
    status = "unsupported";
    everLoaded = true;
    emptyFinal = true;
    return { changed: status !== beforeStatus };
  }
  try {
    const raw = await withTimeout(area.get(null));
    if (raw == null) {
      // The browser is still initialising (or returned no answer). Keep whatever policy is
      // already in effect and do not overwrite the session cache with an empty policy.
      status = "initialising";
      emptyFinal = false;
      emptyRetries++;
      scheduleEmptyRetry();
      return { changed: status !== beforeStatus };
    }
    const next = normalizeManaged(raw);
    const json = JSON.stringify(next);
    const valuesChanged = json !== lastSuccessfulJson;
    lastSuccessfulJson = json;
    settings = next;
    status = "ok";
    everLoaded = true;
    if (Object.keys(settings).length) {
      emptyRetries = 0;
      emptyFinal = false;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    } else {
      // A definitive empty result (Chrome {} or Firefox's missing-manifest error below):
      // no policy exists, so there is nothing to poll for.
      emptyFinal = true;
      emptyRetries = 0;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    }
    persist();
    return { changed: valuesChanged || status !== beforeStatus };
  } catch (e) {
    if (isMissingPolicy(e)) {
      // Firefox rejects when no native manifest/3rdparty policy exists. That is "no policy",
      // not a broken managed-storage subsystem.
      const valuesChanged = lastSuccessfulJson !== "{}";
      lastSuccessfulJson = "{}";
      settings = {};
      status = "ok";
      everLoaded = true;
      emptyFinal = true;
      emptyRetries = 0;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
      persist();
      return { changed: valuesChanged || status !== beforeStatus };
    }
    // Keep the last successful policy; an error must not silently turn into "no policy".
    status = "error";
    return { changed: status !== beforeStatus };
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
    if (Object.keys(settings).length || emptyFinal)
      return Promise.resolve(settings);
    if (Date.now() - lastAttempt < RETRY_MS) return Promise.resolve(settings);
    return refresh().then(() => settings);
  }
  if ((status === "initialising" || status === "error") && Date.now() - lastAttempt < RETRY_MS)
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
