// SPDX-License-Identifier: AGPL-3.0-or-later
// Read managed (enterprise) settings from chrome.storage.managed and keep them in memory.
//
// Firefox: values come from the `3rdparty` policy or a managed-storage manifest; a browser restart
// is needed for changes. Chrome: values are validated against managed-schema.json and can change at
// runtime (storage.onChanged). A failed read is NOT an empty policy: the last successfully loaded
// policy is kept, and the error is exposed through managedStatus().

import { normalizeManaged } from "../core/managed.js";

const RETRY_MS = 5000;
const READ_TIMEOUT_MS = 2000;

let settings = {};
let status = "unknown"; // unknown | ok | error | unsupported
let lastSuccessfulJson = "{}";
let lastAttempt = 0;
let inFlight = null;
let queued = false;
const listeners = new Set();

const managedArea = () => globalThis.chrome?.storage?.managed;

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

async function read() {
  lastAttempt = Date.now();
  const area = managedArea();
  if (!area?.get) {
    // No managed storage in this browser/context: treat as "no policy" and stop asking.
    settings = {};
    status = "unsupported";
    return { changed: false };
  }
  try {
    const next = normalizeManaged((await withTimeout(area.get(null))) ?? {});
    const json = JSON.stringify(next);
    const changed = json !== lastSuccessfulJson;
    lastSuccessfulJson = json;
    settings = next;
    status = "ok";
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

/** Current managed settings. A read error keeps the last good policy; errors are retried after a pause. */
export function getManagedSettings() {
  if (inFlight) return inFlight.then(() => settings);
  if (status === "ok" || status === "unsupported")
    return Promise.resolve(settings);
  if (status === "error" && Date.now() - lastAttempt < RETRY_MS)
    return Promise.resolve(settings);
  return refresh().then(() => settings);
}

/** Force a read (storage event, tests). Resolves to the current settings. */
export const refreshManaged = () => refresh().then(() => settings);

/** "unknown" until the first read; "error" means the last read failed (cached policy may still apply). */
export const managedStatus = () => status;

/** Registers a listener that runs after a normalized managed-settings change. */
export const onManagedChanged = (fn) => {
  listeners.add(fn);
};

globalThis.chrome?.storage?.onChanged?.addListener((_changes, areaName) => {
  if (areaName === "managed") refreshManaged();
});
