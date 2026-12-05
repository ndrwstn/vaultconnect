// SPDX-License-Identifier: AGPL-3.0-or-later
// Read managed (enterprise) settings from chrome.storage.managed and keep them in memory.
//
// Firefox: values come from the `3rdparty` policy or a managed-storage manifest; a browser restart
// is needed for changes. Chrome: values are validated against managed-schema.json and can change at
// runtime (storage.onChanged). Firefox may return undefined while managed storage is not initialised,
// so an empty result is re-read occasionally instead of being cached forever.

import { normalizeManaged } from "../core/managed.js";

const EMPTY_RETRY_MS = 5000;

let cache = {};
let loading = null;
let lastRead = 0;
const listeners = new Set();

const managedArea = () => globalThis.chrome?.storage?.managed;

async function load() {
  try {
    const area = managedArea();
    cache = area?.get ? normalizeManaged(await area.get(null)) : {};
  } catch {
    cache = {}; // no managed storage, or it is not available to this extension
  }
  lastRead = Date.now();
  return cache;
}

/** Current managed settings. Cheap after the first read; empty results are retried after a pause. */
export function getManagedSettings() {
  if (loading) return loading;
  if (Object.keys(cache).length || Date.now() - lastRead < EMPTY_RETRY_MS)
    return Promise.resolve(cache);
  loading = load().finally(() => {
    loading = null;
  });
  return loading;
}

/** Registers a listener that runs after a managed-settings change (Chrome; Firefox needs a restart). */
export const onManagedChanged = (fn) => {
  listeners.add(fn);
};

function changed() {
  loading = load().finally(() => {
    loading = null;
  });
  return loading.then((settings) => {
    for (const fn of listeners) {
      try {
        fn(settings);
      } catch {
        /* a listener must not break the storage event */
      }
    }
  });
}

globalThis.chrome?.storage?.onChanged?.addListener((_changes, areaName) => {
  if (areaName === "managed") changed();
});
