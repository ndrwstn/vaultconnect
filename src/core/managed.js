// SPDX-License-Identifier: AGPL-3.0-or-later
// Managed (enterprise policy) settings: validation and merge logic without extension APIs.
//
// Firefox returns the raw `3rdparty` policy data (or a managed-storage manifest) through
// chrome.storage.managed; Chrome validates it against managed-schema.json first. The browser only
// supplies values, so this module validates them again and decides what a managed value means:
// enforced over local settings, except blockedHosts, which is merged with the user's own list.

export const MANAGED_SETTINGS_KEYS = Object.freeze([
  "server",
  "email",
  "lockMinutes",
  "clipboardSeconds",
  "liveSync",
  "debugLog",
  "preferKeyUnlock",
  "unlockOnStartup",
  "blockedHosts",
]);

const BOOLEAN_KEYS = [
  "liveSync",
  "debugLog",
  "preferKeyUnlock",
  "unlockOnStartup",
];
const MAX_EMAIL = 254;
const MAX_HOST = 254;

/** Host names are compared case-insensitively; stored lists stay sorted. */
export const normalizeHost = (host) =>
  String(host ?? "")
    .trim()
    .toLowerCase();

/** Server URL as used by the API: origin plus path without a trailing slash, or null if invalid. */
export function normalizeServer(value) {
  try {
    const url = new URL(String(value ?? "").trim());
    if (!/^https?:$/.test(url.protocol) || !url.hostname) return null;
    return url.origin + url.pathname.replace(/\/$/, "");
  } catch {
    return null;
  }
}

export const sameServer = (a, b) => {
  const left = normalizeServer(a);
  return !!left && left === normalizeServer(b);
};

/** Validates managed-storage data; unknown keys and invalid values are dropped. */
export function normalizeManaged(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;

  if (typeof raw.server === "string") {
    const server = normalizeServer(raw.server);
    if (server) out.server = server;
  }
  if (typeof raw.email === "string") {
    const email = raw.email.trim();
    if (email && email.length <= MAX_EMAIL) out.email = email;
  }
  if (Number.isInteger(raw.lockMinutes) && raw.lockMinutes >= 0)
    out.lockMinutes = raw.lockMinutes;
  if (Number.isInteger(raw.clipboardSeconds) && raw.clipboardSeconds >= 0)
    out.clipboardSeconds = raw.clipboardSeconds;
  for (const key of BOOLEAN_KEYS)
    if (typeof raw[key] === "boolean") out[key] = raw[key];
  if (Array.isArray(raw.blockedHosts)) {
    out.blockedHosts = [
      ...new Set(
        raw.blockedHosts
          .filter((host) => typeof host === "string")
          .map(normalizeHost)
          .filter((host) => host && host.length < MAX_HOST),
      ),
    ].sort();
  }
  return out;
}

/**
 * Effective settings: defaults ← local ← managed. blockedHosts is a union: a policy can add hosts
 * but must not remove the user's own entries, and removing the policy leaves the local list.
 */
export function mergeSettings(defaults, localSettings, managed) {
  const merged = { ...defaults, ...(localSettings ?? {}), ...(managed ?? {}) };
  const hosts = new Set(
    [...(localSettings?.blockedHosts ?? []), ...(managed?.blockedHosts ?? [])]
      .map(normalizeHost)
      .filter((host) => host && host.length < MAX_HOST),
  );
  merged.blockedHosts = [...hosts].sort();
  return merged;
}

/**
 * Strips managed keys from a settings patch so the UI cannot shadow a policy. blockedHosts stays
 * writable for the user's own entries, minus the managed hosts (the merge adds them back).
 */
export function withoutManaged(patch, managed) {
  const out = { ...(patch ?? {}) };
  for (const key of MANAGED_SETTINGS_KEYS) {
    if (!(key in out)) continue;
    if (key !== "blockedHosts") {
      delete out[key];
      continue;
    }
    const managedHosts = new Set(
      (managed?.blockedHosts ?? []).map(normalizeHost),
    );
    if (managedHosts.size && Array.isArray(out.blockedHosts)) {
      out.blockedHosts = out.blockedHosts
        .map(normalizeHost)
        .filter((host) => host && !managedHosts.has(host));
    }
  }
  return out;
}

export const isManaged = (managed, key) =>
  !!managed && Object.hasOwn(managed, key);
