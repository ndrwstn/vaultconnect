// SPDX-License-Identifier: AGPL-3.0-or-later
// Managed (enterprise policy) settings: validation and merge logic without extension APIs.
//
// Firefox returns the raw `3rdparty` policy data (or a managed-storage manifest) through
// chrome.storage.managed; Chrome validates it against managed-schema.json first. The browser only
// supplies values, so this module validates them again and decides what a managed value means:
// enforced over local settings, except blockedHosts, which is merged with the user's own list.

import { isClipboardSeconds, isLockMinutes } from "./settings.js";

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

/** De-duplicated, lower-cased, sorted host list. */
export function normalizeBlockedHosts(hosts) {
  if (!Array.isArray(hosts)) return [];
  return [
    ...new Set(
      hosts
        .filter((host) => typeof host === "string")
        .map(normalizeHost)
        .filter((host) => host && host.length < MAX_HOST),
    ),
  ].sort();
}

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

/** False when a managed server exists and the target is a different server. */
export const serverAllowed = (server, managed) =>
  !managed?.server || sameServer(server, managed.server);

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
  if (isLockMinutes(raw.lockMinutes)) out.lockMinutes = raw.lockMinutes;
  if (isClipboardSeconds(raw.clipboardSeconds))
    out.clipboardSeconds = raw.clipboardSeconds;
  for (const key of BOOLEAN_KEYS)
    if (typeof raw[key] === "boolean") out[key] = raw[key];
  if (Array.isArray(raw.blockedHosts))
    out.blockedHosts = normalizeBlockedHosts(raw.blockedHosts);
  return out;
}

/**
 * Effective settings: defaults ← local ← managed. blockedHosts is a union: a policy can add hosts
 * but must not remove the user's own entries, and removing the policy leaves the local list.
 */
export function mergeSettings(defaults, localSettings, managed) {
  const merged = { ...defaults, ...(localSettings ?? {}), ...(managed ?? {}) };
  // Old storage or a hand-written policy entry must not produce an unbounded timer.
  if (!isLockMinutes(merged.lockMinutes))
    merged.lockMinutes = defaults.lockMinutes;
  if (!isClipboardSeconds(merged.clipboardSeconds))
    merged.clipboardSeconds = defaults.clipboardSeconds;
  merged.blockedHosts = normalizeBlockedHosts([
    ...(localSettings?.blockedHosts ?? []),
    ...(managed?.blockedHosts ?? []),
  ]);
  return merged;
}

/**
 * Strips only the scalar keys that the policy actually manages, so ordinary users can still change
 * everything else. blockedHosts is different: storage.local keeps the user's personal list, while
 * the managed hosts are added back at read time.
 */
export function withoutManaged(patch, managed = {}) {
  const out = { ...(patch ?? {}) };
  for (const key of MANAGED_SETTINGS_KEYS) {
    if (key !== "blockedHosts" && Object.hasOwn(managed, key)) delete out[key];
  }
  return out;
}

/** The user's own blocked hosts: the effective list minus the policy's entries. */
export function personalBlockedHosts(hosts, managed) {
  const managedHosts = new Set(
    (managed?.blockedHosts ?? []).map(normalizeHost),
  );
  return normalizeBlockedHosts(hosts).filter((host) => !managedHosts.has(host));
}

export const isManaged = (managed, key) =>
  !!managed && Object.hasOwn(managed, key);
