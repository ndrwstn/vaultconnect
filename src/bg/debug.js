// SPDX-License-Identifier: AGPL-3.0-or-later
// Optional debug log of the background's communication (off by default).
// Records what happens (requests, sync, live sync, messages, lock state), never secrets:
// call sites pass only types, paths, ids, counts and timings, and `redact` masks anything that
// looks sensitive as a second line of defence. Kept in memory and storage.session (RAM) only.

import { API_LEVEL } from '../core/version.js';
import { getManagedSettings } from './managed.js';

const MAX_ENTRIES = 500;

/** Which code is running: manifest version and message level (two copies of one version can differ). */
export const buildVersion = () => `${globalThis.chrome?.runtime?.getManifest?.().version ?? '?'} (api ${API_LEVEL})`;
const SENSITIVE = /pass|token|key|secret|totp|otp|user|email|name|note|value|uri|url|cipher(?!Id)|data|body|hash|salt/i;

let enabled = false;
let entries = [];
let persistTimer = null;
let ready = null;

/** Load setting + entries (after a worker restart the log continues). */
export function initDebug() {
  ready ??= (async () => {
    const [{ settings }, managed] = await Promise.all([
      chrome.storage.local.get('settings'),
      getManagedSettings(),
    ]);
    enabled = typeof managed.debugLog === 'boolean' ? managed.debugLog : !!settings?.debugLog;
    if (enabled) entries = (await chrome.storage.session.get('debugLog')).debugLog ?? [];
  })().catch(() => {});
  return ready;
}

export async function setDebugEnabled(on) {
  await initDebug();
  enabled = !!on;
  if (!enabled) await clearDebugLog();
  else dlog('debug', 'debug log enabled', { version: buildVersion() });
}

export async function getDebugLog() {
  await initDebug();
  return { enabled, entries };
}

export async function clearDebugLog() {
  entries = [];
  clearTimeout(persistTimer);
  await chrome.storage.session.remove('debugLog').catch(() => {});
}

function redact(v, depth = 0) {
  if (v == null || typeof v === 'number' || typeof v === 'boolean') return v;
  if (typeof v === 'string') {
    // Strip query strings (the live-sync URL carries the access token) and cap length.
    return v.replace(/\?[^\s]*/, '?…').slice(0, 200);
  }
  if (depth > 2) return '…';
  if (Array.isArray(v)) return v.slice(0, 20).map((x) => redact(x, depth + 1));
  if (typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = SENSITIVE.test(k) ? '[redacted]' : redact(val, depth + 1);
    return out;
  }
  return String(v);
}

/**
 * Log one event. `area`: api | sync | live | msg | page | lock | debug.
 * Pass only non-secret details (status, ids, counts, durations).
 */
export function dlog(area, message, details) {
  if (!enabled) return;
  const e = { t: Date.now(), area, msg: String(message).replace(/\?[^\s]*/, '?…').slice(0, 300) };
  if (details !== undefined) e.d = redact(details);
  entries.push(e);
  if (entries.length > MAX_ENTRIES) entries.splice(0, entries.length - MAX_ENTRIES);
  console.debug('[VaultConnect]', area, e.msg, e.d ?? '');
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => chrome.storage.session.set({ debugLog: entries }).catch(() => {}), 500);
}

export const isDebugEnabled = () => enabled;
