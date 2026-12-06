// SPDX-License-Identifier: AGPL-3.0-or-later
// Registrable-domain checks backed by the pinned Public Suffix List (vendor/public-suffix).
// WebAuthn allows an RP ID only when it is the origin's host or its registrable domain (eTLD+1).

import { PSL_TEXT } from '../../vendor/public-suffix/list.js';

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IP4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export const isIp = (host) => IP4.test(host) || (host.startsWith('[') && host.endsWith(']'));

/** IDNA-to-ASCII for a domain (no wildcard/exception prefix), or null when it is not a host name. */
function toAscii(host) {
  if (/[^\x00-\x7f]/.test(host)) {
    try { host = new URL(`http://${host}`).hostname; } catch { return null; }
  }
  return host;
}

/** Normalise a host or RP ID; returns null for anything that is not an IP or a plain DNS name. */
export function normalizeHost(value) {
  if (typeof value !== 'string') return null;
  let host = value.trim().toLowerCase();
  if (!host || host.length > 253) return null;
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.includes('..')) return null;
  host = toAscii(host);
  if (!host) return null;
  if (host.startsWith('[')) return /^\[[0-9a-f:.]+\]$/.test(host) ? host : null;
  if (IP4.test(host)) return host;
  if (/[:\/?#@\s]/.test(host)) return null;
  return host.split('.').every((label) => LABEL.test(label)) ? host : null;
}

let cached;

function parse() {
  if (cached) return cached;
  const normal = new Set(), wildcard = new Set(), exception = new Set();
  for (const line of PSL_TEXT.split('\n')) {
    let rule = line.trim();
    if (!rule || rule.startsWith('//')) continue;
    const isException = rule.startsWith('!');
    const isWildcard = !isException && rule.startsWith('*.');
    if (isException) rule = rule.slice(1);
    else if (isWildcard) rule = rule.slice(2);
    rule = toAscii(rule);
    if (!rule) continue;
    if (isException) exception.add(`!${rule}`);
    else if (isWildcard) wildcard.add(`*.${rule}`);
    else normal.add(rule);
  }
  cached = { normal, wildcard, exception };
  return cached;
}

/** The public-suffix labels of a normalised host. */
export function publicSuffixLabels(host) {
  const labels = host.split('.');
  const { normal, wildcard, exception } = parse();
  let exceptionLength = 0, best = 0;
  for (let length = labels.length; length >= 1; length--) {
    const suffix = labels.slice(-length).join('.');
    if (exception.has(`!${suffix}`)) exceptionLength = Math.max(exceptionLength, length - 1);
    if (normal.has(suffix)) best = Math.max(best, length);
    if (length < labels.length && wildcard.has(`*.${suffix}`)) best = Math.max(best, length + 1);
  }
  return labels.slice(-Math.max(1, exceptionLength || best));
}

/** The registrable domain (eTLD+1), or null when the host is itself a public suffix. */
export function registrableDomain(host) {
  host = normalizeHost(host);
  if (!host || isIp(host)) return null;
  const labels = host.split('.');
  const suffix = publicSuffixLabels(host);
  if (labels.length <= suffix.length) return null;
  return labels.slice(-(suffix.length + 1)).join('.');
}

/**
 * WebAuthn RP ID rule: the host itself or its registrable domain (eTLD+1). Intermediate
 * subdomains are not registrable domains under the URL standard; only these two are accepted.
 */
export function validRpId(rpId, host) {
  const h = normalizeHost(host);
  const r = normalizeHost(rpId);
  if (!h || !r) return false;
  if (h === r) return true;
  if (isIp(h) || isIp(r)) return false;
  if (h === 'localhost' || h.endsWith('.localhost')) return false;
  return registrableDomain(h) === r;
}
