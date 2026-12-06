// SPDX-License-Identifier: AGPL-3.0-or-later
// URI matching compatible with Bitwarden's match types.

import { registrableDomain } from './psl.js';

export const UriMatch = Object.freeze({ Domain: 0, Host: 1, StartsWith: 2, Exact: 3, RegularExpression: 4, Never: 5 });

const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':') || h.startsWith('[');
const normHost = (h) => h.toLowerCase().replace(/\.$/, '');

/** True for a host that is itself a public suffix (or an IP); such a host must match only itself. */
export function suffixLike(host) {
  return !registrableDomain(host);
}

/**
 * Domain match with the pinned Public Suffix List: the page host must be the saved host or one of its
 * subdomains (a saved "www." is ignored), and both must have the same registrable domain. Sibling hosts
 * never match, so a login for bank.com.ua does not fill on evil.com.ua. A saved host that is a public
 * suffix never extends to subdomains, and a nested public suffix cannot inherit the parent's login.
 */
export function sameSite(savedHost, pageHost) {
  const saved = normHost(savedHost), page = normHost(pageHost);
  if (saved === page) return true;
  if (isIp(saved) || isIp(page)) return false;
  const stripped = saved.replace(/^www\./, '');
  // Only ignore a leading "www." when it does not cross a public-suffix boundary. For example,
  // www.github.io is registrable while github.io is a public suffix; stripping would lose that boundary.
  const base = stripped !== saved && registrableDomain(stripped) === registrableDomain(saved) ? stripped : saved;
  if (page === base) return !suffixLike(base);
  if (suffixLike(base) || !page.endsWith(`.${base}`)) return false;
  return registrableDomain(base) === registrableDomain(page);
}

/** This computer: localhost, its subdomains (RFC 6761, browsers treat them as secure), loopback addresses. */
export const isLoopbackHost = (h) => h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '[::1]';

/** A plain-http page that is not this computer: credentials there go over the network in clear text. */
export function isInsecurePage(pageUrl) {
  try {
    const u = new URL(pageUrl);
    return u.protocol === 'http:' && !isLoopbackHost(u.hostname);
  } catch { return true; }
}

function parseLoose(uri) {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(uri) ? uri : `https://${uri}`); } catch { return null; }
}

/** Does a stored login URI match the page URL? */
export function uriMatches(uri, match, pageUrl, defaultMatch = UriMatch.Domain) {
  if (!uri || !pageUrl) return false;
  const m = match ?? defaultMatch;
  switch (m) {
    case UriMatch.Never: return false;
    case UriMatch.Exact: return uri === pageUrl;
    case UriMatch.StartsWith: {
      // same origin first: "https://bank.com" must not match "https://bank.com.evil.example/"
      const u = parseLoose(uri), page = parseLoose(pageUrl);
      return !!u && !!page && u.origin !== 'null' && u.origin === page.origin && pageUrl.startsWith(uri);
    }
    case UriMatch.RegularExpression:
      return false; // never a direct match: the server can set this rule unnoticed, see entryMatchKind
    default: {
      const page = parseLoose(pageUrl);
      const u = parseLoose(uri);
      // only web URIs: app URIs like androidapp://com.example.app never match a web page
      if (!page || !u || !/^https?:$/.test(page.protocol) || !/^https?:$/.test(u.protocol)) return false;
      if (m === UriMatch.Host) return u.host === page.host;
      return sameSite(u.hostname, page.hostname);
    }
  }
}

export const entryMatches = (entry, pageUrl) => entry.uris.some((u) => uriMatches(u.uri, u.match, pageUrl));

const MAX_PATTERN = 256;
const MAX_URL = 2048;
const MAX_SMALL = 4; // ? (zero or once): each at most doubles the work
const BUDGET_MS = 50; // regex time per lookup over all items, see matcherFor

/**
 * Regular-expression rules come from the vault, possibly from another member of an organisation, and run
 * in the background worker. Only patterns with a bounded worst case are run. The pattern is parsed (not
 * pattern-matched) and refused when it has
 * - backreferences, or more than 256 characters;
 * - a repeated group (*, +, {2,} ...) that contains any quantifier or alternation: (a+)+, (a?a?)+, (a|aa)*;
 * - more than MAX_SMALL "?" (zero or once): a?a?a?a?a?aaaaa is exponential in their number;
 * - more than one "wide" quantifier, or two when the pattern is anchored. Wide is every quantifier with a
 *   choice of more than two repetition counts: *, +, {0,16}, {2,5} ... (each multiplies the work by up
 *   to the URL length; {0,16} by 17). A fixed count like {3} gives no choice and is free.
 *   Anchored means every top-level alternative starts with ^ (in ^x|.*a the second one is not): an
 *   unanchored alternative is tried at every start position, which counts like one more wide quantifier.
 * Worst case therefore ~ 2^4 * 2048^2 steps; matcherFor() also caps the total time per lookup.
 * Returns true when the pattern is safe to run.
 */
export function safePattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length > MAX_PATTERN) return false;
  const stack = [{ quant: false, alt: false }];
  let wide = 0, small = 0, atom = false; // atom: the previous token can take a quantifier
  let lastGroup = null; // frame of a group that just closed (for a quantifier right after it)
  let branchStart = true, anchored = true; // anchored: every top-level alternative starts with ^
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    const top = stack[stack.length - 1];
    if (stack.length === 1 && branchStart) { if (ch !== '^') anchored = false; branchStart = false; }
    // quantifier?
    let q = null;
    if (ch === '*') q = { min: 0, max: Infinity, len: 1 };
    else if (ch === '+') q = { min: 1, max: Infinity, len: 1 };
    else if (ch === '?') q = { min: 0, max: 1, len: 1 };
    else if (ch === '{') {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(pattern.slice(i));
      if (m) q = { min: +m[1], max: m[2] ? (m[3] === '' ? Infinity : +m[3]) : +m[1], len: m[0].length };
    }
    if (q) {
      if (!atom) return false; // nothing to repeat, or a quantifier on a quantifier
      i += q.len - 1;
      if (pattern[i + 1] === '?') i++; // lazy
      if (lastGroup && q.max > 1 && (lastGroup.quant || lastGroup.alt)) return false;
      if (q.min === q.max) { atom = false; lastGroup = null; continue; } // a{3}, (ab){3}: no choice, free
      if (q.max - q.min === 1) small++; else wide++; // ?, {2,3}: two choices; anything more: wide
      top.quant = true;
      atom = false; lastGroup = null;
      continue;
    }
    lastGroup = null;
    if (ch === '\\') {
      const n = pattern[i + 1];
      if (n === undefined || /[1-9k]/.test(n)) return false; // backreference
      i++; atom = !/[bB]/.test(n); continue;
    }
    if (ch === '[') {
      i++;
      if (pattern[i] === '^') i++;
      for (; i < pattern.length && pattern[i] !== ']'; i++) if (pattern[i] === '\\') i++;
      if (i >= pattern.length) return false;
      atom = true; continue;
    }
    if (ch === '(') {
      const look = /^\(\?(=|!|<=|<!)/.test(pattern.slice(i));
      stack.push({ quant: false, alt: false, look });
      const m = /^\(\?(:|=|!|<=|<!|<[A-Za-z_$][\w$]*>)/.exec(pattern.slice(i));
      if (m) i += m[0].length - 1;
      atom = false; continue;
    }
    if (ch === ')') {
      if (stack.length === 1) return false;
      const g = stack.pop();
      const parent = stack[stack.length - 1];
      parent.quant ||= g.quant; parent.alt ||= g.alt;
      atom = !g.look; lastGroup = g; continue;
    }
    if (ch === '|') { top.alt = true; atom = false; if (stack.length === 1) branchStart = true; continue; }
    if (ch === '^' || ch === '$') { atom = false; continue; }
    atom = true;
  }
  if (stack.length !== 1) return false;
  if (branchStart) anchored = false; // empty last alternative ("^a|") matches anywhere
  return small <= MAX_SMALL && wide + (anchored ? 0 : 1) <= 2;
}

function regexMatches(pattern, pageUrl, budget) {
  if (!safePattern(pattern)) return false;
  if (budget && budget.spent > BUDGET_MS) return false;
  const t0 = performance.now();
  try { return new RegExp(pattern, 'i').test(pageUrl.slice(0, MAX_URL)); } catch { return false; } finally {
    if (budget) budget.spent += performance.now() - t0;
  }
}

/**
 * How a login relates to a page: 'match' (fill directly), 'pattern' (only a regular-expression rule
 * matches, so the user is asked first: the match type is not encrypted and the server could have set it),
 * or null. On-page features and the shortcut use entryMatches, which ignores regular expressions.
 */
export function entryMatchKind(entry, pageUrl, budget = null) {
  if (entryMatches(entry, pageUrl)) return 'match';
  if (entry.uris.some((u) => u.match === UriMatch.RegularExpression && regexMatches(u.uri, pageUrl, budget))) return 'pattern';
  return null;
}

/**
 * entryMatchKind for many items against one page, with a shared time budget for regular expressions
 * (BUDGET_MS in total): many slow-but-allowed patterns cannot add up to a hang.
 */
export function matcherFor(pageUrl) {
  const budget = { spent: 0 };
  return (entry) => entryMatchKind(entry, pageUrl, budget);
}

export function displayHost(entry) {
  for (const u of entry.uris) { const p = u.uri && parseLoose(u.uri); if (p?.hostname) return p.hostname; }
  return '';
}
