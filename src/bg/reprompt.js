// SPDX-License-Identifier: AGPL-3.0-or-later
// Items that ask for the master password again (Bitwarden's "master password re-prompt", cipher.reprompt = 1):
// every single action that reveals or uses their secrets needs a fresh confirmation, as in Bitwarden's web vault.
//
// A page asks the user (master password or security key), the background checks it (auth.confirmIdentity) and
// hands out a grant: one random token for this item and this action, valid once and for one minute. The action's
// handler consumes it. Grants live in memory only; a lock clears them.
import { state } from './store.js';
import { dlog } from './debug.js';
import { REPROMPT_REQUIRED } from '../core/vault.js';

/** Actions that need a confirmation; copying the username or listing the item does not. */
export const RepromptAction = Object.freeze({ View: 'view', Copy: 'copy', Fill: 'fill', Passkey: 'passkey',
  // Moving into an organisation or adding a collection: more people may see the item afterwards.
  Share: 'share' });
const GRANT_MS = 60_000;

const grants = new Map(); // token -> { id, action, until }
const uvGrants = new Map(); // token -> { id, until } (passkey user verification)

/** Drop expired grants; called whenever a grant is issued or consumed. */
export function pruneGrants(now = Date.now()) {
  let removed = 0;
  for (const [token, g] of grants) if (g.until < now) { grants.delete(token); removed++; }
  for (const [token, g] of uvGrants) if (g.until < now) { uvGrants.delete(token); removed++; }
  return removed;
}

/** A passkey request ended: its UV grant can never be used. */
export function dropUvGrants(id) {
  for (const [token, g] of uvGrants) if (g.id === id) uvGrants.delete(token);
}

export const needsReprompt = (id) => (state.index.find((e) => e.id === id)?.reprompt ?? 0) !== 0;

/** After a successful confirmation: a one-time grant for this item and action. */
export function issueGrant(id, action) {
  if (!Object.values(RepromptAction).includes(action)) throw new Error('Unknown action');
  pruneGrants();
  const token = crypto.randomUUID();
  grants.set(token, { id, action, until: Date.now() + GRANT_MS });
  return token;
}

/** After a fresh master-password / security-key check for a UV-required passkey request. */
export function issueUvGrant(id) {
  pruneGrants();
  const token = crypto.randomUUID();
  uvGrants.set(token, { id, until: Date.now() + GRANT_MS });
  return token;
}

/** Throws unless the grant is for this passkey request, unused and still valid. */
export function useUvGrant(id, grant) {
  pruneGrants();
  const g = typeof grant === 'string' ? uvGrants.get(grant) : null;
  if (g) uvGrants.delete(grant);
  if (!g || g.id !== id || g.until < Date.now()) throw new Error('Confirm your identity first');
}

/** Throws REPROMPT_REQUIRED unless the item needs no confirmation or `grant` fits; a fitting grant is used up. */
export function useGrant(id, action, grant) {
  if (!needsReprompt(id)) return;
  const g = typeof grant === 'string' ? grants.get(grant) : null;
  if (g) grants.delete(grant);
  if (!g || g.id !== id || g.action !== action || g.until < Date.now()) {
    dlog('lock', 're-prompt item: confirmation needed', { action });
    throw new Error(REPROMPT_REQUIRED);
  }
}

export function clearGrants() { grants.clear(); uvGrants.clear(); }
