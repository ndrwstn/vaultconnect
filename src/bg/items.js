// SPDX-License-Identifier: AGPL-3.0-or-later
// Item operations: list, view, create, edit, delete, fill, copy (organizing: organize.js).

import { state, local, getAccount, getSettings, apiFor, doSync, buildIndex, writableCollections, structure } from './store.js';
import { loginSecrets, passkeyInfo, encryptNewLogin, encryptLoginUpdate } from '../core/vault.js';
import { entryMatches, entryMatchKind, matcherFor, displayHost, isInsecurePage } from '../core/match.js';
import { useGrant, RepromptAction } from './reprompt.js';
import { totpCode } from '../core/totp.js';
import { fillPage } from './fill.js';
import { dlog, buildVersion } from './debug.js';

const SYNC_STALE_MS = 5 * 60 * 1000;

export async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ?? null;
}

export function entry(id) {
  const e = state.index.find((x) => x.id === id);
  const c = state.ciphers.get(id);
  if (!e || !c) throw new Error('Item not found');
  return { e, c };
}

const orgName = (id) => state.orgs.find((o) => o.id === id)?.name ?? null;

export async function list() {
  const tab = await activeTab();
  const url = tab?.url ?? '';
  if (Date.now() - state.lastSync > SYNC_STALE_MS) doSync().catch(() => {});
  const kindOf = url ? matcherFor(url) : () => null;
  return {
    url,
    failures: state.failures,
    structure: structure(),
    items: state.index
      .filter((e) => !e.archived)
      .map((e) => ({
        id: e.id, name: e.name, host: displayHost(e), favorite: e.favorite,
        organizationId: e.organizationId, orgName: orgName(e.organizationId),
        folderId: e.folderId, collectionIds: e.collectionIds,
        hasTotp: e.hasTotp, hidePasswords: e.hidePasswords, readOnly: e.readOnly, reprompt: e.reprompt !== 0,
        match: kindOf(e) !== null,
      })),
  };
}

/** Full decrypted item for the edit view. */
export async function item({ id }) {
  const { e, c } = entry(id);
  const s = await loginSecrets(c, state.ring);
  return {
    id, name: e.name, username: s.username, password: s.password, totp: s.totp, notes: s.notes,
    uris: e.uris, folderId: e.folderId, favorite: e.favorite,
    organizationId: e.organizationId, collectionIds: e.collectionIds,
    readOnly: e.readOnly, hidePasswords: e.hidePasswords,
    customFields: s.fields.length, passkeys: await passkeyInfo(c, state.ring), attachments: c.attachments?.length ?? 0,
  };
}

function cleanItem(raw) {
  const str = (v) => (v == null ? '' : String(v));
  const name = str(raw.name).trim();
  if (!name) throw new Error('Name is required');
  const uris = (Array.isArray(raw.uris) ? raw.uris : []).map((u) => {
    let uri = str(u?.uri).trim();
    if (uri && !/^[a-z][a-z0-9+.-]*:/i.test(uri)) uri = `https://${uri}`;
    const match = Number.isInteger(u?.match) && u.match >= 0 && u.match <= 5 ? u.match : null;
    return { uri, match };
  }).filter((u) => u.uri);
  const folderId = raw.folderId && state.folders.some((f) => f.id === raw.folderId) ? raw.folderId : null;
  return {
    name,
    username: str(raw.username) || null,
    password: str(raw.password) || null,
    totp: str(raw.totp).trim() || null,
    notes: str(raw.notes).trim() || null,
    uris, folderId, favorite: !!raw.favorite,
    removePasskeys: (Array.isArray(raw.removePasskeys) ? raw.removePasskeys : []).filter((v) => typeof v === 'string' && v).slice(0, 100),
  };
}

function checkCollections(orgId, ids) {
  const allowed = new Set(writableCollections(orgId).map((c) => c.id));
  const chosen = (Array.isArray(ids) ? ids : []).filter((id) => allowed.has(id));
  if (!chosen.length) throw new Error('Choose at least one collection you can write to');
  return chosen;
}

/** Create or update a login. `item.organizationId` / `folderId` decide where new items go. */
export async function save({ id, item: raw }, internal = {}) {
  const it = cleanItem(raw);
  // Only background code passes `internal` (message handlers receive one argument).
  if (internal.passkey) it.passkey = internal.passkey;
  if (internal.passkeyCounter) it.passkeyCounter = internal.passkeyCounter;
  const api = await apiFor(await getAccount());
  const userId = state.userId;
  if (!userId) throw new Error('Missing profile, sync first');

  if (!id) {
    const orgId = raw.organizationId || null;
    let created;
    if (orgId) {
      const orgKey = state.ring.orgKeys.get(orgId);
      if (!orgKey) throw new Error('Unknown organisation');
      const collectionIds = checkCollections(orgId, raw.collectionIds);
      const req = await encryptNewLogin(it, orgKey, { userId, organizationId: orgId });
      created = await api.createOrgCipher(req, collectionIds);
    } else {
      created = await api.createCipher(await encryptNewLogin(it, state.ring.userKey, { userId }));
    }
    await doSync();
    return { ok: true, id: created.id };
  }

  // Editing keeps folder, owner and collections: those change in the settings' Organize tab (bg/organize.js).
  const { c } = entry(id);
  if (c.edit === false) throw new Error('You can only view this item');
  await api.updateCipher(id, await encryptLoginUpdate(c, { ...it, folderId: c.folderId ?? null }, state.ring, { userId }));
  await doSync();
  return { ok: true, id };
}

/** Move to trash (soft delete; restore from the web vault). */
export async function remove({ id }) {
  const { c } = entry(id);
  if (c.edit === false) throw new Error('You can only view this item');
  await (await apiFor(await getAccount())).trashCipher(id);
  // Update the cache immediately, then resync.
  const { vault } = await local.get('vault');
  vault.ciphers = (vault.ciphers ?? []).filter((x) => x.id !== id);
  await local.set({ vault });
  await buildIndex(vault);
  doSync().catch(() => {});
  return { ok: true };
}

/** Prefill for "Add login": current tab's origin, name from host, owner from settings. */
export async function addDefaults() {
  const s = await getSettings();
  const out = { organizationId: null, collectionIds: [] };
  if (s.newItemOrg && state.orgs.some((o) => o.id === s.newItemOrg)) {
    out.organizationId = s.newItemOrg;
    const writable = new Set(writableCollections(s.newItemOrg).map((c) => c.id));
    out.collectionIds = s.newItemCollections.filter((id) => writable.has(id));
  }
  try {
    const tab = await activeTab();
    const u = new URL(tab?.url ?? '');
    if (/^https?:$/.test(u.protocol)) Object.assign(out, { uris: [{ uri: u.origin, match: null }], name: u.hostname.replace(/^www\./, '') });
  } catch { /* no usable tab */ }
  return out;
}

export async function secret({ id, field }) {
  const { c } = entry(id);
  const s = await loginSecrets(c, state.ring);
  if (field === 'username') return { value: s.username };
  if (field === 'password') {
    if (c.viewPassword === false) throw new Error('Password is hidden for this item');
    return { value: s.password };
  }
  if (field === 'totp') {
    if (!s.totp) throw new Error('No TOTP for this item');
    const t = await totpCode(s.totp);
    return { value: t.code, remaining: t.remaining };
  }
  throw new Error('Unknown field');
}

/**
 * Fill a login into the active tab. When the page needs the user's OK (other site, regular-expression
 * rule, plain http), the answer names the tab and origin the warning is about; the popup sends exactly
 * these back as `confirmed`. A confirmation only counts for that tab and origin: if the tab has moved on
 * in between, the user is asked again about the page that is there now.
 * @param {{ id: string, confirmed?: { tabId: number, origin: string } | false }} p
 */
/** tabId: the page a shortcut or the on-page key was used on (the popup may have opened as a separate window). */
export async function fill({ id, confirmed = false, grant, tabId = null }) {
  const tab = tabId ? await chrome.tabs.get(tabId).catch(() => null) : await activeTab();
  if (!tab?.id || !tab.url) throw new Error('No active tab');
  const { e } = entry(id);
  const url = new URL(tab.url);
  if (!/^https?:$/.test(url.protocol)) throw new Error('VaultConnect can only fill on http(s) pages');
  const confirmedHere = !!confirmed && confirmed.tabId === tab.id && confirmed.origin === url.origin;
  if (!confirmedHere) {
    const ask = (why) => ({ confirm: why, host: url.hostname, tabId: tab.id, origin: url.origin });
    const kind = entryMatchKind(e, tab.url);
    if (!kind) return ask('mismatch');
    if (kind === 'pattern') return ask('pattern');
    if (isInsecurePage(tab.url)) return ask('insecure');
  }
  useGrant(id, RepromptAction.Fill, grant); // items that ask for the master password again (only when filling)
  // fillPage re-checks this origin inside the page, so a navigation after this point fills nothing.
  return fillInto({ tabId: tab.id, frameId: 0, origin: url.origin, id });
}

/** Fill a login into one frame. `origin` is re-checked inside the page before writing. */
export async function fillInto({ tabId, frameId, origin, id }) {
  const { c } = entry(id);
  const s = await loginSecrets(c, state.ring);
  // The current one-time code, for a code field on the page (filled only where the login matches, as the password).
  const totp = s.totp ? await totpCode(s.totp).then((t) => t.code, () => null) : null;
  // Custom fields fill matching extra secret fields (e.g. a PIN) on the page. Hidden and text fields only, and
  // nothing at all for items whose passwords are hidden for this user (the custom fields are secrets too).
  const custom = c.viewPassword === false ? [] : s.fields
    .filter((f) => (f.type === 0 || f.type === 1) && f.name && f.value)
    .slice(0, 20)
    .map((f) => ({ name: String(f.name).slice(0, 100), value: String(f.value).slice(0, 1024) }));
  const [res] = await chrome.scripting.executeScript({
    target: { tabId, frameIds: [frameId] },
    func: fillPage,
    args: [origin, s.username, c.viewPassword === false ? null : s.password, totp, custom],
  });
  const r = res?.result ?? {};
  // Which fields were filled, by name only (never values); "none" with no error: no usable field on the page.
  const filled = [r.user && 'username field', r.password && 'password field', r.extra && 'extra field', r.otp && 'code field'].filter(Boolean);
  const onPage = [r.found?.user && 'username field', r.found?.password && 'password field', r.found?.extra && 'extra field', r.found?.otp && 'code field'].filter(Boolean);
  // What the login lacks for the fields the page has (no values: only which parts are empty).
  const missing = [r.found?.user && !s.username && 'username', r.found?.password && !s.password && 'password',
    r.found?.otp && !s.totp && 'TOTP secret'].filter(Boolean);
  dlog('page', 'fill', { version: buildVersion(), host: new URL(origin).host, frameId, filled: filled.join(', ') || 'none',
    found: onPage.join(', ') || 'none', loginLacks: missing.join(', ') || 'nothing', error: r.error ?? null,
    ...(r.seen ? { fields: r.seen, iframes: r.frames, topFrame: r.top } : {}), ...(res?.result === undefined ? { injected: 'no result' } : {}) });
  if (r.error) throw new Error(r.error);
  if (!r.user && !r.password && !r.otp && !r.extra) {
    if (missing.length) throw new Error(`This login has no ${missing.join(' or ')} for the fields on this page`);
    throw new Error('No login fields found on this page');
  }
  return { ok: true, ...r };
}

/** Logins matching the active tab, favourites first (for the keyboard shortcut). */
export async function matchesForActiveTab() {
  const tab = await activeTab();
  if (!tab?.url) return { tab, matches: [] };
  const matches = state.index.filter((e) => !e.archived && entryMatches(e, tab.url))
    .sort((a, b) => Number(b.favorite) - Number(a.favorite));
  return { tab, matches };
}
