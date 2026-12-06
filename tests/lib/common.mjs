// Shared pieces of the end-to-end suites: credentials, result reporting, a test copy of the extension and a
// second client that talks to the server directly (like another device).
import { mkdtemp, cp, readFile, writeFile, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VaultwardenApi } from '../../src/core/api.js';
import { deriveLogin, unwrapUserKey, masterPasswordUnlockData } from '../../src/core/account.js';
import { retryLogin } from './ratelimit.mjs';

export const root = new URL('../../', import.meta.url).pathname;
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const LOCAL_ENV = join(root, '.local/remote.env'); // git-ignored; template: tests/remote.env.example

/** KEY=VALUE lines from .local/remote.env (comments and blank lines ignored); {} when there is no such file. */
export function localEnv() {
  let text = '';
  try { text = readFileSync(LOCAL_ENV, 'utf8'); } catch { return {}; }
  const out = {};
  for (const line of text.split('\n')) {
    const m = /^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && !line.trimStart().startsWith('#')) out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}

/** VAULTCONNECT_SERVER / VAULTCONNECT_EMAIL / VAULTCONNECT_PASSWORD from the environment or .local/remote.env, or exit with a hint. */
export function credentials() {
  const { VAULTCONNECT_SERVER: server, VAULTCONNECT_EMAIL: email, VAULTCONNECT_PASSWORD: password } = { ...localEnv(), ...process.env };
  if (!server || !email || !password) {
    console.error(`Set VAULTCONNECT_SERVER, VAULTCONNECT_EMAIL, VAULTCONNECT_PASSWORD (environment, or ${LOCAL_ENV} from tests/remote.env.example)`);
    process.exit(2);
  }
  return { server, email, password };
}

/** PASS/FAIL lines and the final summary (exit code 1 if anything failed). */
export function reporter() {
  const results = [];
  const check = (name, cond, info = '') => {
    results.push(!!cond);
    console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${info ? ` — ${info}` : ''}`);
  };
  const finish = (style = 'count') => {
    const failed = results.filter((x) => !x).length;
    if (style === 'count') console.log(`\n${results.length - failed}/${results.length} passed`);
    else console.log(failed ? `\n${failed} check(s) failed` : '\nall checks passed');
    process.exit(failed ? 1 : 0);
  };
  return { check, finish, results };
}

/**
 * Temporary copy of the extension with host permissions granted up front (no permission prompts in headless
 * browsers); the same copy loads in Chromium and Firefox (one manifest.json for both).
 * edit(manifest) may change the manifest further.
 */
export async function extensionCopy({ server, allSites = false, prefix = 'vaultconnect-e2e-', edit } = {}) {
  const work = await mkdtemp(join(tmpdir(), prefix));
  const ext = join(work, 'ext');
  for (const p of ['manifest.json', 'managed-schema.json', '_locales', 'icons', 'src', 'vendor']) await cp(join(root, p), join(ext, p), { recursive: true });
  // Test-only: Chromium builds without a policy provider reject chrome.storage.managed.get, which makes
  // the managed-settings fail-closed path block login. The managed logic has its own unit tests.
  const bg = join(ext, 'src/bg/main.js');
  await writeFile(bg, `try { chrome.storage.managed.get = async () => ({}); } catch {}\n` + await readFile(bg, 'utf8'));
  const manifest = JSON.parse(await readFile(join(ext, 'manifest.json'), 'utf8'));
  const u = new URL(server); // no port in match patterns (Firefox does not accept one)
  manifest.host_permissions = [`${u.protocol}//${u.hostname}/*`, ...(allSites ? ['https://*/*', 'http://*/*'] : [])];
  edit?.(manifest);
  await writeFile(join(ext, 'manifest.json'), JSON.stringify(manifest));
  return { work, ext, manifest, cleanup: () => rm(work, { recursive: true, force: true }).catch(() => {}) };
}

/**
 * A second client logged in to the server directly (for preparing data, checking what VaultConnect stored, and
 * cleaning up). Logs in on first use only; the login is retried on the server's rate limit.
 */
export function secondClient({ server, email, password }, name = 'vaultconnect-e2e-other') {
  let session = null;
  return () => (session ??= (async () => {
    const api = new VaultwardenApi({ baseUrl: server, device: { type: 2, identifier: crypto.randomUUID(), name } });
    const pre = await api.prelogin(email);
    const { masterKey, serverHash } = await deriveLogin(email.toLowerCase(), password, pre);
    const tok = await retryLogin(() => api.login(email.toLowerCase(), serverHash), 'second client');
    const userKey = await unwrapUserKey(masterKey, masterPasswordUnlockData(tok, email.toLowerCase()).wrappedUserKey);
    const userId = JSON.parse(Buffer.from(api.tokens.accessToken.split('.')[1], 'base64url')).sub;
    return { api, userKey, userId, serverHash };
  })());
}
