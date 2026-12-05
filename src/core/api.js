// SPDX-License-Identifier: AGPL-3.0-or-later
// Minimal Vaultwarden REST client. No secrets are logged.
import { isLoopbackHost } from './match.js';

export const DeviceType = Object.freeze({ ChromeExtension: 2, FirefoxExtension: 3 });
export const TwoFactorProvider = Object.freeze({ Authenticator: 0, Email: 1, Remember: 5, WebAuthn: 7 });

/** Recursively convert PascalCase keys (older Vaultwarden) to camelCase. */
export function camelize(v) {
  if (Array.isArray(v)) return v.map(camelize);
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, val] of Object.entries(v)) o[k ? k[0].toLowerCase() + k.slice(1) : k] = camelize(val);
    return o;
  }
  return v;
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error_description || body?.message || body?.errorModel?.message || `HTTP ${status}`);
    this.status = status;
    this.body = body;
  }
}

export class TwoFactorRequiredError extends Error {
  constructor(body) {
    super('Two-factor authentication required');
    this.providers = Object.keys(body.twoFactorProviders2 ?? {}).map(Number);
    this.providerData = body.twoFactorProviders2 ?? {};
  }
}


export class VaultwardenApi {
  /**
   * @param {object} o
   * @param {string} o.baseUrl e.g. https://pass.example.org
   * @param {{type:number, identifier:string, name:string}} o.device
   * @param {string} [o.clientVersion]
   */
  constructor({ baseUrl, device, clientVersion = '2026.10.0' }) {
    const u = new URL(baseUrl);
    if (u.protocol !== 'https:' && !isLoopbackHost(u.hostname)) {
      throw new Error('Server URL must use https');
    }
    this.base = u.origin + u.pathname.replace(/\/$/, '');
    this.device = device;
    this.clientVersion = clientVersion;
    this.tokens = null; // { accessToken, refreshToken, expiresAt }
    this.onTokens = null; // callback to persist refreshed tokens
    this.log = null; // optional (message, data) => void; receives method, path, status and timing only
  }

  /** fetch with optional debug logging (method, path, status, duration; never bodies or headers). */
  async #fetch(url, init = {}) {
    const t0 = Date.now();
    const what = `${init.method ?? 'GET'} ${new URL(url).pathname}`;
    try {
      // The API is same-origin under `base`. Following a redirect would, on 307/308, replay the request
      // body (the password-derived auth hash or a refresh token) to the redirect target. Refuse instead.
      const res = await fetch(url, { ...init, redirect: 'error' });
      this.log?.(what, { status: res.status, ms: Date.now() - t0 });
      return res;
    } catch (e) {
      this.log?.(what, { error: e?.message ?? String(e), ms: Date.now() - t0 });
      throw e;
    }
  }

  #headers(extra = {}) {
    return {
      'Device-Type': String(this.device.type),
      'Bitwarden-Client-Name': 'browser',
      'Bitwarden-Client-Version': this.clientVersion,
      ...extra,
    };
  }

  async #json(res) {
    const text = await res.text();
    let body = null;
    try { body = text ? camelize(JSON.parse(text)) : null; } catch { body = { message: text.slice(0, 200) }; }
    return body;
  }

  async config() {
    const res = await this.#fetch(`${this.base}/api/config`, { headers: this.#headers() });
    if (!res.ok) throw new ApiError(res.status, await this.#json(res));
    return this.#json(res);
  }

  async prelogin(email) {
    const res = await this.#fetch(`${this.base}/identity/accounts/prelogin`, {
      method: 'POST',
      headers: this.#headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email }),
    });
    const body = await this.#json(res);
    if (!res.ok) throw new ApiError(res.status, body);
    const s = body.kdfSettings ?? body;
    return {
      kdf: { kdfType: s.kdfType ?? s.kdf, iterations: s.iterations ?? s.kdfIterations, memory: s.memory ?? s.kdfMemory, parallelism: s.parallelism ?? s.kdfParallelism },
      salt: body.salt ?? null,
    };
  }

  async #token(form) {
    const res = await this.#fetch(`${this.base}/identity/connect/token`, {
      method: 'POST',
      headers: this.#headers({ 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' }),
      body: new URLSearchParams(form).toString(),
    });
    const body = await this.#json(res);
    if (!res.ok) {
      if (body?.twoFactorProviders2 || body?.twoFactorProviders) throw new TwoFactorRequiredError(body);
      throw new ApiError(res.status, body);
    }
    this.#setTokens(body);
    return body;
  }

  #setTokens(body) {
    this.tokens = {
      accessToken: body.access_token ?? body.accessToken,
      refreshToken: body.refresh_token ?? body.refreshToken ?? this.tokens?.refreshToken,
      expiresAt: Date.now() + ((body.expires_in ?? body.expiresIn ?? 3600) - 60) * 1000,
    };
    this.onTokens?.(this.tokens);
  }

  /**
   * Password grant. Throws TwoFactorRequiredError when 2FA is needed; call again with `twoFactor`.
   * @param {{token:string, provider:number, remember?:boolean}} [twoFactor]
   */
  login(email, masterPasswordHash, twoFactor) {
    const form = {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'browser',
      deviceType: String(this.device.type),
      deviceIdentifier: this.device.identifier,
      deviceName: this.device.name,
    };
    if (twoFactor) {
      form.twoFactorToken = twoFactor.token;
      form.twoFactorProvider = String(twoFactor.provider);
      form.twoFactorRemember = twoFactor.remember ? '1' : '0';
    }
    return this.#token(form);
  }

  async refresh() {
    if (!this.tokens?.refreshToken) throw new Error('Not logged in');
    return this.#token({ grant_type: 'refresh_token', client_id: 'browser', refresh_token: this.tokens.refreshToken });
  }

  /** A valid access token (refreshed if it is about to expire). */
  async accessToken() {
    if (!this.tokens) throw new Error('Not logged in');
    if (Date.now() > this.tokens.expiresAt) await this.refresh();
    return this.tokens.accessToken;
  }

  async #authed(path, { method = 'GET', body } = {}) {
    if (!this.tokens) throw new Error('Not logged in');
    if (Date.now() > this.tokens.expiresAt) await this.refresh();
    const send = () => this.#fetch(`${this.base}${path}`, {
      method,
      headers: this.#headers({
        Authorization: `Bearer ${this.tokens.accessToken}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      }),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let res = await send();
    if (res.status === 401) { await this.refresh(); res = await send(); }
    const json = await this.#json(res);
    if (!res.ok) throw new ApiError(res.status, json);
    return json;
  }

  sync() { return this.#authed('/api/sync?excludeDomains=true'); }
  createCipher(c) { return this.#authed('/api/ciphers', { method: 'POST', body: c }); }
  createOrgCipher(c, collectionIds) { return this.#authed('/api/ciphers/create', { method: 'POST', body: { cipher: c, collectionIds } }); }
  updateCipher(id, c) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}`, { method: 'PUT', body: c }); }
  shareCipher(id, c, collectionIds) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}/share`, { method: 'PUT', body: { cipher: c, collectionIds } }); }
  updateCipherCollections(id, collectionIds) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}/collections`, { method: 'PUT', body: { collectionIds } }); }
  moveCiphers(ids, folderId) { return this.#authed('/api/ciphers/move', { method: 'PUT', body: { ids, folderId } }); }
  createFolder(name) { return this.#authed('/api/folders', { method: 'POST', body: { name } }); }
  updateFolder(id, name) { return this.#authed(`/api/folders/${encodeURIComponent(id)}`, { method: 'PUT', body: { name } }); }
  deleteFolder(id) { return this.#authed(`/api/folders/${encodeURIComponent(id)}`, { method: 'DELETE' }); }
  trashCipher(id) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}/delete`, { method: 'PUT' }); }
  deleteCipherPermanently(id) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}`, { method: 'DELETE' }); }
  restoreCipher(id) { return this.#authed(`/api/ciphers/${encodeURIComponent(id)}/restore`, { method: 'PUT' }); }
}

