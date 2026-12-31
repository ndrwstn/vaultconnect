// End-to-end test: loads VaultConnect into headless Chromium, logs in, lists, fills a local login form,
// locks and unlocks. Credentials from env: VAULTCONNECT_SERVER, VAULTCONNECT_EMAIL, VAULTCONNECT_PASSWORD.
// Usage: node tests/e2e-chromium.mjs [path-to-chromium]
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import http from 'node:http';
import { encryptNewLogin } from '../src/core/vault.js';
import { encrypt } from '../src/core/crypto.js';
import { retryLogin } from './lib/ratelimit.mjs';
import { credentials, reporter, extensionCopy, secondClient } from './lib/common.mjs';
import { launchChromium, profileIn } from './lib/chromium.mjs';
import { leakProbeScenario, probePage } from './lib/leak-probe-scenario.mjs';

const { server, email, password } = credentials();
const { check, finish } = reporter();
/** A second, independent client (like another device) talking to the server directly. Logged in once. */
const otherDevice = secondClient({ server, email, password }, 'vaultconnect-e2e-other');

// Test copy of the extension: host permissions granted up front (no permission prompt in headless).
const { work, ext, cleanup } = await extensionCopy({ server, allSites: true }); // on-page features need all sites

// Local login page.
const page = `<!doctype html><title>login</title><form><input id=u name=username autocomplete=username>
<input id=p type=password name=password><button>Sign in</button></form>`;
// /csp: login page with a strict Content-Security-Policy (no inline styles or scripts allowed).
const cspPage = `<!doctype html><title>csp login</title><body style="margin:40px">
<form action="/csp"><input id=u name=username autocomplete=username style="width:300px;height:32px">
<br><input id=p type=password name=password autocomplete=current-password style="width:300px;height:32px">
<br><button id=go type=submit style="width:120px;height:32px">Sign in</button></form>`;
const srv = http.createServer((q, r) => {
  r.setHeader('content-type', 'text/html');
  // A login form submitted by GET lands on a "signed in" page without a login form, unless the password starts with
  // "wrong": then the login form comes back, as after a failed login.
  const sent = new URL(q.url, 'http://fixture').searchParams;
  const sentPw = sent.get('password') ?? sent.get('passwd');
  if (sentPw && !sentPw.startsWith('wrong')) { r.end('<!doctype html><title>signed in</title><body>Signed in'); return; }
  const form = `<form action="/x"><input id=u name=username autocomplete=username style="width:300px;height:32px">
    <br><input id=p type=password name=password autocomplete=current-password style="width:300px;height:32px"></form>`;
  if (q.url.startsWith('/leak-probe')) { r.end(probePage(form)); return; }
  // A sign-in step sliding in (as Microsoft's sign-in does) whose code field is focused while it still moves and
  // widens once its styles apply.
  if (q.url.startsWith('/otp-slide')) {
    r.end(`<!doctype html><style>
      @keyframes slide { from { transform: translateX(260px) } to { transform: none } }
      #step.in { animation: slide 700ms ease-out both }
      #otc { width: 90px; height: 32px; transition: width 500ms 300ms }
      #otc.wide { width: 300px }</style>
      <body style="margin:40px"><form><div id=step><input id=otc name=otc autocomplete=one-time-code inputmode=numeric maxlength=6></div></form>
      <script>window.start = () => { const c = document.getElementById('otc');
        document.getElementById('step').classList.add('in'); c.classList.add('wide'); c.focus(); };</script>`);
    return;
  }
  // A login without a form (single-page app) next to an unrelated password field in another section of the same app.
  // Signing in replaces the app's content.
  if (q.url.startsWith('/formless')) {
    r.end(`<!doctype html><body style="margin:40px"><div id=app>
      <div id=card><input id=u name=username style="width:300px;height:32px"><br>
        <input id=p type=password name=password style="width:300px;height:32px"><br>
        <button id=go type=button style="height:32px">Sign in</button></div>
      <div id=other style="margin-top:20px"><input id=op type=password value="unrelated-pw" style="width:300px;height:32px"></div></div>
      <script>document.getElementById('go').onclick = () => setTimeout(() => { document.getElementById('app').textContent = 'Signed in'; }, 300);</script>`);
    return;
  }
  // A password field outside any form, next to a button that looks like a login button.
  if (q.url.startsWith('/continue-outside-form')) {
    r.end(`<!doctype html><body style="margin:40px"><input id=p type=password value="outside-pw" style="width:300px;height:32px">
      <button id=go type=button style="height:32px">Continue</button></body>`);
    return;
  }
  // Attack pages (clickjacking / harvesting)
  if (q.url.startsWith('/jack-opacity')) { r.end(`<!doctype html><style>html{opacity:.02}</style><body style="margin:40px">${form}`); return; }
  if (q.url.startsWith('/jack-overlay')) {
    // Decoy in the browser's top layer (above any z-index), letting clicks through to what is below.
    r.end(`<!doctype html><body style="margin:40px">${form}<div id=o popover=manual style="position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none;font:40px sans-serif">Click anywhere to win!</div>
      <script>document.getElementById('o').showPopover()</script>`);
    return;
  }
  if (q.url.startsWith('/jack-keys')) {
    // The page opens the list and picks the entry with synthetic keys, then waits for
    // the user's own Enter.
    r.end(`<!doctype html><body style="margin:40px">${form}<script>
      document.getElementById('p').addEventListener('focus', () => setTimeout(() => {
        const p = document.getElementById('p');
        p.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', altKey: true, bubbles: true }));
        setTimeout(() => p.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true })), 500);
      }, 200));</script>`);
    return;
  }
  if (q.url.startsWith('/jack-transform')) {
    // The page moves our UI out of view with an inline style on the host element (Firefox has no IO v2).
    r.end(`<!doctype html><body style="margin:40px">${form}<script>
      new MutationObserver(() => { const h = document.querySelector('vaultconnect-ui'); if (h) h.style.setProperty('transform', 'translateX(-5000px)', 'important'); })
        .observe(document.documentElement, { childList: true, subtree: true });</script>`);
    return;
  }
  if (q.url.startsWith('/hidden-field')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=username autocomplete=username style="width:300px;height:32px">
      <div style="opacity:0"><input id=p type=password name=password style="width:300px;height:32px"></div>
      <input id=p2 type=password style="position:absolute;left:-5000px;width:300px;height:32px"></form>`);
    return;
  }
  // Field classification: a code field next to the username (second step), an email-only step after a name field.
  if (q.url.startsWith('/otp-step')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=login autocomplete=username style="width:300px;height:32px">
      <br><input id=c name=login_otp inputmode=numeric maxlength=6 style="width:300px;height:32px"></form>`);
    return;
  }
  // Amazon's sign-in (2026-11): email or phone field with autocomplete="webauthn", a hidden password field as a hint
  // for password managers. /amazon: the variant a user reported, /amazon-email: the type="email" variant.
  if (q.url.startsWith('/amazon')) {
    const field = q.url.startsWith('/amazon-email')
      ? `<input type="email" maxlength="128" id="ap_email" autocomplete="webauthn" name="email" spellcheck="false" class="a-input-text" aria-required="true">`
      : `<input type="text" id="ap_email_login" autocomplete="webauthn" name="email" class="a-input-text" data-tablayoutweblabtreatment="false" aria-label="Enter mobile number or email" inputmode="email">`;
    r.end(`<!doctype html><style>.hide{display:none}</style><body style="margin:40px"><form name="signIn" method="post" novalidate action="/amazon">
      <input type="hidden" name="appActionToken" value="x">${field}
      <input type="password" maxlength="1024" id="ap-credential-autofill-hint" name="password" spellcheck="false" class="a-input-text hide" aria-required="true">
      <input id="continue" class="a-button-input" type="submit"></form>`);
    return;
  }
  if (q.url.startsWith('/webauthn-only')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=k name=kundennummer autocomplete="webauthn" style="width:300px;height:32px"></form>`);
    return;
  }
  if (q.url.startsWith('/otp-boxes')) {
    r.end(`<!doctype html><body style="margin:40px"><form>${[1, 2, 3, 4, 5, 6].map((i) =>
      `<input id=b${i} name=otp${i} inputmode=numeric maxlength=1 style="width:30px;height:32px">`).join('')}</form>`);
    return;
  }
  if (q.url.startsWith('/email-step')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=n name=first_name style="width:300px;height:32px">
      <br><input id=e type=email name=identifier style="width:300px;height:32px"></form>`);
    return;
  }
  // A PIN field whose label text names another custom field: placeholder and aria-label are the page's free text
  // and never select a custom field (only id and name do).
  if (q.url.startsWith('/efile-label')) {
    r.end(`<!doctype html><title>efile</title><body style="margin:40px"><form action="/x">
      <input id=u name=username style="width:300px;height:32px"><br>
      <input id=p name=passwd type=password style="width:300px;height:32px"><br>
      <input id=pc name=passcode type=password placeholder="Recovery code" aria-label="Recovery code" style="width:120px;height:32px"></form>`);
    return;
  }
  // A court e-filing style login: a PIN is a second secret field next to the password, not the password.
  if (q.url.startsWith('/efile')) {
    r.end(`<!doctype html><title>efile</title><body style="margin:40px"><form action="/x">
      <b>Username:</b> <input id=u name=username maxlength=15 style="width:300px;height:32px"><br>
      <b>Password:</b> <input id=p name=passwd type=password style="width:300px;height:32px"><br>
      <b>Pin:</b> <input id=pin name=pin type=password size=6 maxlength=6 style="width:80px;height:32px"><br>
      <input id=go type=submit value=" Enter " style="width:120px;height:32px"></form>`);
    return;
  }
  // An explicit code field and PIN in one login form.
  if (q.url.startsWith('/otp-pin')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=username style="width:300px;height:32px">
      <br><input id=p name=passwd type=password style="width:300px;height:32px">
      <input id=pin name=pin type=password style="width:80px;height:32px">
      <input id=otp name=login_otp inputmode=numeric maxlength=6 style="width:120px;height:32px"></form>`);
    return;
  }
  // A search box outside the login form must not take the username.
  if (q.url.startsWith('/search-login')) {
    r.end(`<!doctype html><body style="margin:40px">
      <form id=search><input id=s name=q type=text style="width:300px;height:32px"></form>
      <form id=login><input id=u name=field1 type=text style="width:300px;height:32px">
        <input id=p name=passwd type=password style="width:300px;height:32px"></form>`);
    return;
  }
  // Two code-only forms (no focus, no password): split boxes must come from one form.
  if (q.url.startsWith('/otp-two-forms-boxes')) {
    const boxes = (p) => [1,2,3,4,5,6].map((i) => `<input id=${p}${i} name=otp${i} inputmode=numeric maxlength=1 style="width:30px;height:32px">`).join('');
    r.end(`<!doctype html><body style="margin:40px"><form>${boxes('a')}</form><form>${boxes('b')}</form>`);
    return;
  }
  // A code-only step in a second form without a password: its username stays in that form.
  if (q.url.startsWith('/otp-second')) {
    r.end(`<!doctype html><body style="margin:40px">
      <form id=f1><input id=u name=username style="width:300px;height:32px">
        <input id=p name=passwd type=password style="width:300px;height:32px"></form>
      <form id=f2><input id=u2 name=username style="width:300px;height:32px">
        <input id=otp2 name=login_otp inputmode=numeric maxlength=6 style="width:120px;height:32px"></form>`);
    return;
  }
  // Two forms with a PIN and a code field each: the code belongs to the form the fill was invoked from.
  if (q.url.startsWith('/two-forms-otp')) {
    r.end(`<!doctype html><body style="margin:40px">
      <form id=f1><input id=u name=username style="width:300px;height:32px">
        <input id=p name=passwd type=password style="width:300px;height:32px">
        <input id=pin name=pin type=password style="width:80px;height:32px">
        <input id=otp1 name=login_otp inputmode=numeric maxlength=6 style="width:120px;height:32px"></form>
      <form id=f2><input id=u2 name=username style="width:300px;height:32px">
        <input id=p2 name=passwd type=password style="width:300px;height:32px">
        <input id=pin2 name=pin type=password style="width:80px;height:32px">
        <input id=otp2 name=login_otp inputmode=numeric maxlength=6 style="width:120px;height:32px"></form>`);
    return;
  }
  // Two independent login forms: invoking the fill from the PIN in the second must fill the second only.
  if (q.url.startsWith('/two-forms')) {
    r.end(`<!doctype html><body style="margin:40px">
      <form id=f1><input id=u name=username style="width:300px;height:32px">
        <input id=p name=passwd type=password style="width:300px;height:32px">
        <input id=pin name=pin type=password style="width:80px;height:32px"></form>
      <form id=f2><input id=u2 name=username style="width:300px;height:32px">
        <input id=p2 name=passwd type=password style="width:300px;height:32px">
        <input id=pin2 name=pin type=password style="width:80px;height:32px"></form>`);
    return;
  }
  // A PIN-only login (no password field) stays a password; a hidden password field does not make a PIN an extra.
  if (q.url.startsWith('/pin-only')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=username style="width:300px;height:32px">
      <br><input id=pin name=pin type=password maxlength=6 style="width:80px;height:32px"></form>`);
    return;
  }
  if (q.url.startsWith('/hidden-primary-filled')) {
    r.end(`<!doctype html><body style="margin:40px"><form onsubmit="this.hidden = true; return false"><input id=u name=username style="width:300px;height:32px">
      <br><input id=pin name=pin type=password maxlength=6 style="width:80px;height:32px">
      <input id=p name=passwd type=password value="hidden-old" style="display:none">
      <input id=go type=submit value=" Enter " style="width:120px;height:32px"></form>`);
    return;
  }
  if (q.url.startsWith('/hidden-primary')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=username style="width:300px;height:32px">
      <br><input id=pin name=pin type=password maxlength=6 style="width:80px;height:32px">
      <input id=p name=passwd type=password style="display:none"></form>`);
    return;
  }
  if (q.url.startsWith('/csp')) { r.setHeader('content-security-policy', "default-src 'none'; style-src 'none'; form-action 'self'"); r.end(cspPage); return; }
  r.end(page);
}).listen(0, '127.0.0.1');
await new Promise((r) => srv.once('listening', r));
const loginUrl = `http://127.0.0.1:${srv.address().port}/login`;

const browser = await launchChromium({ ext, profile: profileIn(work) });
const { cdp, open, attach, evalIn, waitFor, extId } = browser;
const created = [];

try {
  check('extension loaded', !!extId, extId);

  const msg = (s, type, payload = {}) => evalIn(s, `chrome.runtime.sendMessage(${JSON.stringify({ type, ...payload })})`);
  // The "+" comes once the login form is gone: the background looks at the tab a few times after the submit.
  const waitPending = async (s, pred, ms = 8000) => {
    const end = Date.now() + ms;
    for (;;) {
      const r = await msg(s, 'pending');
      if (pred(r.data) || Date.now() > end) return r;
      await new Promise((res) => setTimeout(res, 200));
    }
  };

  const opts = await open(`chrome-extension://${extId}/src/options/options.html`);
  check('options page renders i18n', (await evalIn(opts, `document.querySelector('h2').textContent`)) === 'Account');

  let r = await msg(opts, 'status');
  check('initial status: not configured', r.ok && !r.data.configured);
  const iconTitle = () => evalIn(opts, `chrome.action.getTitle({})`);
  // Debug log on for the whole run; checked for secrets at the end.
  r = await msg(opts, 'setSettings', { settings: { debugLog: true } });
  check('debug log can be enabled', r.ok && r.data.debugLog === true);
  const about = await evalIn(opts, `new Promise(r => setTimeout(() => r(document.getElementById('about').textContent), 300))`);
  check('settings page shows the icon state', /^Toolbar icon: grey/.test(about), about);
  const title = await evalIn(opts, `(() => { const a = document.getElementById('home'); return JSON.stringify({ href: a.href, target: a.target, rel: a.rel, version: document.getElementById('version').textContent, manifest: chrome.runtime.getManifest() }); })()`);
  const tt = JSON.parse(title);
  check('settings title links to the project', tt.href === tt.manifest.homepage_url && /^https:\/\/github\.com\//.test(tt.href) && tt.target === '_blank' && tt.rel.includes('noopener'), title);
  check('settings title shows the version', tt.version === tt.manifest.version && /^\d+(?:\.\d+)+$/.test(tt.version), tt.version);
  check('icon: grey "not logged in" before login', (await iconTitle()) === 'VaultConnect – not logged in', await iconTitle());

  // Argon2id inside the extension (WebAssembly under the extension CSP), Bitwarden default settings
  const a2 = await evalIn(opts, `import(chrome.runtime.getURL('src/core/crypto.js')).then(async (m) => {
    const t0 = performance.now();
    const mk = await m.makeMasterKey('correct horse battery staple', 'user@example.com', { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 });
    return { hex: [...mk].map(b => b.toString(16).padStart(2, '0')).join(''), ms: Math.round(performance.now() - t0) };
  })`);
  const { argon2Sync, createHash } = await import('node:crypto');
  const a2ref = argon2Sync('argon2id', { message: Buffer.from('correct horse battery staple'), nonce: createHash('sha256').update('user@example.com').digest(), passes: 3, memory: 65536, parallelism: 4, tagLength: 32 }).toString('hex');
  check('Argon2id in Chromium matches reference (64 MiB, 3 passes, 4 threads)', a2.hex === a2ref, `${a2.ms} ms`);

  const t0 = Date.now();
  r = await retryLogin(() => msg(opts, 'login', { server, email, password }));
  check('login + sync', r.ok && r.data.ok, r.ok ? `${r.data.items} logins, ${Date.now() - t0} ms` : r.error);
  // The debug log is a ring buffer (500 entries): assert the login requests now, before the suite evicts them.
  const earlyLog = (await msg(opts, 'debugLog')).data?.entries ?? [];
  const earlyMissing = ['POST /identity/accounts/prelogin', 'POST /identity/connect/token'].filter((x) => !JSON.stringify(earlyLog).includes(x));
  check('debug log records the login requests', earlyMissing.length === 0, earlyMissing.join(', ') || `${earlyLog.length} entries`);

  r = await msg(opts, 'status');
  check('status: unlocked', r.ok && r.data.unlocked);
  check('icon: blue "unlocked" after login', /^VaultConnect – unlocked \(/.test(await iconTitle()), await iconTitle());
  r = await msg(opts, 'status');
  check('icon image applied without error (unlocked)', r.data.icon === 'unlocked' && !r.data.iconError, JSON.stringify({ icon: r.data.icon, err: r.data.iconError }));

  const stored = await evalIn(opts, `chrome.storage.local.get(null).then(JSON.stringify)`);
  check('no plaintext secrets in storage.local', !stored.includes(password) && !/"name":"Hello"/.test(stored));
  const lay = await evalIn(opts, `chrome.storage.local.get(null).then((l) => ({ enc: typeof l.tokens === 'string' && l.tokens.startsWith('2.'),
    plain: !!l.account?.tokens, jwt: /eyJ[\\w-]{10,}\\.eyJ[\\w-]{10,}\\./.test(JSON.stringify(l)) /* JWT: header.payload. (the encrypted vault is long base64 and can contain 'eyJ' by chance) */, keys: Object.keys(l).sort().join() }))`);
  check('server tokens stored encrypted (no plain token in storage.local)', lay.enc && !lay.plain && !lay.jwt, lay.keys);

  // Fill into the local login page
  const login = await open(loginUrl);
  await cdp('Target.activateTarget', { targetId: login.targetId });
  r = await msg(opts, 'list');
  const item = r.data?.items?.[0];
  check('list returns items', !!item, item ? `${item.name}` : r.error);

  r = await msg(opts, 'fill', { id: item.id });
  check('fill asks for confirmation on non-matching site', r.ok && r.data.confirm === 'insecure' || r.data?.confirm === 'mismatch', JSON.stringify(r.data ?? r.error));
  const asked = r.data;
  r = await msg(opts, 'fill', { id: item.id, confirmed: true });
  check('a bare "confirmed: true" is not a confirmation (must name tab and origin)', r.ok && !!r.data.confirm, JSON.stringify(r.data ?? r.error));
  r = await msg(opts, 'fill', { id: item.id, confirmed: { tabId: asked.tabId, origin: asked.origin } });
  check('confirmed fill', r.ok && r.data.ok, JSON.stringify(r.data ?? r.error));
  const vals = await evalIn(login, `[document.getElementById('u').value, document.getElementById('p').value.length]`);
  check('fields filled', vals[0].length > 0 && vals[1] > 0, `username="${vals[0]}", password length ${vals[1]}`);

  r = await msg(opts, 'secret', { id: item.id, field: 'username' });
  check('secret(username)', r.ok && r.data.value === vals[0]);

  // Lock / unlock
  await msg(opts, 'lock');
  r = await msg(opts, 'list');
  check('list refused when locked', !r.ok && r.error === 'Locked');
  check('icon: lock badge "locked" after lock', /^VaultConnect – locked \(/.test(await iconTitle()), await iconTitle());
  r = await msg(opts, 'status');
  check('icon image applied without error (locked)', r.data.icon === 'locked' && !r.data.iconError, JSON.stringify({ icon: r.data.icon, err: r.data.iconError }));
  r = await msg(opts, 'unlock', { password: 'wrong-password' });
  check('wrong password rejected', !r.ok, r.error);
  const t1 = Date.now();
  r = await msg(opts, 'unlock', { password });
  check('unlock', r.ok, `${Date.now() - t1} ms`);
  check('icon: back to "unlocked" after unlock', /^VaultConnect – unlocked/.test(await iconTitle()));

  // Service worker restart: state must come back from storage.session
  const { targetInfos } = await cdp('Target.getTargets');
  const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
  const stopped = await cdp('Target.closeTarget', { targetId: sw.targetId }).then((x) => x.success, () => false);
  await new Promise((res) => setTimeout(res, 1000));
  const still = (await cdp('Target.getTargets')).targetInfos.some((t) => t.targetId === sw.targetId);
  check('service worker stopped', stopped && !still);
  r = await msg(opts, 'list');
  check('state restored after worker restart', r.ok && r.data.items.length > 0, r.error ?? '');

  // Popup: icons render as SVG, and "Add login" creates an encrypted item on the server
  const popup = await open(`chrome-extension://${extId}/src/popup/popup.html`);
  await new Promise((res) => setTimeout(res, 800));
  const svgCount = await evalIn(popup, `document.querySelectorAll('#v-list header button.icon svg').length`);
  check('header icons are SVG', svgCount === 4, `${svgCount} svg icons`);
  const rowIcons = await evalIn(popup, `document.querySelectorAll('#items li[data-id] .acts svg').length`);
  check('row action icons are SVG', rowIcons >= 3, `${rowIcons}`);
  const stamp = Date.now();
  const nameA = `VaultConnect e2e A ${stamp}`;
  await evalIn(popup, `(async () => {
    document.getElementById('add').click();
    await new Promise(r => setTimeout(r, 400));
    document.getElementById('f-name').value = ${JSON.stringify(nameA)};
    document.getElementById('f-user').value = 'e2e-user';
    document.getElementById('f-gen').click();
    document.querySelector('#f-uris .uri input').value = '127.0.0.1';
    document.getElementById('f-save').click();
    await new Promise(r => setTimeout(r, 2500));
  })()`);
  const statusText = await evalIn(popup, `document.getElementById('status').textContent + ' ' + document.getElementById('f-err').textContent`);
  check('add login (personal) saved via popup', /Saved/.test(statusText), statusText.trim());
  r = await msg(opts, 'list');
  const a = r.data?.items?.find((i) => i.name === nameA);
  if (a) created.push(a.id);
  check('new login in list, personal, matches its site', !!a && a.host === '127.0.0.1' && !a.organizationId);
  r = await msg(opts, 'secret', { id: a?.id, field: 'password' });
  const pwA = r.data?.value;
  check('new login password decrypts (generated, 20 chars)', r.ok && pwA.length === 20, `${pwA?.length}`);

  // Edit: change password and add a second website; history and other fields must survive
  r = await msg(opts, 'item', { id: a.id });
  const det = r.data;
  r = await msg(opts, 'save', { id: a.id, item: { ...det, password: 'changed-pw-1', uris: [...det.uris, { uri: 'example.org', match: null }] } });
  check('edit saved', r.ok, r.error ?? '');
  r = await msg(opts, 'item', { id: a.id });
  check('edit applied (password, 2 websites)', r.ok && r.data.password === 'changed-pw-1' && r.data.uris.length === 2 && r.data.uris[1].uri === 'https://example.org',
    JSON.stringify(r.data?.uris));
  const hist = await evalIn(opts, `chrome.storage.local.get('vault').then(v => (v.vault.ciphers.find(c => c.id === ${JSON.stringify(a.id)}).passwordHistory ?? []).length)`);
  check('old password moved to password history', hist === 1, `${hist} entries`);

  // Organisation support
  r = await msg(opts, 'structure');
  const org = r.data?.orgs?.find((o) => o.name === 'Test Family');
  const col = org?.collections?.find((c) => !c.readOnly);
  check('organisation + writable collection visible', !!org && !!col, org ? `${org.name} / ${col?.name}` : 'no org');
  if (org && col) {
    const nameB = `VaultConnect e2e B ${stamp}`;
    r = await msg(opts, 'save', { item: { name: nameB, username: 'org-user', password: 'org-pw', uris: [{ uri: 'org.example' }], organizationId: org.id, collectionIds: [col.id] } });
    check('create login in organisation', r.ok, r.error ?? '');
    if (r.ok) created.push(r.data.id);
    r = await msg(opts, 'list');
    const b = r.data.items.find((i) => i.name === nameB);
    check('org login listed with org name and collection', b?.organizationId === org.id && b.orgName === org.name && b.collectionIds.includes(col.id));
    r = await msg(opts, 'secret', { id: b?.id, field: 'password' });
    check('org login decrypts', r.data?.value === 'org-pw');
    // The edit form shows where the item is in one line (no folder / owner / collection fields), no sideways scroll;
    // saving from the form keeps owner and collections.
    await evalIn(popup, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 900));
    const form = await evalIn(popup, `(async () => {
      const li = [...document.querySelectorAll('#items li[data-id]')].find((x) => x.dataset.id === ${JSON.stringify(b?.id)});
      li.querySelector('.a-edit').click();
      await new Promise((r) => setTimeout(r, 500));
      const body = document.querySelector('#v-item .body');
      const res = { where: document.getElementById('f-where').textContent, fields: ['f-folder', 'f-owner', 'f-cols'].filter((id) => document.getElementById(id)),
        organize: !document.getElementById('f-organize').hidden, sideways: body.scrollWidth > body.clientWidth };
      document.getElementById('f-notes').value = 'edited in the popup';
      document.getElementById('f-save').click();
      await new Promise((r) => setTimeout(r, 2500));
      return res;
    })()`);
    check('edit form: one line "collection · organisation", no placement fields, "Organize…" link', form.where === `${col.name} · ${org.name}` && !form.fields.length && form.organize && !form.sideways, JSON.stringify(form));
    r = await msg(opts, 'list');
    const b2 = r.data.items.find((i) => i.id === b?.id);
    check('saving from the popup keeps owner and collections', b2?.organizationId === org.id && b2.collectionIds.join() === col.id);
    r = await msg(opts, 'save', { item: { name: 'x', organizationId: org.id, collectionIds: [] } });
    check('org login without collection rejected', !r.ok, r.error);

    // Editing keeps the owner: an organisation in the request does not move the item
    r = await msg(opts, 'item', { id: a.id });
    r = await msg(opts, 'save', { id: a.id, item: { ...r.data, organizationId: org.id, collectionIds: [col.id] } });
    check('edit keeps a personal login personal', r.ok && !(await msg(opts, 'item', { id: a.id })).data?.organizationId, r.error ?? '');
    // Move personal item A into the organisation (Organize tab)
    r = await msg(opts, 'toCollection', { ids: [a.id], collectionId: col.id });
    check('move personal login into organisation', r.ok && r.data.moved === 1, r.error ?? '');
    r = await msg(opts, 'item', { id: a.id });
    check('moved login decrypts with org key, history kept', r.data?.organizationId === org.id && r.data.password === 'changed-pw-1' && r.data.uris.length === 2);

    // Default owner for new logins from settings
    await msg(opts, 'setSettings', { settings: { newItemOrg: org.id, newItemCollections: [col.id] } });
    r = await msg(opts, 'addDefaults');
    check('settings: new logins default to organisation', r.data?.organizationId === org.id && r.data.collectionIds[0] === col.id);
    await msg(opts, 'setSettings', { settings: { newItemOrg: null } });
  }

  // Live sync: another device creates an item; VaultConnect must pick it up without a manual sync
  r = await msg(opts, 'status');
  check('live sync connected', r.data?.connection === 'connected', r.data?.connection);
  const other = await otherDevice();
  const nameC = `VaultConnect e2e live ${stamp}`;
  const cId = (await other.api.createCipher(await encryptNewLogin({ name: nameC, uris: [] }, other.userKey, { userId: other.userId }))).id;
  created.push(cId);
  let seen = false;
  for (let i = 0; i < 20 && !seen; i++) {
    await new Promise((res) => setTimeout(res, 250));
    seen = (await msg(opts, 'list')).data.items.some((x) => x.id === cId);
  }
  check('live sync: item from other device appears', seen);
  await other.api.deleteCipherPermanently(cId);
  let gone = false;
  for (let i = 0; i < 20 && !gone; i++) {
    await new Promise((res) => setTimeout(res, 250));
    gone = !(await msg(opts, 'list')).data.items.some((x) => x.id === cId);
  }
  check('live sync: deletion on other device appears', gone);

  // Delete (trash)
  r = await msg(opts, 'remove', { id: a.id });
  r = await msg(opts, 'list');
  check('delete moves login to trash', !r.data.items.some((i) => i.id === a.id));

  // Popup keyboard behaviour: no preselection without a site match; arrows; type anywhere to search
  {
    await evalIn(popup, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 900));
    await cdp('Target.activateTarget', { targetId: popup.targetId });
    const selCount = () => evalIn(popup, `document.querySelectorAll('#items li.sel').length`);
    const selName = () => evalIn(popup, `document.querySelector('#items li.sel .name')?.textContent ?? null`);
    check('popup: nothing preselected when no login matches the page', (await selCount()) === 0, `${await selCount()} selected`);
    const key = async (k, code, text) => {
      await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: k, code, windowsVirtualKeyCode: code === 'ArrowDown' ? 40 : k.toUpperCase().charCodeAt(0), text }, popup.sessionId);
      await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: k, code }, popup.sessionId);
    };
    await key('ArrowDown', 'ArrowDown');
    const firstName = await evalIn(popup, `document.querySelector('#items li[data-id] .name').textContent`);
    check('popup: arrow down selects the first entry', (await selName()) === firstName, await selName());
    await evalIn(popup, `document.activeElement.blur(); document.body.focus()`);
    for (const ch of 'hel') await key(ch, `Key${ch.toUpperCase()}`, ch);
    await new Promise((res) => setTimeout(res, 150));
    const q = await evalIn(popup, `[document.getElementById('q').value, document.activeElement?.id]`);
    check('popup: typing outside the search box goes into it', q[0] === 'hel' && q[1] === 'q', JSON.stringify(q));
    check('popup: with a search term the first hit is selected', (await selCount()) === 1 && /^Hello/.test(await selName()), await selName());

    // Alt+Shift+K: the shortcut stores an intent and opens the popup, which opens "Add login"
    await evalIn(opts, `chrome.storage.session.set({ popupIntent: { intent: 'add', at: Date.now(), pageUrl: 'https://www.example.org/login?x=1' } })`);
    await evalIn(popup, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 1200));
    const addView = await evalIn(popup, `[!document.getElementById('v-item').hidden, document.getElementById('item-title').textContent, document.getElementById('f-name').value, document.querySelector('#f-uris .uri input').value]`);
    check('Alt+Shift+K intent opens "Add login" prefilled from the page', addView[0] && addView[1] === 'Add login' && addView[2] === 'example.org' && addView[3] === 'https://www.example.org', JSON.stringify(addView));
    const left = await evalIn(opts, `chrome.storage.session.get('popupIntent').then(x => !!x.popupIntent)`);
    check('intent is used once', left === false);
    await evalIn(popup, `document.getElementById('item-back').click()`);
    await new Promise((res) => setTimeout(res, 500));
    await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'n', code: 'KeyN', modifiers: 1, windowsVirtualKeyCode: 78 }, popup.sessionId);
    await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: 'n', code: 'KeyN', modifiers: 1 }, popup.sessionId);
    await new Promise((res) => setTimeout(res, 500));
    const altN = await evalIn(popup, `[!document.getElementById('v-item').hidden, document.getElementById('item-title').textContent]`);
    check('Alt+N in the popup opens "Add login"', altN[0] && altN[1] === 'Add login', JSON.stringify(altN));
    await evalIn(popup, `document.getElementById('item-back').click()`);
  }

  // Popup: lock, then unlock through the popup UI (as a user does)
  await msg(opts, 'lock');
  await evalIn(popup, 'location.reload()').catch(() => {});
  await new Promise((res) => setTimeout(res, 900));
  await evalIn(popup, `(async () => {
    document.getElementById('unlock-pw').value = ${JSON.stringify(password)};
    document.getElementById('unlock-btn').click();
    await new Promise(r => setTimeout(r, 2500));
  })()`);
  const unlockUi = await evalIn(popup, `({ err: document.getElementById('unlock-err').textContent, listShown: !document.getElementById('v-list').hidden, rows: document.querySelectorAll('#items li[data-id]').length })`);
  check('popup UI unlock shows the list', !unlockUi.err && unlockUi.listShown && unlockUi.rows > 0, JSON.stringify(unlockUi));

  // Popup renders the list, with filter
  await evalIn(popup, 'location.reload()').catch(() => {});
  await new Promise((res) => setTimeout(res, 900));
  const rows = await evalIn(popup, `[...document.querySelectorAll('#items li[data-id] .name')].map(e => e.textContent)`);
  check('popup lists items', rows.length > 0, JSON.stringify(rows));
  const filterOpts = await evalIn(popup, `[...document.querySelectorAll('#filter option')].map(o => o.textContent.trim())`);
  check('popup filter has vault structure', filterOpts.includes('My vault') && (!org || filterOpts.some((x) => x.includes(org.name))), JSON.stringify(filterOpts));
  if (process.env.VAULTCONNECT_SCREENSHOT) {
    // The popup is a fixed 400×560 frame; screenshot each view at that size.
    await cdp('Emulation.setDeviceMetricsOverride', { width: 400, height: 560, deviceScaleFactor: 2, mobile: false }, popup.sessionId);
    const shot = async (file) => writeFile(join(process.env.VAULTCONNECT_SCREENSHOT, file), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' }, popup.sessionId)).data, 'base64'));
    await evalIn(popup, `document.querySelector('#items li[data-id]')?.classList.add('sel')`);
    await shot('popup-list.png');
    await evalIn(popup, `document.querySelector('#items li[data-id] .a-edit').click(); new Promise(r => setTimeout(r, 500))`);
    await shot('popup-edit.png');
    await msg(opts, 'lock');
    await evalIn(popup, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 800));
    await shot('popup-locked.png');
    await msg(opts, 'unlock', { password });
  }
  // Unsaved edits survive the popup closing (it closes whenever it loses focus): reopened, it continues the edit;
  // Cancel drops the draft, and so does a lock (the draft holds the password).
  {
    const popupUrl = `chrome-extension://${extId}/src/popup/popup.html`;
    const edit = await open(popupUrl);
    await waitFor(edit, `!!document.querySelector('#items li[data-id] .a-edit')`);
    await evalIn(edit, `document.querySelector('#items li[data-id] .a-edit').click()`);
    await waitFor(edit, `!document.getElementById('v-item').hidden`);
    const editedId = await evalIn(edit, `document.querySelector('#items li[data-id]')?.dataset.id ?? ''`);
    await evalIn(edit, `(() => { const u = document.getElementById('f-user'); u.value = 'draft-user'; u.dispatchEvent(new Event('input', { bubbles: true }));
      const n = document.getElementById('f-notes'); n.value = 'draft note'; n.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await new Promise((res) => setTimeout(res, 600));
    await cdp('Target.closeTarget', { targetId: edit.targetId });
    let again = await open(popupUrl);
    const restored = await waitFor(again, `!document.getElementById('v-item').hidden && document.getElementById('f-user').value === 'draft-user' && document.getElementById('f-notes').value === 'draft note'`, 5000);
    check('popup: unsaved edit restored after the popup closed', !!restored, await evalIn(again, `document.getElementById('status').textContent`));
    r = await msg(opts, 'item', { id: editedId });
    check('popup: the draft was not saved by itself', r.ok && r.data.username !== 'draft-user', JSON.stringify(r.data?.username));
    await evalIn(again, `document.getElementById('f-cancel').click()`);
    await new Promise((res) => setTimeout(res, 300));
    await cdp('Target.closeTarget', { targetId: again.targetId });
    again = await open(popupUrl);
    await waitFor(again, `!!document.querySelector('#items li[data-id]')`);
    check('popup: after Cancel the list opens, no draft', await evalIn(again, `document.getElementById('v-item').hidden`));
    await evalIn(again, `document.querySelector('#items li[data-id] .a-edit').click()`);
    await waitFor(again, `!document.getElementById('v-item').hidden`);
    await evalIn(again, `(() => { const u = document.getElementById('f-user'); u.value = 'draft-2'; u.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await new Promise((res) => setTimeout(res, 600));
    await cdp('Target.closeTarget', { targetId: again.targetId });
    check('popup: a draft is kept in memory', !!(await msg(opts, 'editDraftGet')).data);
    await msg(opts, 'lock');
    await msg(opts, 'unlock', { password });
    check('popup: a lock drops the draft', (await msg(opts, 'editDraftGet')).data === null);
  }

  const frame = await evalIn(popup, `(() => { const r = document.body.getBoundingClientRect(); return [r.width, r.height]; })()`);
  check('popup frame is fixed at 400x560', frame[0] === 400 && frame[1] === 560, JSON.stringify(frame));

  // ---------- On-page key and save prompt ----------
  r = await msg(opts, 'save', { item: { name: 'Key test', username: 'key-user', password: 'key-pw', totp: 'JBSWY3DPEHPK3PXP', uris: [{ uri: '127.0.0.1' }], favorite: true } }); // favourite: first in the on-page list, whatever else the account holds
  if (r.ok) created.push(r.data.id);
  const keyItemId = r.data?.id;
  // The site's extra secret field lives in a hidden custom field named after the input ("pin").
  const ore = await otherDevice();
  const efileId = (await ore.api.createCipher({
    type: 1, encryptedFor: ore.userId,
    name: await encrypt('Site e-file', ore.userKey), favorite: true,
    login: { username: await encrypt('efile-user', ore.userKey), password: await encrypt('efile-pw', ore.userKey), uris: [{ uri: await encrypt('127.0.0.1', ore.userKey), match: null }] },
    fields: [{ type: 1, name: await encrypt('pin', ore.userKey), value: await encrypt('907413', ore.userKey) },
      { type: 1, name: await encrypt('Recovery code', ore.userKey), value: await encrypt('RC-5521-0098', ore.userKey) }],
  })).id;
  created.push(efileId);
  await msg(opts, 'sync');
  r = await msg(opts, 'setSettings', { settings: { keyInFields: true, savePrompt: true } });
  check('on-page features enabled (script registered)', r.ok && r.data.onPageActive === true, JSON.stringify(r.data ?? r.error));

  const cspUrl = loginUrl.replace('/login', '/csp');
  const pg = await open(cspUrl);
  await cdp('Target.activateTarget', { targetId: pg.targetId });
  await new Promise((res) => setTimeout(res, 600));
  const clickOn = async (s, x, y) => {
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) {
      await cdp('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, s.sessionId);
    }
  };
  const mouse = (x, y) => clickOn(pg, x, y);
  // Username field focused: nothing until focus; key appears inside the field
  const rectOf = (id) => evalIn(pg, `(() => { const r = document.getElementById('${id}').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
  const noUiBefore = await evalIn(pg, `!document.querySelector('vaultconnect-ui')`);
  check('on-page: nothing added before a field is focused', noUiBefore);
  const pr = await rectOf('p');
  const injected = await evalIn(pg, `new Promise(r => setTimeout(() => r(!!document.querySelector('vaultconnect-ui') || 'script-not-checked'), 10))`);
  void injected;
  await mouse(pr.left + 20, pr.top + pr.h / 2); // trusted click into the password field
  const kx = pr.right - 17, ky = pr.top + pr.h / 2;
  let hit = null;
  for (let i = 0; i < 30 && hit !== 'VAULTCONNECT-UI'; i++) {
    await new Promise((res) => setTimeout(res, 100));
    hit = await evalIn(pg, `document.elementFromPoint(${kx}, ${ky})?.tagName`);
  }
  console.log('  (key appeared after focus within', hit === 'VAULTCONNECT-UI' ? 'the wait' : 'NO', ')', await evalIn(pg, `document.activeElement?.id`));
  check('on-page: key shown inside the field (strict CSP page)', hit === 'VAULTCONNECT-UI', hit);
  await mouse(kx, ky);
  await new Promise((res) => setTimeout(res, 700));
  const menuHit = await evalIn(pg, `document.elementFromPoint(${pr.left + 60}, ${pr.bottom + 6 + 6 + 16})?.tagName`);
  check('on-page: list opens below the field', menuHit === 'VAULTCONNECT-UI', menuHit);
  if (process.env.VAULTCONNECT_SCREENSHOT) {
    await cdp('Emulation.setDeviceMetricsOverride', { width: 480, height: 300, deviceScaleFactor: 2, mobile: false }, pg.sessionId);
    await new Promise((res) => setTimeout(res, 300));
    await writeFile(join(process.env.VAULTCONNECT_SCREENSHOT, 'onpage-menu.png'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' }, pg.sessionId)).data, 'base64'));
    await cdp('Emulation.clearDeviceMetricsOverride', {}, pg.sessionId);
    await new Promise((res) => setTimeout(res, 300));
  }
  await mouse(pr.left + 60, pr.bottom + 6 + 6 + 16);
  await new Promise((res) => setTimeout(res, 900));
  const filled = await evalIn(pg, `[document.getElementById('u').value, document.getElementById('p').value]`);
  check('on-page: picking the login fills username and password', filled[0] === 'key-user' && filled[1] === 'key-pw', JSON.stringify(filled[0]));
  const focusStill = await evalIn(pg, `document.activeElement?.id`);
  check('on-page: focus stays in the page field', focusStill === 'p' || focusStill === 'u', focusStill);

  // ---------- Clickjacking and hidden-field protection ----------
  async function tryKeyFill(path, waitAfterOpen) {
    const t = await open(loginUrl.replace('/login', path));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    const mark = browser.events.length; // console messages of this page are collected from here on
    await cdp('Runtime.enable', {}, t.sessionId);
    await new Promise((res) => setTimeout(res, 500));
    const click = async (x, y) => { for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, t.sessionId); };
    const r = await evalIn(t, `(() => { const r = document.getElementById('p').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
    await click(r.left + 20, r.top + r.h / 2);
    await new Promise((res) => setTimeout(res, 600));
    await click(r.right - 17, r.top + r.h / 2); // key
    await new Promise((res) => setTimeout(res, waitAfterOpen));
    await click(r.left + 60, r.bottom + 6 + 6 + 16); // first entry
    await new Promise((res) => setTimeout(res, 700));
    const v = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
    const reasons = browser.events.slice(mark)
      .filter((m) => m.sessionId === t.sessionId && m.method === 'Runtime.consoleAPICalled')
      .map((m) => m.params.args.map((a) => a.value).join(' '));
    if (reasons.length) console.log(`  ${path}: ${reasons.filter((x) => x.includes('VaultConnect')).join(' | ')}`);
    await cdp('Target.closeTarget', { targetId: t.targetId });
    return v;
  }
  let v = await tryKeyFill('/jack-opacity', 700);
  check('clickjacking: nearly transparent page gets nothing', v[0] === '' && v[1] === '', JSON.stringify(v));
  v = await tryKeyFill('/jack-overlay', 700);
  check('clickjacking: decoy layer over the list gets nothing', v[0] === '' && v[1] === '', JSON.stringify(v));
  v = await tryKeyFill('/csp', 120);
  check('clickjacking: click right after the list appears is ignored', v[0] === '' && v[1] === '', JSON.stringify(v));
  v = await tryKeyFill('/csp', 700);
  check('normal key fill still works', v[0] === 'key-user' && v[1] === 'key-pw', JSON.stringify(v[0]));

  // Keyboard: real keys work; keys faked by the page do nothing.
  async function keyboardFill(path, keys) {
    const t = await open(loginUrl.replace('/login', path));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    const r = await evalIn(t, `(() => { const r = document.getElementById('p').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: r.left + 20, y: r.top + r.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    await new Promise((res) => setTimeout(res, 600));
    const vk = { ArrowDown: 40, Enter: 13 };
    for (const [key, alt, waitBefore] of keys) {
      await new Promise((res) => setTimeout(res, waitBefore));
      await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0, ...(key === 'Enter' ? { text: '\r' } : {}) }, t.sessionId);
      await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0 }, t.sessionId);
    }
    await new Promise((res) => setTimeout(res, 700));
    const v = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
    await cdp('Target.closeTarget', { targetId: t.targetId });
    return v;
  }
  v = await keyboardFill('/csp', [['ArrowDown', true, 0], ['ArrowDown', false, 700], ['Enter', false, 200]]);
  check('keyboard: Alt+Down, Down, Enter fills', v[0] === 'key-user' && v[1] === 'key-pw', JSON.stringify(v[0]));
  v = await keyboardFill('/jack-keys', [['Enter', false, 1500]]);
  check('keyboard: list opened and entry chosen by the page, user presses Enter: nothing filled', v[0] === '' && v[1] === '', JSON.stringify(v));
  v = await keyboardFill('/jack-transform', [['ArrowDown', true, 0], ['ArrowDown', false, 700], ['Enter', false, 200]]);
  check('keyboard: list moved out of view by the page: nothing filled', v[0] === '' && v[1] === '', JSON.stringify(v));

  // Extra secret field (court e-filing PIN): filled from the hidden custom field by name, never taken for the
  // password, and never the target of "Generate strong password".
  {
    const t = await open(loginUrl.replace('/login', '/efile'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    const vals = () => evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value, document.getElementById('pin').value]`);
    let ev = await vals();
    check('extra field: page starts empty', ev.join('|') === '||', JSON.stringify(ev));

    // A login without a custom field for the PIN still fills username and password, and does not fail.
    r = await msg(opts, 'fill', { id: keyItemId });
    ev = await vals();
    check('extra field: no matching custom field, the PIN stays empty', r.ok && ev[0] === 'key-user' && ev[1] === 'key-pw' && ev[2] === '', JSON.stringify({ r: r.data ?? r.error, ev }));

    r = await msg(opts, 'fill', { id: efileId });
    ev = await vals();
    check('extra field: username, password and PIN filled from the matching custom field', r.ok && ev[0] === 'efile-user' && ev[1] === 'efile-pw' && ev[2] === '907413', JSON.stringify({ r: r.data ?? r.error, ev }));

    // Switching to a login without a custom PIN clears the PIN VaultConnect filled, but not one the user typed.
    r = await msg(opts, 'fill', { id: keyItemId });
    ev = await vals();
    check('extra field: switching logins clears the PIN this extension filled', r.ok && ev[0] === 'key-user' && ev[2] === '', JSON.stringify(ev));
    r = await msg(opts, 'fill', { id: efileId });
    await evalIn(t, `(document.getElementById('pin').value = '7777', true)`);
    r = await msg(opts, 'fill', { id: keyItemId });
    ev = await vals();
    check('extra field: a PIN the user typed is not cleared', r.ok && ev[2] === '7777', JSON.stringify(ev));

    // Dynamic forms hide the password between steps: cleanup still follows the authentication scope.
    r = await msg(opts, 'fill', { id: efileId });
    await evalIn(t, `(document.getElementById('p').style.display = 'none', document.getElementById('pin').focus(), true)`);
    r = await msg(opts, 'fill', { id: keyItemId });
    ev = await vals();
    check('extra field: the stale PIN is cleared even when the password field is hidden', r.ok && ev[2] === '', JSON.stringify(ev));
    await evalIn(t, `(document.getElementById('p').style.display = '', true)`);

    // The PIN is a login field, not a "new password": the menu on it offers the login, not a generated password.
    await evalIn(t, `(document.getElementById('u').value = '', document.getElementById('p').value = '', document.getElementById('pin').value = '', true)`);
    const rp = await evalIn(t, `(() => { const r = document.getElementById('pin').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: rp.left + 10, y: rp.top + rp.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    await new Promise((res) => setTimeout(res, 600));
    const vk = { ArrowDown: 40, Enter: 13 };
    for (const [key, alt, waitBefore] of [['ArrowDown', true, 0], ['ArrowDown', false, 700], ['ArrowDown', false, 200], ['Enter', false, 200]]) {
      await new Promise((res) => setTimeout(res, waitBefore));
      await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0, ...(key === 'Enter' ? { text: '\r' } : {}) }, t.sessionId);
      await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0 }, t.sessionId);
    }
    await new Promise((res) => setTimeout(res, 800));
    ev = await vals();
    check('extra field: the key menu on the PIN fills the login instead of a generated password', ev[0] === 'efile-user' && ev[1] === 'efile-pw' && ev[2] === '907413', JSON.stringify(ev));

    // Save prompt: the PIN typed on the page is not the password VaultConnect offers to store.
    await evalIn(t, `(document.getElementById('p').value = 'efile-pw-2', document.getElementById('pin').value = '9999', true)`);
    const gb = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: gb.left + 20, y: gb.top + gb.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    r = await waitPending(opts, (d) => d?.kind === 'update');
    check('extra field: save prompt offers the changed password', r.data?.kind === 'update' && r.data.id === efileId, JSON.stringify(r.data ?? r.error));
    const d = await msg(opts, 'pendingDraft', { token: r.data?.token });
    check('extra field: the draft password is the password field, not the PIN', d.data?.password === 'efile-pw-2', JSON.stringify(d.data ?? d.error));
    await msg(opts, 'pendingDismiss', { token: r.data?.token });
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A PIN field labelled like another custom field ("Recovery code" in placeholder and aria-label): not filled.
  {
    const t = await open(loginUrl.replace('/login', '/efile-label'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    r = await msg(opts, 'fill', { id: efileId });
    const ev = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value, document.getElementById('pc').value]`);
    check('extra field: placeholder / aria-label never select a custom field', r.ok && ev[0] === 'efile-user' && ev[1] === 'efile-pw' && ev[2] === '',
      JSON.stringify({ r: r.data ?? r.error, ev }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // Dynamic form with the password hidden: the PIN this extension filled is not offered for saving.
  {
    const t = await open(loginUrl.replace('/login', '/efile'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    r = await msg(opts, 'fill', { id: efileId });
    await evalIn(t, `(document.getElementById('p').style.display = 'none', document.getElementById('pin').value = '1234', true)`);
    const gb = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: gb.left + 20, y: gb.top + gb.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    await new Promise((res) => setTimeout(res, 1200));
    r = await msg(opts, 'pending');
    check('dynamic form: a filled PIN is not offered as the saved password', r.ok && r.data === null, JSON.stringify(r.data ?? r.error));
    if (r.data?.token) await msg(opts, 'pendingDismiss', { token: r.data.token });
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // Recognized but not autofilled PIN, typed by hand, with the password hidden: not offered for saving.
  {
    const t = await open(loginUrl.replace('/login', '/efile'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    r = await msg(opts, 'fill', { id: keyItemId }); // no custom field for this PIN
    const pinEmpty = await evalIn(t, `document.getElementById('pin').value`);
    await evalIn(t, `(document.getElementById('p').style.display = 'none', document.getElementById('pin').value = '1234', true)`);
    const gb = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: gb.left + 20, y: gb.top + gb.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    await new Promise((res) => setTimeout(res, 1200));
    r = await msg(opts, 'pending');
    check('dynamic form: a manually typed PIN is not offered as the saved password', pinEmpty === '' && r.ok && r.data === null, JSON.stringify({ pinEmpty, pending: r.data ?? r.error }));
    if (r.data?.token) await msg(opts, 'pendingDismiss', { token: r.data.token });
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // Invoked from the PIN in the second of two forms: that form is filled, not the first one.
  {
    const t = await open(loginUrl.replace('/login', '/two-forms'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    await evalIn(t, `document.getElementById('pin2').focus()`);
    r = await msg(opts, 'fill', { id: efileId });
    const got = await evalIn(t, `[...['u','p','pin','u2','p2','pin2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: filling from the second PIN fills the second form only', r.ok && got.join('|') === '|||efile-user|efile-pw|907413', JSON.stringify({ r: r.data ?? r.error, got }));
    await evalIn(t, `(document.getElementById('u2').focus(), document.getElementById('u2').value = '', document.getElementById('p2').value = '', document.getElementById('pin2').value = '', true)`);
    r = await msg(opts, 'fill', { id: efileId });
    const userGot = await evalIn(t, `[...['u','p','pin','u2','p2','pin2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: a focused username selects its form too', r.ok && userGot.join('|') === '|||efile-user|efile-pw|907413', JSON.stringify({ r: r.data ?? r.error, userGot }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A code field in a password-less form keeps the username in that form.
  {
    const t = await open(loginUrl.replace('/login', '/otp-second'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    await evalIn(t, `document.getElementById('otp2').focus()`);
    r = await msg(opts, 'fill', { id: keyItemId });
    const got = await evalIn(t, `[...['u','p','u2','otp2'].map((id) => document.getElementById(id).value)]`);
    check('OTP-only form: username and code stay in the focused form', r.ok && got[0] === '' && got[2] === 'key-user' && /^\d{6}$/.test(got[3]), JSON.stringify({ r: r.data ?? r.error, got }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A one-time code goes into the form the fill was invoked from, not the first code field on the page.
  {
    const t = await open(loginUrl.replace('/login', '/two-forms-otp'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    await evalIn(t, `document.getElementById('pin2').focus()`);
    r = await msg(opts, 'fill', { id: keyItemId });
    const got = await evalIn(t, `[...['u','p','pin','otp1','u2','p2','pin2','otp2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: the one-time code goes to the selected form', r.ok && got[3] === '' && /^\d{6}$/.test(got[7]) && got[4] === 'key-user' && got[5] === 'key-pw', JSON.stringify({ r: r.data ?? r.error, got }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // No focus, two code-only forms: one form gets the digits, the other stays empty.
  {
    const t = await open(loginUrl.replace('/login', '/otp-two-forms-boxes'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    const code = async () => (await msg(opts, 'secret', { id: keyItemId, field: 'totp' })).data?.value;
    const before = await code();
    r = await msg(opts, 'fill', { id: keyItemId });
    const got = await evalIn(t, `[1,2,3,4,5,6].map((i) => [document.getElementById('a'+i).value, document.getElementById('b'+i).value])`);
    const after = await code();
    const joined = got.map(([a]) => a).join('');
    check('no focus: split code boxes stay in one form', r.ok && got.every(([a, b]) => /^\d$/.test(a) && b === '') && [before, after].includes(joined), JSON.stringify({ got, before, after }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A PIN next to a hidden password field: the key menu still offers the login, never a generated password.
  {
    const t = await open(loginUrl.replace('/login', '/hidden-primary'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    await evalIn(t, `document.getElementById('pin').focus()`);
    await new Promise((res) => setTimeout(res, 600));
    const vk = { ArrowDown: 40, Enter: 13 };
    for (const [key, alt, waitBefore] of [['ArrowDown', true, 0], ['ArrowDown', false, 700], ['Enter', false, 200]]) {
      await new Promise((res) => setTimeout(res, waitBefore));
      await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0, ...(key === 'Enter' ? { text: '\r' } : {}) }, t.sessionId);
      await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: vk[key], modifiers: alt ? 1 : 0 }, t.sessionId);
    }
    await new Promise((res) => setTimeout(res, 700));
    const got = await evalIn(t, `[document.getElementById('u').value, document.getElementById('pin').value]`);
    check('hidden password: the PIN menu fills the login, no generated password', got[0] === 'key-user' && got[1] === 'key-pw', JSON.stringify(got));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // PIN-only login with a populated hidden password: the save prompt captures the visible PIN, not the hidden field.
  {
    const t = await open(loginUrl.replace('/login', '/hidden-primary-filled'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    await evalIn(t, `(document.getElementById('u').value = 'hidden-view', document.getElementById('pin').value = 'p1n2', true)`);
    const gb = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x: gb.left + 20, y: gb.top + gb.h / 2, button: 'left', clickCount: 1 }, t.sessionId);
    r = await waitPending(opts, (d) => d?.kind === 'add');
    check('hidden password: save prompt offered for the typed PIN login', r.data?.kind === 'add' && r.data.username === 'hidden-view', JSON.stringify(r.data ?? r.error));
    const d = await msg(opts, 'pendingDraft', { token: r.data?.token });
    check('hidden password: the draft password is the visible PIN, not the hidden field', d.data?.password === 'p1n2', JSON.stringify(d.data ?? d.error));
    await msg(opts, 'pendingDismiss', { token: r.data?.token });
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // On-page key on an item that asks for the master password again: nothing is filled in the page; VaultConnect's
  // popup opens, asks, and then fills the page the key was used on.
  {
    const o = await otherDevice();
    const rq = await encryptNewLogin({ name: 'A re-prompt', username: 'rp-user', password: 'rp-pw', uris: [{ uri: '127.0.0.1' }], favorite: true }, o.userKey, { userId: o.userId });
    const rp = await o.api.createCipher({ ...rq, reprompt: 1 });
    await msg(opts, 'sync');
    const before = new Set((await cdp('Target.getTargets')).targetInfos.map((x) => x.targetId));
    const t = await open(loginUrl.replace('/login', '/csp'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 500));
    const click = async (x, y) => { for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, t.sessionId); };
    const rc = await evalIn(t, `(() => { const r = document.getElementById('p').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
    await click(rc.left + 20, rc.top + rc.h / 2);
    await new Promise((res) => setTimeout(res, 600));
    await click(rc.right - 17, rc.top + rc.h / 2);
    await new Promise((res) => setTimeout(res, 700));
    await click(rc.left + 60, rc.bottom + 6 + 6 + 16); // first entry: the re-prompt item (favourite, sorted first)
    await new Promise((res) => setTimeout(res, 1200));
    let v2 = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
    check('on-page key, re-prompt item: nothing filled without confirmation', v2[0] === '' && v2[1] === '', JSON.stringify(v2));
    let pop = null;
    for (let i = 0; i < 20 && !pop; i++) {
      pop = (await cdp('Target.getTargets')).targetInfos.find((x) => !before.has(x.targetId) && x.url.includes('/src/popup/popup.html'));
      if (!pop) await new Promise((res) => setTimeout(res, 250));
    }
    check('on-page key, re-prompt item: VaultConnect opens and asks', !!pop, pop?.url.replace(/^chrome-extension:\/\/[^/]+/, ''));
    if (pop) {
      const ps = await attach(pop.targetId);
      const asked = await waitFor(ps, `document.querySelector('dialog.reprompt')?.open === true`, 8000);
      check('on-page key, re-prompt item: confirmation dialog shown', !!asked);
      await evalIn(ps, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`).catch(() => {});
      await new Promise((res) => setTimeout(res, 1500));
      v2 = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
      check('on-page key, re-prompt item: confirmed, then the page is filled', v2[0] === 'rp-user' && v2[1] === 'rp-pw', JSON.stringify(v2));
      await cdp('Target.closeTarget', { targetId: pop.targetId }).catch(() => {});
    }
    await cdp('Target.closeTarget', { targetId: t.targetId });
    await o.api.deleteCipherPermanently(rp.id).catch(() => {});
    await msg(opts, 'sync');
  }

  {
    const t = await open(loginUrl.replace('/login', '/hidden-field'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 400));
    r = await msg(opts, 'fill', { id: keyItemId });
    const hv = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value, document.getElementById('p2').value]`);
    check('hidden/off-screen password fields are never filled', hv[1] === '' && hv[2] === '', JSON.stringify({ r: r.data ?? r.error, filled: hv.map((x) => !!x) }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // Field classification: the username never goes into a one-time code field, even when that one is focused;
  // an email-only step gets the username, a name field next to it does not.
  const code = /^\d{6}$/;
  for (const [path, focus, ids, want] of [
    ['/otp-step', 'c', ['u', 'c'], ['key-user', code]],
    ['/email-step', 'n', ['n', 'e'], ['', 'key-user']],
    ['/otp-boxes', 'b1', ['b1', 'b2', 'b3', 'b4', 'b5', 'b6'], [/^\d$/, /^\d$/, /^\d$/, /^\d$/, /^\d$/, /^\d$/]],
    // The hidden password field stays empty: invisible fields are never filled.
    ['/amazon', 'ap_email_login', ['ap_email_login', 'ap-credential-autofill-hint'], ['key-user', '']],
    ['/amazon-email', 'ap_email', ['ap_email', 'ap-credential-autofill-hint'], ['key-user', '']],
    // Only the webauthn marker says it is the username field (no name, label or type hint).
    ['/webauthn-only', 'k', ['k'], ['key-user']],
    // A PIN-only login is still a password; an invisible password field is not a primary credential.
    ['/pin-only', 'pin', ['u', 'pin'], ['key-user', 'key-pw']],
    ['/hidden-primary', 'pin', ['u', 'pin', 'p'], ['key-user', 'key-pw', '']],
    // A focused search box in another form must not take the username.
    ['/search-login', 's', ['s', 'u', 'p'], ['', 'key-user', 'key-pw']],
    // Explicit code and PIN in one form: username, password and code, the PIN stays empty without a custom field.
    ['/otp-pin', 'pin', ['u', 'p', 'pin', 'otp'], ['key-user', 'key-pw', '', /^\d{6}$/]],
  ]) {
    const t = await open(loginUrl.replace('/login', path));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 400));
    await evalIn(t, `document.getElementById(${JSON.stringify(focus)}).focus()`);
    r = await msg(opts, 'fill', { id: keyItemId });
    const got = await evalIn(t, `${JSON.stringify(ids)}.map((id) => document.getElementById(id).value)`);
    const ok = want.every((w, i) => (w instanceof RegExp ? w.test(got[i]) : got[i] === w));
    check(`fill ${path}: username into the username field, the one-time code into the code field(s)`, ok, JSON.stringify({ r: r.data ?? r.error, got }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // Save prompt: submit a new login
  const tabIdOf = async () => evalIn(opts, `chrome.tabs.query({}).then(ts => ts.find(t => t.url?.startsWith(${JSON.stringify(cspUrl)}))?.id)`);
  await evalIn(pg, `document.getElementById('u').value = 'brand-new-user'; document.getElementById('p').value = 'brand-new-pw';`);
  let br = await rectOf('go');
  await mouse(br.left + 20, br.top + br.h / 2);
  await cdp('Target.activateTarget', { targetId: pg.targetId });
  await waitPending(opts, (d) => d?.kind === 'add');
  let tabId = await tabIdOf();
  const badge = await evalIn(opts, `chrome.action.getBadgeText({ tabId: ${tabId} })`);
  check('save prompt: toolbar shows +', badge === '+', JSON.stringify(badge));
  await cdp('Target.activateTarget', { targetId: pg.targetId });
  r = await msg(opts, 'pending');
  check('save prompt: popup offers to save the new login', r.data?.kind === 'add' && r.data.username === 'brand-new-user' && r.data.host === '127.0.0.1', JSON.stringify(r.data ?? r.error));
  const addToken = r.data?.token;
  r = await msg(opts, 'pendingDraft', { token: addToken });
  check('save prompt: draft carries the password', r.data?.password === 'brand-new-pw');
  if (process.env.VAULTCONNECT_SCREENSHOT) {
    // Popup opened as a tab would see itself as the active tab; render the banner state directly.
    await cdp('Emulation.setDeviceMetricsOverride', { width: 400, height: 560, deviceScaleFactor: 2, mobile: false }, popup.sessionId);
    await evalIn(popup, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 900));
    await evalIn(popup, `(() => { document.getElementById('pending').hidden = false;
      document.getElementById('pending-title').textContent = 'Save login for 127.0.0.1?';
      document.getElementById('pending-sub').textContent = 'as brand-new-user';
      document.getElementById('pending-yes').textContent = 'Save'; })()`);
    await writeFile(join(process.env.VAULTCONNECT_SCREENSHOT, 'popup-pending.png'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' }, popup.sessionId)).data, 'base64'));
  }
  await msg(opts, 'pendingDismiss', { token: addToken });
  check('save prompt: dismiss clears the +', (await evalIn(opts, `chrome.action.getBadgeText({ tabId: ${tabId} })`)) === '');

  // A Continue button outside any form must not capture the password field.
  const outsideUrl = loginUrl.replace('/login', '/continue-outside-form');
  const outside = await open(outsideUrl);
  await cdp('Target.activateTarget', { targetId: outside.targetId });
  await new Promise((res) => setTimeout(res, 600));
  const go = await evalIn(outside, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
  await clickOn(outside, go.left + 10, go.top + go.h / 2);
  await new Promise((res) => setTimeout(res, 1000));
  const outsideTabId = await evalIn(opts, `chrome.tabs.query({}).then(ts => ts.find(t => t.url?.startsWith(${JSON.stringify(outsideUrl)}))?.id)`);
  const outsideBadge = await evalIn(opts, `chrome.action.getBadgeText({ tabId: ${outsideTabId} })`);
  check('save prompt: a Continue button outside a form does not capture', outsideBadge === '', JSON.stringify({ badge: outsideBadge, tab: outsideTabId }));
  await cdp('Target.closeTarget', { targetId: outside.targetId });

  // The key stays at the end of a field that moves and resizes after it was focused (no scroll or resize event).
  {
    const t = await open(loginUrl.replace('/login', '/otp-slide'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 600));
    // While the field slides in there is no key at all (our UI is only there for a field at rest).
    const midHit = await evalIn(t, `(start(), new Promise((res) => setTimeout(() => { const r = document.getElementById('otc').getBoundingClientRect();
      res(document.elementFromPoint(r.right - 17, r.top + r.height / 2)?.tagName); }, 250)))`);
    check('on-page key: not shown while its field moves', midHit !== 'VAULTCONNECT-UI', JSON.stringify(midHit));
    await new Promise((res) => setTimeout(res, 1400))
    const kr = await evalIn(t, `(() => { const r = document.getElementById('otc').getBoundingClientRect(); return { right: r.right, top: r.top, h: r.height, w: r.width }; })()`);
    const keyAt = await evalIn(t, `document.elementFromPoint(${kr.right - 17}, ${kr.top + kr.h / 2})?.tagName`);
    const keyOutside = await evalIn(t, `document.elementFromPoint(${kr.right + 12}, ${kr.top + kr.h / 2})?.tagName`);
    check('on-page key: follows a code field that slides in and widens after focus', kr.w >= 300 && keyAt === 'VAULTCONNECT-UI' && keyOutside !== 'VAULTCONNECT-UI',
      JSON.stringify({ kr, keyAt, keyOutside }));
    // An open list closes when the page moves the field; the key comes back at the new place once it rests.
    const kb = await evalIn(t, `(() => { const r = document.getElementById('otc').getBoundingClientRect(); return { left: r.left, bottom: r.bottom }; })()`);
    await clickOn(t, kr.right - 17, kr.top + kr.h / 2);
    await new Promise((res) => setTimeout(res, 600))
    const listOpen = await evalIn(t, `document.elementFromPoint(${kb.left + 60}, ${kb.bottom + 6 + 6 + 16})?.tagName`);
    await evalIn(t, `(document.getElementById('step').style.marginTop = '60px', true)`);
    await new Promise((res) => setTimeout(res, 500))
    const listAfter = await evalIn(t, `document.elementFromPoint(${kb.left + 60}, ${kb.bottom + 6 + 6 + 16})?.tagName`);
    const kr2 = await evalIn(t, `(() => { const r = document.getElementById('otc').getBoundingClientRect(); return { right: r.right, top: r.top, h: r.height }; })()`);
    const keyMoved = await evalIn(t, `document.elementFromPoint(${kr2.right - 17}, ${kr2.top + kr2.h / 2})?.tagName`);
    check('on-page key: an open list closes when the page moves the field, the key returns at rest',
      listOpen === 'VAULTCONNECT-UI' && listAfter !== 'VAULTCONNECT-UI' && kr2.top > kr.top && keyMoved === 'VAULTCONNECT-UI', JSON.stringify({ listOpen, listAfter, keyMoved }));
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A login without a form: captured from its own section only, offered once the app signed in.
  {
    const t = await open(loginUrl.replace('/login', '/formless'));
    await cdp('Target.activateTarget', { targetId: t.targetId });
    await new Promise((res) => setTimeout(res, 600));
    await evalIn(t, `(document.getElementById('u').value = 'formless-user', document.getElementById('p').value = 'formless-pw', true)`);
    const fb = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    await clickOn(t, fb.left + 10, fb.top + fb.h / 2);
    r = await waitPending(opts, (d) => d?.kind === 'add');
    const fd = await msg(opts, 'pendingDraft', { token: r.data?.token });
    check('save prompt: a login without a form is taken from its own section (not the unrelated field)',
      r.data?.username === 'formless-user' && fd.data?.password === 'formless-pw', JSON.stringify({ pending: r.data ?? r.error, draft: fd.data?.password ?? fd.error }));
    await msg(opts, 'pendingDismiss', { token: r.data?.token });
    await cdp('Target.closeTarget', { targetId: t.targetId });
  }

  // A failed login (the login form comes back) offers nothing, and the capture is dropped right away.
  const toLogin = async () => {
    await evalIn(pg, `(location.href = ${JSON.stringify(cspUrl)}, true)`).catch(() => {});
    await new Promise((res) => setTimeout(res, 800));
    await cdp('Target.activateTarget', { targetId: pg.targetId });
  };
  await toLogin();
  await evalIn(pg, `document.getElementById('u').value = 'key-user'; document.getElementById('p').value = 'wrong-pw';`);
  br = await rectOf('go');
  await mouse(br.left + 20, br.top + br.h / 2);
  const candidates = () => evalIn(opts, `chrome.storage.session.get('candidates').then((s) => Object.keys(s.candidates ?? {}).length)`);
  let waiting = 1;
  for (let i = 0; i < 25 && waiting; i++) { await new Promise((res) => setTimeout(res, 200)); waiting = await candidates(); }
  r = await msg(opts, 'pending');
  check('save prompt: a failed login (form shown again) offers nothing and drops the capture early', waiting === 0 && r.ok && r.data === null
    && (await evalIn(opts, `chrome.action.getBadgeText({ tabId: ${tabId} })`)) === '', JSON.stringify({ waiting, pending: r.data ?? r.error }));

  // Save prompt: changed password for an existing login -> update
  await evalIn(pg, `document.getElementById('u').value = 'key-user'; document.getElementById('p').value = 'key-pw-2';`);
  br = await rectOf('go');
  await mouse(br.left + 20, br.top + br.h / 2);
  await cdp('Target.activateTarget', { targetId: pg.targetId });
  r = await waitPending(opts, (d) => d?.kind === 'update');
  check('save prompt: changed password offered as update', r.data?.kind === 'update' && r.data.id === keyItemId, JSON.stringify(r.data ?? r.error));
  const shown = r.data?.token;
  // The page swaps the pending entry after the popup showed it: the shown token no longer applies.
  await toLogin();
  await evalIn(pg, `(document.getElementById('u').value = 'key-user', document.getElementById('p').value = 'swapped-by-page', document.getElementById('u').form.requestSubmit(document.getElementById('go')), true)`).catch(() => {});
  await waitPending(opts, (d) => d && d.token !== shown);
  r = await msg(opts, 'pendingUpdate', { token: shown });
  const kept = (await msg(opts, 'secret', { id: keyItemId, field: 'password' })).data?.value;
  check('save prompt: entry swapped by the page after it was shown is not applied', !r.ok && /changed in the meantime/.test(r.error ?? '') && kept === 'key-pw', `${r.error ?? 'applied'} / ${kept}`);
  r = await msg(opts, 'pendingUpdate', { token: 'made-up' });
  check('save prompt: an unknown token is refused', !r.ok);
  const again = await msg(opts, 'pending');
  const upd = await msg(opts, 'pendingUpdate', { token: again.data?.token }); // the user looks again and confirms what is shown now
  r = await msg(opts, 'secret', { id: keyItemId, field: 'password' });
  check('save prompt: update applied (the entry shown)', r.data?.value === 'swapped-by-page', JSON.stringify({ pending: again.data ?? again.error, update: upd.error ?? upd.data, now: r.data?.value }).slice(0, 300));

  // "1Leak": a page must not get an oracle for saved values from the on-page UI, with features off or all on.
  await leakProbeScenario({
    check, saved: 'key-user', label: 'Chromium', restore: { keyInFields: false, savePrompt: false, passkeys: false },
    driver: {
      async open(path) { const t = await open(loginUrl.replace('/login', path)); await cdp('Target.activateTarget', { targetId: t.targetId }); return t; },
      evalIn,
      async click(t, x, y) { for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, t.sessionId); },
      close: (t) => cdp('Target.closeTarget', { targetId: t.targetId }),
      sleep: (ms) => new Promise((res) => setTimeout(res, ms)),
      async setSettings(settings) { const x = await msg(opts, 'setSettings', { settings }); if (!x.ok) throw new Error(x.error); },
    },
  });
  r = await msg(opts, 'setSettings', { settings: { keyInFields: false, savePrompt: false } });
  check('on-page features off again (script unregistered)', r.ok && r.data.onPageActive === false);

  // Update while running: pages load new code from disk, the worker keeps the old one.
  const versionFile = join(ext, 'src/core/version.js');
  const versionSrc = await readFile(versionFile, 'utf8');
  await writeFile(versionFile, versionSrc.replace(/API_LEVEL = \d+/, 'API_LEVEL = 999'));
  const stalePopup = await open(`chrome-extension://${extId}/src/popup/popup.html`);
  await new Promise((res) => setTimeout(res, 800));
  const staleView = await evalIn(stalePopup, `({ update: !document.getElementById('v-update').hidden, list: !document.getElementById('v-list').hidden })`);
  check('outdated worker detected: popup asks to reload instead of failing', staleView.update && !staleView.list, JSON.stringify(staleView));
  const staleOpts = await open(`chrome-extension://${extId}/src/options/options.html`);
  await new Promise((res) => setTimeout(res, 800));
  const staleSettings = await evalIn(staleOpts, `({ update: !document.getElementById('update').hidden, body: !document.getElementById('settings-body').hidden })`);
  check('outdated worker detected: settings show only the reload button', staleSettings.update && !staleSettings.body, JSON.stringify(staleSettings));
  await writeFile(versionFile, versionSrc);

  // ---------- Live-sync indicator: one status from the background, same in popup and settings ----------
  const conn = (s) => evalIn(s, `document.getElementById('conn')?.dataset.status + ' | ' + document.getElementById('conn')?.title`);
  const waitConn = async (s, want, ms = 15000) => {
    let v = '';
    for (const end = Date.now() + ms; Date.now() < end; await new Promise((res) => setTimeout(res, 250))) { v = await conn(s).catch(() => ''); if (v.startsWith(want)) break; }
    return v;
  };
  await evalIn(opts, 'location.reload()').catch(() => {});
  await new Promise((res) => setTimeout(res, 1000));
  const livePopup = await open(`chrome-extension://${extId}/src/popup/popup.html`);
  const cs = await waitConn(opts, 'connected'), cp = await waitConn(livePopup, 'connected');
  check('indicator: settings and popup both "connected"', cs === cp && cs.startsWith('connected | Live sync connected'), `${cs} / ${cp}`);
  check('indicator: dot only, text as tooltip', (await evalIn(opts, `document.getElementById('conn').textContent === '' && !!document.querySelector('#conn .conn-dot')`)));
  const statsText = await evalIn(opts, `[...document.querySelectorAll('#stats > div')].map((d) => d.textContent.trim()).join(' / ')`);
  const nLogins = (await msg(opts, 'list')).data.items.length;
  check('stats card: logins and last sync shown', statsText.includes(`Logins${nLogins}`) && !/Last sync–/.test(statsText), statsText);
  // A captured login waiting for the "+" save prompt (as the on-page script would leave it)
  await evalIn(opts, `chrome.storage.session.set({ pending: { 987654: { kind: 'add', host: 'example.test', origin: 'https://example.test', url: 'https://example.test/', username: 'u', password: 'captured-pw', at: Date.now() } } })`);
  const hadPending = await evalIn(opts, `chrome.storage.session.get('pending').then((s) => Object.keys(s.pending ?? {}).length)`);
  await msg(opts, 'lock');
  const ls = await waitConn(opts, 'locked', 5000), lp = await waitConn(livePopup, 'locked', 5000);
  check('indicator: lock pushed to both pages without reload', ls === lp && ls.startsWith('locked'), `${ls} / ${lp}`);
  check('lock drops captured logins for the save prompt', !(await evalIn(opts, `chrome.storage.session.get('pending').then((s) => !!s.pending)`)), `${hadPending} captured before the lock`);
  // Locked: settings offer Unlock (opens the popup), Sync is greyed out, status line says locked.
  let lockedCard = null;
  for (let i = 0; i < 20 && !lockedCard?.unlockActive; i++) {
    await new Promise((res) => setTimeout(res, 250));
    lockedCard = await evalIn(opts, `({ state: document.getElementById('account-state').textContent, unlockActive: !document.getElementById('login-btn').inert,
      unlockPrimary: document.getElementById('login-btn').textContent === 'Unlock', syncInert: document.getElementById('sync-btn').inert })`);
  }
  check('locked: main button reads Unlock, Sync greyed, status "locked"', lockedCard.unlockActive && lockedCard.unlockPrimary && lockedCard.syncInert && /locked$/.test(lockedCard.state), JSON.stringify(lockedCard));
  const before = (await cdp('Target.getTargets')).targetInfos.filter((x) => x.url.includes('/src/popup/popup.html')).length;
  await evalIn(opts, `(document.getElementById('login-btn').click(), true)`);
  let opened = false;
  for (let i = 0; i < 20 && !opened; i++) {
    await new Promise((res) => setTimeout(res, 250));
    opened = (await cdp('Target.getTargets')).targetInfos.filter((x) => x.url.includes('/src/popup/popup.html')).length > before;
  }
  check('locked: Unlock in settings opens the popup', opened);
  await msg(opts, 'unlock', { password });
  const us = await waitConn(opts, 'connected'), up = await waitConn(livePopup, 'connected');
  check('indicator: back to "connected" after unlock in both', us.startsWith('connected') && up.startsWith('connected'), `${us} / ${up}`);
  await msg(opts, 'setSettings', { settings: { liveSync: false } });
  const os = await waitConn(opts, 'off', 5000);
  check('indicator: live sync switched off', os.startsWith('off | Live sync off'), os);
  await msg(opts, 'setSettings', { settings: { liveSync: true } });
  check('indicator: switched on again → connected', (await waitConn(opts, 'connected')).startsWith('connected'));

  // ---------- Auto-lock deadline: enforced at the next use, without the alarm ----------
  const alarmPeriod = await evalIn(opts, `chrome.alarms.get('autolock').then((a) => a?.periodInMinutes ?? null)`);
  check('auto-lock: alarm exists (every minute)', alarmPeriod === 1, String(alarmPeriod));
  await msg(opts, 'setSettings', { settings: { lockMinutes: 1 } });
  await evalIn(opts, `chrome.storage.session.set({ lastActivity: Date.now() - 2 * 60_000 })`); // idle for 2 minutes
  r = await msg(opts, 'list');
  check('auto-lock: first action after the deadline is refused', !r.ok && /Locked/.test(r.error ?? ''), JSON.stringify(r.error ?? 'answered'));
  r = await msg(opts, 'status');
  check('auto-lock: vault is locked and the key is gone', r.ok && r.data.unlocked === false
    && !(await evalIn(opts, `chrome.storage.session.get('userKey').then((s) => !!s.userKey)`)), JSON.stringify(r.data?.unlocked));
  await msg(opts, 'setSettings', { settings: { lockMinutes: 15 } });
  r = await msg(opts, 'unlock', { password });
  check('auto-lock: unlock works again', r.ok);

  // Server tokens as stored (encrypted with the user key), for the debug-log check below
  const decryptTokens = () => evalIn(opts, `(async () => {
    const c = await import(chrome.runtime.getURL('src/core/crypto.js'));
    const { tokens } = await chrome.storage.local.get('tokens');
    const { userKey } = await chrome.storage.session.get('userKey');
    return tokens && userKey ? JSON.parse(await c.decryptString(tokens, c.SymmetricKey.fromB64(userKey))) : null;
  })()`);

  // ---------- Debug log: useful content, no secrets ----------
  const accessToken = (await decryptTokens())?.accessToken ?? '';
  r = await msg(opts, 'debugLog');
  const logText = JSON.stringify(r.data?.entries ?? []);
  const expected = ['GET /api/sync', 'connected (handshake ok)', 'notification SyncCipherCreate', 'popup → unlock', 'auto-lock'.slice(0, 0) + 'locked', 'page:matches', 'save offer pending'];
  const missing = expected.filter((x) => !logText.includes(x));
  check('debug log records requests, sync, live sync, messages, lock and on-page events', missing.length === 0, missing.length ? `missing: ${missing.join(', ')}` : `${r.data.entries.length} entries`);
  const secrets = { password, email, accessToken: accessToken.slice(0, 40), 'key-pw': 'key-pw', 'key-user': 'key-user', 'brand-new-pw': 'brand-new-pw', 'Key test': 'Key test', 'org-pw': 'org-pw', 'pin-907413': '907413', Hello: '"Hello' };
  const leaked = Object.entries(secrets).filter(([, v]) => v && logText.includes(v)).map(([k]) => k);
  check('debug log contains no passwords, usernames, item names, email or tokens', leaked.length === 0, leaked.length ? `LEAKED: ${leaked.join(', ')}` : 'clean');
  if (process.env.VAULTCONNECT_SCREENSHOT) {
    await evalIn(opts, 'location.reload()').catch(() => {});
    await new Promise((res) => setTimeout(res, 1200));
    await cdp('Emulation.setDeviceMetricsOverride', { width: 640, height: 900, deviceScaleFactor: 2, mobile: false }, opts.sessionId);
    await evalIn(opts, `document.getElementById('debug-view').scrollIntoView({ block: 'center' })`);
    await new Promise((res) => setTimeout(res, 300));
    await writeFile(join(process.env.VAULTCONNECT_SCREENSHOT, 'settings-debug.png'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' }, opts.sessionId)).data, 'base64'));
  }
  r = await msg(opts, 'setSettings', { settings: { debugLog: false } });
  r = await msg(opts, 'debugLog');
  check('turning the debug log off clears it', r.data.enabled === false && r.data.entries.length === 0);

  r = await msg(opts, 'logout');
  const after = await evalIn(opts, `Promise.all([chrome.storage.local.get(null), chrome.storage.session.get(null)]).then(([l,s]) => Object.keys(l).concat(Object.keys(s)).join(','))`);
  check('logout clears account, vault, tokens, security keys, key and captured logins', !/account|vault|userKey|tokens|keyUnlock|pending/.test(after), after);
  check('icon: grey again after logout', (await iconTitle()) === 'VaultConnect – not logged in', await iconTitle());
} catch (e) {
  check('unexpected error', false, e.stack);
} finally {
  if (created.length) {
    // Clean up: delete test items permanently (direct API call from Node).
    try {
      const other = await otherDevice();
      for (const id of created) await other.api.deleteCipherPermanently(id).catch(() => {});
      console.log(`cleanup: ${created.length} test item(s) deleted`);
    } catch (e) { console.log('cleanup failed:', e.message); }
  }
  srv.close();
  await browser.close();
  await cleanup();
}
finish('words');
