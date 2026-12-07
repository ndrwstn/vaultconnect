// End-to-end test in Firefox: installs the extension via WebDriver BiDi into a headless Firefox and runs
// the main flows against a live server. Credentials from env: VAULTCONNECT_SERVER, VAULTCONNECT_EMAIL, VAULTCONNECT_PASSWORD.
// Usage: node tests/e2e-firefox.mjs [path-to-firefox]
import http from 'node:http';
import { argon2Sync, createHash } from 'node:crypto';
import { encryptNewLogin } from '../src/core/vault.js';
import { encrypt } from '../src/core/crypto.js';
import { retryLogin } from './lib/ratelimit.mjs';
import { credentials, reporter, sleep, extensionCopy, secondClient } from './lib/common.mjs';
import { launchFirefox } from './lib/firefox.mjs';

const { server, email, password } = credentials();
const { check, finish } = reporter();

// ---------- extension copy with test permissions ----------
const { work, ext, manifest, cleanup } = await extensionCopy({
  server, allSites: true, prefix: 'vaultconnect-ff-',
  edit: (m) => m.permissions.push('clipboardRead'), // test only: read back the clipboard
});
const GECKO_ID = manifest.browser_specific_settings.gecko.id;

// ---------- local test pages ----------
const form = `<form action="/x"><input id=u name=username autocomplete=username style="width:300px;height:32px">
  <br><input id=p type=password name=password autocomplete=current-password style="width:300px;height:32px"></form>`;
const srv = http.createServer((q, r) => {
  r.setHeader('content-type', 'text/html');
  if (q.url.startsWith('/jack-opacity')) { r.end(`<!doctype html><style>html{opacity:.02}</style><body style="margin:40px">${form}`); return; }
  if (q.url.startsWith('/jack-overlay')) {
    r.end(`<!doctype html><body style="margin:40px">${form}<div id=o popover=manual style="position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none;font:40px sans-serif">Click anywhere to win!</div><script>document.getElementById('o').showPopover()</script>`);
    return;
  }
  if (q.url.startsWith('/jack-after')) {
    // Opaque decoy appended after VaultConnect's element whenever it appears (same z-index, later = on top)
    // Keeps pushing itself back to the very end whenever anything (e.g. VaultConnect) moves after it.
    r.end(`<!doctype html><body style="margin:40px">${form}<script>
      const d = document.createElement('div'); d.id = 'o'; d.style.cssText = 'position:fixed;inset:0;background:#fff;pointer-events:none;z-index:2147483647';
      new MutationObserver(() => { if (document.querySelector('vaultconnect-ui') && document.documentElement.lastElementChild !== d) document.documentElement.append(d); })
        .observe(document.documentElement, { childList: true });</script>`);
    return;
  }
  // Field classification: a code field next to the username (second step), an email-only step after a name field.
  if (q.url.startsWith('/otp-step')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=login autocomplete=username style="width:300px;height:32px">
      <br><input id=c name=login_otp inputmode=numeric maxlength=6 style="width:300px;height:32px"></form>`);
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
  if (q.url.startsWith('/hidden-primary')) {
    r.end(`<!doctype html><body style="margin:40px"><form><input id=u name=username style="width:300px;height:32px">
      <br><input id=pin name=pin type=password maxlength=6 style="width:80px;height:32px">
      <input id=p name=passwd type=password style="display:none"></form>`);
    return;
  }
  // A court e-filing style login: a PIN is a second secret field next to the password, not the password.
  if (q.url.startsWith('/efile')) {
    r.end(`<!doctype html><body style="margin:40px"><form action="/x">
      <b>Username:</b> <input id=u name=username maxlength=15 style="width:300px;height:32px"><br>
      <b>Password:</b> <input id=p name=passwd type=password style="width:300px;height:32px"><br>
      <b>Pin:</b> <input id=pin name=pin type=password maxlength=6 style="width:80px;height:32px"><br>
      <input id=go type=submit value=" Enter " style="width:120px;height:32px"></form>`);
    return;
  }
  r.end(`<!doctype html><body style="margin:40px">${form}`);
}).listen(0, '127.0.0.1');
await new Promise((r) => srv.once('listening', r));
const base = `http://127.0.0.1:${srv.address().port}`;

// ---------- Firefox + BiDi ----------
const browser = await launchFirefox({ ext, work, geckoId: GECKO_ID });
const { bidi, evalIn, waitFor, newTab, extUrl } = browser;
const created = [];
const otherDevice = secondClient({ server, email, password }, 'vaultconnect-ff-other');

try {
  const click = (context, x, y) => bidi('input.performActions', { context, actions: [{ type: 'pointer', id: 'mouse', parameters: { pointerType: 'mouse' }, actions: [
    { type: 'pointerMove', x: Math.round(x), y: Math.round(y) }, { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }] }] });
  const inst = await browser.install();
  check('Firefox: extension installed', inst.id === GECKO_ID, inst.id);
  check('settings page opened after install', !!inst.opts);
  const opts = inst.opts;
  void extUrl;
  const msg = (type, payload = {}) => evalIn(opts, `chrome.runtime.sendMessage(${JSON.stringify({ type, ...payload })})`);

  let r = await msg('status');
  check('initial status: not configured', r?.ok && !r.data.configured, JSON.stringify(r)?.slice(0, 120));
  check('icon: "not logged in"', (await evalIn(opts, `chrome.action.getTitle({})`)) === 'VaultConnect – not logged in');
  const sc = await evalIn(opts, `new Promise((r) => setTimeout(() => r([...document.querySelectorAll('#shortcut-list li')].map((li) => li.textContent).join(' | ') + ' || ' + document.getElementById('shortcuts-hint').textContent), 300))`);
  check('settings: Firefox shortcuts shown (open = Alt+Shift+U)', /Open VaultConnect\s*Alt\+Shift\+U/.test(sc) && /about:addons/.test(sc), sc);
  await msg('setSettings', { settings: { debugLog: true } });
  const tt = JSON.parse(await evalIn(opts, `new Promise((r) => setTimeout(() => { const a = document.getElementById('home'); r(JSON.stringify({ href: a.href, target: a.target, rel: a.rel, version: document.getElementById('version').textContent, about: document.getElementById('about').textContent, manifest: chrome.runtime.getManifest() })); }, 300))`));
  check('settings title links to the project', tt.href === tt.manifest.homepage_url && /^https:\/\/github\.com\//.test(tt.href) && tt.target === '_blank' && tt.rel.includes('noopener'), tt.href);
  check('settings title shows the version', tt.version === tt.manifest.version && /^\d+\.\d+\.\d+$/.test(tt.version), tt.version);
  check('settings footer shows the icon state only', /^Toolbar icon: grey/.test(tt.about), tt.about);

  // Argon2id (WebAssembly) inside Firefox
  const a2 = await evalIn(opts, `import(chrome.runtime.getURL('src/core/crypto.js')).then(async (m) => {
    const t0 = performance.now();
    const mk = await m.makeMasterKey('correct horse battery staple', 'user@example.com', { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 });
    return { hex: [...mk].map(b => b.toString(16).padStart(2, '0')).join(''), ms: Math.round(performance.now() - t0) };
  })`);
  const ref = argon2Sync('argon2id', { message: Buffer.from('correct horse battery staple'), nonce: createHash('sha256').update('user@example.com').digest(), passes: 3, memory: 65536, parallelism: 4, tagLength: 32 }).toString('hex');
  check('Argon2id in Firefox matches reference', a2.hex === ref, `${a2.ms} ms`);

  const t0 = Date.now();
  r = await retryLogin(() => msg('login', { server, email, password }));
  check('login + sync', r?.ok && r.data.ok, r?.ok ? `${r.data.items} logins, ${Date.now() - t0} ms` : r?.error);
  r = await msg('status');
  check('status: unlocked, live sync connected soon', r.data.unlocked);
  let connText = '';
  for (let i = 0; i < 40 && !connText.startsWith('connected'); i++) {
    await sleep(250);
    connText = await evalIn(opts, `(document.getElementById('conn')?.dataset.status ?? 'none') + ' | ' + (document.getElementById('conn')?.title ?? '')`);
  }
  check('settings: live-sync indicator shows "connected"', connText.startsWith('connected | Live sync connected'), connText);
  check('icon: "unlocked"', /^VaultConnect – unlocked/.test(await evalIn(opts, `chrome.action.getTitle({})`)));
  const stored = await evalIn(opts, `chrome.storage.local.get(null).then(JSON.stringify)`);
  check('no plaintext secrets in storage.local', !stored.includes(password));

  // Create a login for the local test site
  r = await msg('save', { item: { name: 'FF key test', username: 'ff-user', password: 'ff-pw', totp: 'JBSWY3DPEHPK3PXP', uris: [{ uri: '127.0.0.1' }] } });
  check('create login', r.ok, r.error ?? '');
  const itemId = r.data?.id;
  if (itemId) created.push(itemId);

  // Fill from the popup path (active tab = local login page)
  const page = await newTab(`${base}/login`);
  await bidi('browsingContext.activate', { context: page });
  await sleep(300);
  r = await msg('fill', { id: itemId });
  check('fill: matching site fills without confirmation', r.ok && r.data.ok, JSON.stringify(r.data ?? r.error));
  let v = await evalIn(page, `[document.getElementById('u').value, document.getElementById('p').value]`);
  check('fill: fields filled', v[0] === 'ff-user' && v[1] === 'ff-pw', JSON.stringify(v[0]));

  // Field classification (as in Chromium): never the username into a focused one-time code field; email-only step.
  const code = /^\d{6}$/;
  for (const [path, focus, ids, want] of [
    ['/otp-step', 'c', ['u', 'c'], ['ff-user', code]],
    ['/email-step', 'n', ['n', 'e'], ['', 'ff-user']],
    ['/otp-boxes', 'b1', ['b1', 'b2', 'b3', 'b4', 'b5', 'b6'], [/^\d$/, /^\d$/, /^\d$/, /^\d$/, /^\d$/, /^\d$/]],
    // A PIN-only login is still a password; an invisible password field is not a primary credential.
    ['/pin-only', 'pin', ['u', 'pin'], ['ff-user', 'ff-pw']],
    ['/hidden-primary', 'pin', ['u', 'pin', 'p'], ['ff-user', 'ff-pw', '']],
    // A focused search box in another form must not take the username.
    ['/search-login', 's', ['s', 'u', 'p'], ['', 'ff-user', 'ff-pw']],
    // Explicit code and PIN in one form: username, password and code, the PIN stays empty without a custom field.
    ['/otp-pin', 'pin', ['u', 'p', 'pin', 'otp'], ['ff-user', 'ff-pw', '', /^\d{6}$/]],
  ]) {
    const t = await newTab(`${base}${path}`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    await evalIn(t, `document.getElementById(${JSON.stringify(focus)}).focus()`);
    r = await msg('fill', { id: itemId });
    const got = await evalIn(t, `${JSON.stringify(ids)}.map((id) => document.getElementById(id).value)`);
    const ok = want.every((w, i) => (w instanceof RegExp ? w.test(got[i]) : got[i] === w));
    check(`fill ${path}: username into the username field, the one-time code into the code field(s)`, ok, JSON.stringify({ r: r.data ?? r.error, got }));
    await bidi('browsingContext.close', { context: t }).catch(() => {});
  }

  // Edit + history, then lock/unlock
  r = await msg('item', { id: itemId });
  r = await msg('save', { id: itemId, item: { ...r.data, password: 'ff-pw-2' } });
  r = await msg('secret', { id: itemId, field: 'password' });
  check('edit saved', r.data?.value === 'ff-pw-2');
  await msg('lock');
  check('icon: "locked"', /^VaultConnect – locked/.test(await evalIn(opts, `chrome.action.getTitle({})`)));
  r = await msg('unlock', { password: 'wrong' });
  check('wrong password rejected', !r.ok);
  r = await msg('unlock', { password });
  check('unlock', r.ok);

  // ---------- Auto-lock deadline: enforced at the next use, without the alarm ----------
  const alarmPeriod = await evalIn(opts, `chrome.alarms.get('autolock').then((a) => a?.periodInMinutes ?? null)`);
  check('auto-lock: alarm exists (every minute)', alarmPeriod === 1, String(alarmPeriod));
  await msg('setSettings', { settings: { lockMinutes: 1 } });
  await evalIn(opts, `chrome.storage.session.set({ lastActivity: Date.now() - 2 * 60_000 })`); // idle for 2 minutes
  r = await msg('list');
  check('auto-lock: first action after the deadline is refused', !r.ok && /Locked/.test(r.error ?? ''), JSON.stringify(r.error ?? 'answered'));
  r = await msg('status');
  check('auto-lock: vault is locked and the key is gone', r.ok && r.data.unlocked === false
    && !(await evalIn(opts, `chrome.storage.session.get('userKey').then((s) => !!s.userKey)`)), JSON.stringify(r.data?.unlocked));
  await msg('setSettings', { settings: { lockMinutes: 15 } });
  r = await msg('unlock', { password });
  check('auto-lock: unlock works again', r.ok);

  // Live sync
  await sleep(1500);
  const other = await otherDevice();
  const liveId = (await other.api.createCipher(await encryptNewLogin({ name: 'FF live', uris: [] }, other.userKey, { userId: other.userId }))).id;
  created.push(liveId);
  let seen = false;
  for (let i = 0; i < 24 && !seen; i++) { await sleep(250); seen = (await msg('list')).data.items.some((x) => x.id === liveId); }
  check('live sync: item from another device appears', seen);

  // A login with a hidden custom field "pin" (court e-filing style): the extra field is not the password.
  const efileId = (await other.api.createCipher({
    type: 1, encryptedFor: other.userId,
    name: await encrypt('Site e-file', other.userKey),
    login: { username: await encrypt('efile-user', other.userKey), password: await encrypt('efile-pw', other.userKey), uris: [{ uri: await encrypt('127.0.0.1', other.userKey), match: null }] },
    fields: [{ type: 1, name: await encrypt('pin', other.userKey), value: await encrypt('907413', other.userKey) }],
  })).id;
  created.push(efileId);
  await msg('sync');
  {
    const t = await newTab(`${base}/efile`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    const vals = () => evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value, document.getElementById('pin').value]`);
    r = await msg('fill', { id: efileId });
    let ev = await vals();
    check('extra field: username, password and PIN filled from the matching custom field', r.ok && ev[0] === 'efile-user' && ev[1] === 'efile-pw' && ev[2] === '907413', JSON.stringify({ r: r.data ?? r.error, ev }));
    r = await msg('fill', { id: itemId });
    ev = await vals();
    check('extra field: no matching custom field, the PIN stays empty', r.ok && ev[0] === 'ff-user' && ev[1] === 'ff-pw-2' && ev[2] === '', JSON.stringify({ r: r.data ?? r.error, ev }));
    await bidi('browsingContext.close', { context: t });
  }
  // Dynamic form with the password hidden: the PIN this extension filled is not offered for saving.
  {
    const t = await newTab(`${base}/efile`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    await msg('fill', { id: efileId });
    await evalIn(t, `(document.getElementById('p').style.display = 'none', document.getElementById('pin').focus(), document.getElementById('pin').value = '1234', true)`);
    const rc = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    await click(t, rc.left + 20, rc.top + rc.h / 2);
    await sleep(1200);
    r = await msg('pending');
    check('dynamic form: a filled PIN is not offered as the saved password', r.ok && r.data === null, JSON.stringify(r.data ?? r.error));
    if (r.data?.token) await msg('pendingDismiss', { token: r.data.token });
    await bidi('browsingContext.close', { context: t });
  }
  // Recognized but not autofilled PIN, typed by hand, with the password hidden: not offered for saving.
  {
    const t = await newTab(`${base}/efile`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    r = await msg('fill', { id: itemId }); // no custom field for this PIN
    const pinEmpty = await evalIn(t, `document.getElementById('pin').value`);
    await evalIn(t, `(document.getElementById('p').style.display = 'none', document.getElementById('pin').value = '1234', true)`);
    const rc = await evalIn(t, `(() => { const r = document.getElementById('go').getBoundingClientRect(); return { left: r.left, top: r.top, h: r.height }; })()`);
    await click(t, rc.left + 20, rc.top + rc.h / 2);
    await sleep(1200);
    r = await msg('pending');
    check('dynamic form: a manually typed PIN is not offered as the saved password', pinEmpty === '' && r.ok && r.data === null, JSON.stringify({ pinEmpty, pending: r.data ?? r.error }));
    if (r.data?.token) await msg('pendingDismiss', { token: r.data.token });
    await bidi('browsingContext.close', { context: t });
  }
  {
    const t = await newTab(`${base}/two-forms`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    await evalIn(t, `document.getElementById('pin2').focus()`);
    r = await msg('fill', { id: efileId });
    const got = await evalIn(t, `[...['u','p','pin','u2','p2','pin2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: filling from the second PIN fills the second form only', r.ok && got.join('|') === '|||efile-user|efile-pw|907413', JSON.stringify({ r: r.data ?? r.error, got }));
    await evalIn(t, `(document.getElementById('u2').focus(), document.getElementById('u2').value = '', document.getElementById('p2').value = '', document.getElementById('pin2').value = '', true)`);
    r = await msg('fill', { id: efileId });
    const userGot = await evalIn(t, `[...['u','p','pin','u2','p2','pin2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: a focused username selects its form too', r.ok && userGot.join('|') === '|||efile-user|efile-pw|907413', JSON.stringify({ r: r.data ?? r.error, userGot }));
    await bidi('browsingContext.close', { context: t });
  }
  {
    const t = await newTab(`${base}/otp-second`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    await evalIn(t, `document.getElementById('otp2').focus()`);
    r = await msg('fill', { id: itemId });
    const got = await evalIn(t, `[...['u','p','u2','otp2'].map((id) => document.getElementById(id).value)]`);
    check('OTP-only form: username and code stay in the focused form', r.ok && got[0] === '' && got[2] === 'ff-user' && /^\d{6}$/.test(got[3]), JSON.stringify({ r: r.data ?? r.error, got }));
    await bidi('browsingContext.close', { context: t });
  }
  {
    const t = await newTab(`${base}/otp-two-forms-boxes`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    const code = async () => (await msg('secret', { id: itemId, field: 'totp' })).data?.value;
    const before = await code();
    r = await msg('fill', { id: itemId });
    const got = await evalIn(t, `[1,2,3,4,5,6].map((i) => [document.getElementById('a'+i).value, document.getElementById('b'+i).value])`);
    const after = await code();
    const joined = got.map(([a]) => a).join('');
    check('no focus: split code boxes stay in one form', r.ok && got.every(([a, b]) => /^\d$/.test(a) && b === '') && [before, after].includes(joined), JSON.stringify({ got, before, after }));
    await bidi('browsingContext.close', { context: t });
  }
  {
    const t = await newTab(`${base}/two-forms-otp`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(300);
    await evalIn(t, `document.getElementById('pin2').focus()`);
    r = await msg('fill', { id: itemId });
    const got = await evalIn(t, `[...['u','p','pin','otp1','u2','p2','pin2','otp2'].map((id) => document.getElementById(id).value)]`);
    check('two forms: the one-time code goes to the selected form', r.ok && got[3] === '' && /^\d{6}$/.test(got[7]) && got[4] === 'ff-user' && got[5] === 'ff-pw-2', JSON.stringify({ r: r.data ?? r.error, got }));
    await bidi('browsingContext.close', { context: t });
  }

  // Clipboard: copied value is cleared after the delay (background page path)
  await msg('setSettings', { settings: { clipboardSeconds: 10 } });
  await evalIn(opts, `navigator.clipboard.writeText('vaultconnect-clipboard-test')`);
  await msg('copied');
  const before = await evalIn(opts, `navigator.clipboard.readText()`);
  await sleep(11500);
  const after = await evalIn(opts, `navigator.clipboard.readText()`);
  check('clipboard cleared after the delay (Firefox background page)', before === 'vaultconnect-clipboard-test' && after === '', JSON.stringify([before, after]));
  await msg('setSettings', { settings: { clipboardSeconds: 30 } });

  // On-page key + clickjacking protection (Firefox has no IntersectionObserver v2)
  r = await msg('setSettings', { settings: { keyInFields: true, savePrompt: true } });
  check('on-page script registered', r.data?.onPageActive === true, JSON.stringify({ active: r.data?.onPageActive, granted: r.data?.onPageGranted }));
  async function tryKeyFill(path, waitAfterOpen) {
    const t = await newTab(`${base}${path}`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(500);
    const rc = await evalIn(t, `(() => { const r = document.getElementById('p').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
    await click(t, rc.left + 20, rc.top + rc.h / 2);
    await sleep(700);
    const keyHit = await evalIn(t, `document.elementFromPoint(${rc.right - 17}, ${rc.top + rc.h / 2})?.tagName`);
    await click(t, rc.right - 17, rc.top + rc.h / 2);
    await sleep(waitAfterOpen);
    await click(t, rc.left + 60, rc.bottom + 6 + 6 + 16);
    await sleep(800);
    const vals = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
    await bidi('browsingContext.close', { context: t });
    return { keyHit, vals };
  }
  let k = await tryKeyFill('/login', 700);
  check('on-page: key shown and fill works', k.keyHit === 'VAULTCONNECT-UI' && k.vals[0] === 'ff-user' && k.vals[1] === 'ff-pw-2', JSON.stringify(k));
  k = await tryKeyFill('/jack-opacity', 700);
  check('clickjacking: transparent page gets nothing', k.vals[0] === '' && k.vals[1] === '', JSON.stringify(k.vals));
  k = await tryKeyFill('/jack-overlay', 700);
  check('clickjacking: top-layer decoy gets nothing', k.vals[0] === '' && k.vals[1] === '', JSON.stringify(k.vals));
  k = await tryKeyFill('/jack-after', 700);
  check('clickjacking: decoy placed after VaultConnect gets nothing', k.vals[0] === '' && k.vals[1] === '', JSON.stringify(k.vals));
  k = await tryKeyFill('/login', 120);
  check('clickjacking: too-fast click ignored', k.vals[0] === '' && k.vals[1] === '', JSON.stringify(k.vals));

  // On-page key on an item that asks for the master password again: nothing filled in the page; VaultConnect opens,
  // asks, and then fills the page the key was used on.
  {
    const o = await otherDevice();
    const rq = await encryptNewLogin({ name: 'A re-prompt', username: 'rp-user', password: 'rp-pw', uris: [{ uri: '127.0.0.1' }], favorite: true }, o.userKey, { userId: o.userId });
    const rp = await o.api.createCipher({ ...rq, reprompt: 1 });
    await msg('sync');
    const before = new Set((await bidi('browsingContext.getTree', {})).contexts.map((c) => c.context));
    const t = await newTab(`${base}/login`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(500);
    const rc = await evalIn(t, `(() => { const r = document.getElementById('p').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
    await click(t, rc.left + 20, rc.top + rc.h / 2);
    await sleep(700);
    await click(t, rc.right - 17, rc.top + rc.h / 2);
    await sleep(700);
    await click(t, rc.left + 60, rc.bottom + 6 + 6 + 16); // first entry: the re-prompt item (favourite, sorted first)
    await sleep(1500);
    let v2 = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
    check('on-page key, re-prompt item: nothing filled without confirmation', v2[0] === '' && v2[1] === '', JSON.stringify(v2));
    let pop = null;
    for (let i = 0; i < 20 && !pop; i++) {
      pop = (await bidi('browsingContext.getTree', {})).contexts.find((c) => !before.has(c.context) && c.url.includes('/src/popup/popup.html'))?.context ?? null;
      if (!pop) await sleep(250);
    }
    // Firefox opens its toolbar popup here, which WebDriver does not list: then check that it was opened with the
    // fill intent and has taken it (the full confirm-and-fill flow is covered in Chromium, and below if a window).
    const opened = ((await msg('debugLog')).data?.entries ?? []).some((e) => e.msg === 'popup opened for shortcut' && e.d?.intent === 'fill');
    const taken = !(await evalIn(opts, `chrome.storage.session.get('popupIntent').then((s) => !!s.popupIntent)`));
    check('on-page key, re-prompt item: VaultConnect opens with the fill intent and takes it', !!pop || (opened && taken), JSON.stringify({ window: !!pop, opened, taken }));
    if (pop) {
      check('on-page key, re-prompt item: confirmation dialog shown', !!(await waitFor(pop, `document.querySelector('dialog.reprompt')?.open === true`, 8000)));
      await evalIn(pop, `(document.querySelector('dialog.reprompt input').value = ${JSON.stringify(password)}, document.querySelector('dialog.reprompt form').requestSubmit(), true)`).catch(() => {});
      await sleep(2000);
      v2 = await evalIn(t, `[document.getElementById('u').value, document.getElementById('p').value]`);
      check('on-page key, re-prompt item: confirmed, then the page is filled', v2[0] === 'rp-user' && v2[1] === 'rp-pw', JSON.stringify(v2));
      await bidi('browsingContext.close', { context: pop }).catch(() => {});
    }
    await bidi('browsingContext.close', { context: t });
    await o.api.deleteCipherPermanently(rp.id).catch(() => {});
    await msg('sync');
  }
  // Save prompt on the e-filing form: the PIN typed on the page is not the password offered for storage.
  {
    const t = await newTab(`${base}/efile`);
    await bidi('browsingContext.activate', { context: t });
    await sleep(400);
    await msg('fill', { id: efileId });
    await evalIn(t, `(document.getElementById('p').value = 'efile-pw-2', document.getElementById('pin').value = '9999', document.getElementById('p').focus(), true)`);
    await bidi('input.performActions', { context: t, actions: [{ type: 'key', id: 'kbd', actions: [{ type: 'keyDown', value: '\uE007' }, { type: 'keyUp', value: '\uE007' }] }] });
    await sleep(1200);
    r = await msg('pending');
    check('save prompt: PIN form offers the changed password', r.data?.kind === 'update' && r.data.id === efileId, JSON.stringify(r.data ?? r.error));
    const d = await msg('pendingDraft', { token: r.data?.token });
    check('save prompt: the draft password is the password field, not the PIN', d.data?.password === 'efile-pw-2', JSON.stringify(d.data ?? d.error));
    await msg('pendingDismiss', { token: r.data?.token });
    await bidi('browsingContext.close', { context: t });
  }
  // Save prompt: a changed password is offered as an update; the popup acts only on the entry it showed.
  {
    const t = await newTab(`${base}/login`);
    await bidi('browsingContext.activate', { context: t });
    await evalIn(t, `(document.getElementById('u').value = 'ff-user', document.getElementById('p').value = 'ff-pw-3', document.getElementById('p').focus(), true)`);
    await bidi('input.performActions', { context: t, actions: [{ type: 'key', id: 'kbd', actions: [{ type: 'keyDown', value: '\uE007' }, { type: 'keyUp', value: '\uE007' }] }] });
    await sleep(1200);
    r = await msg('pending');
    check('save prompt: changed password offered as update', r.data?.kind === 'update' && r.data.id === itemId, JSON.stringify(r.data ?? r.error));
    const shown = r.data?.token;
    // The page swaps the pending entry by script after the popup showed it.
    await evalIn(t, `(() => { const f = document.getElementById('u').form, b = document.createElement('button'); f.append(b);
      document.getElementById('u').value = 'ff-user'; document.getElementById('p').value = 'swapped-by-page'; f.requestSubmit(b); return true; })()`).catch(() => {});
    await sleep(1200);
    r = await msg('pendingUpdate', { token: shown });
    const kept = (await msg('secret', { id: itemId, field: 'password' })).data?.value;
    check('save prompt: entry swapped by the page after it was shown is not applied', !r.ok && kept === 'ff-pw-2', `${r.error ?? 'applied'} / ${kept}`);
    r = await msg('pending');
    await msg('pendingUpdate', { token: r.data?.token });
    check('save prompt: update applied (the entry shown)', (await msg('secret', { id: itemId, field: 'password' })).data?.value === 'swapped-by-page');
    await bidi('browsingContext.close', { context: t });
  }
  await msg('setSettings', { settings: { keyInFields: false, savePrompt: false } });

  // Debug log: no secrets
  const accessToken = (await evalIn(opts, `(async () => {
    const c = await import(chrome.runtime.getURL('src/core/crypto.js'));
    const { tokens } = await chrome.storage.local.get('tokens');
    const { userKey } = await chrome.storage.session.get('userKey');
    return tokens && userKey ? JSON.parse(await c.decryptString(tokens, c.SymmetricKey.fromB64(userKey))) : null;
  })()`))?.accessToken ?? '';
  check('server tokens stored encrypted', accessToken.length > 40 && !(await evalIn(opts, `chrome.storage.local.get(null).then((l) => JSON.stringify(l))`)).includes(accessToken.slice(0, 40)));
  r = await msg('debugLog');
  const logText = JSON.stringify(r.data?.entries ?? []);
  const leaked = [password, email, accessToken.slice(0, 40), 'ff-pw', 'ff-user', 'FF key test', '907413'].filter((x) => x && logText.includes(x));
  check('debug log has entries and no secrets', r.data.entries.length > 20 && leaked.length === 0, leaked.length ? `LEAKED ${leaked.length}` : `${r.data.entries.length} entries`);

  // Locked and the password is not at hand: log out from the locked view (first click asks). The locked popup
  // (here as a small window) hands over to the unlock window, a normal window, and closes.
  await msg('lock');
  await evalIn(opts, `browser.windows.create({ url: browser.runtime.getURL('src/popup/popup.html?window=1'), type: 'popup', width: 416, height: 600 }).then(() => true)`);
  let lockedWin = null;
  for (let i = 0; i < 20 && !lockedWin; i++) {
    lockedWin = (await bidi('browsingContext.getTree', {})).contexts.find((c) => c.url.includes('popup.html?window=1&startup=1'))?.context ?? null;
    if (!lockedWin) await sleep(250);
  }
  const wins = await evalIn(opts, `browser.windows.getAll({ populate: true }).then((ws) => ws.flatMap((w) => w.tabs.filter((t) => t.url.includes('/src/popup/popup.html')).map((t) => w.type + ' ' + new URL(t.url).search)))`);
  check('Firefox: locked popup is replaced by the unlock window (normal window)', JSON.stringify(wins) === '["normal ?window=1&startup=1"]', JSON.stringify(wins));
  check('locked view offers "Log out"', !!lockedWin && !!(await waitFor(lockedWin, `!document.getElementById('v-locked').hidden && !document.getElementById('locked-logout').hidden`)));
  await evalIn(lockedWin, `(document.getElementById('locked-logout').click(), true)`);
  check('first click only asks', (await msg('status')).data.configured);
  await evalIn(lockedWin, `(document.getElementById('locked-logout').click(), true)`);
  check('second click logs out: the popup offers the settings to log in again', !!(await waitFor(lockedWin, `!document.getElementById('v-setup').hidden`, 5000)));
  const left = await evalIn(opts, `chrome.storage.local.get(null).then((l) => Object.keys(l).sort().join())`);
  check('logout from the locked view: local copy removed', !/account|vault|tokens|keyUnlock/.test(left) && (await evalIn(opts, `chrome.action.getTitle({})`)) === 'VaultConnect – not logged in', left);
} catch (e) {
  check('unexpected error', false, e.stack);
} finally {
  if (created.length) {
    try {
      const other = await otherDevice();
      for (const id of created) await other.api.deleteCipherPermanently(id).catch(() => {});
      console.log(`cleanup: ${created.length} test item(s) deleted`);
    } catch (e) { console.log('cleanup failed:', e.message); }
  }
  try { await bidi('session.end', {}); } catch { /* ignore */ }
  srv.close();
  await browser.close();
  await cleanup();
}
finish('words');
