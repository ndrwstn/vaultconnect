// SPDX-License-Identifier: AGPL-3.0-or-later
// VaultConnect on-page script. Registered only when "key in login fields" or "offer to save" is enabled.
// Costs nothing until the user focuses a login field: no DOM scanning, no observers, no frames.
// UI lives in a closed shadow root. The background decides what to show based on the frame's real
// origin (sender.origin), never on anything this script claims. Passwords of saved logins never pass
// through this script; filling is done by the background.
(() => {
  if (globalThis.__vaultconnectPage) return;
  globalThis.__vaultconnectPage = true;

  const KEY_SVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M16 7l3 3M14 9l2 2"/></svg>';
  const CSS = `
    :host { all: initial; }
    .key { position: fixed; z-index: 2147483647; width: 22px; height: 22px; display: grid; place-items: center; padding: 0; margin: 0;
      border: 0; border-radius: 6px; background: #175ddc; color: #fff; cursor: pointer; box-shadow: 0 1px 3px rgb(0 0 0 / .25); }
    .key:hover { background: #1252c0; }
    /* No opacity < 1 or transforms anywhere: the visibility check below treats those as "possibly hidden". */
    .menu { position: fixed; z-index: 2147483647; min-width: 240px; max-width: 320px; padding: 6px; border-radius: 12px;
      background: #fff; color: #1f1f1f; box-shadow: 0 6px 24px rgb(0 0 0 / .18), 0 0 0 1px rgb(0 0 0 / .06);
      font: 13px/1.35 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
    .item { display: flex; flex-direction: column; width: 100%; padding: 7px 10px; border: 0; border-radius: 8px; background: none;
      color: inherit; font: inherit; text-align: left; cursor: pointer; }
    .item:hover, .item.sel { background: #f1f3f4; }
    .item .n { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .item .u { color: #5f6368; font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .item.gen .n { color: #175ddc; }
    .msg { padding: 7px 10px; color: #5f6368; }
    .sep { height: 1px; margin: 4px 6px; background: #e3e5e8; }
    .foot { display: flex; justify-content: space-between; gap: 6px; }
    .foot button { white-space: nowrap; padding: 5px 8px; border: 0; border-radius: 6px; background: none; color: #5f6368; font: 12px system-ui, sans-serif; cursor: pointer; }
    .foot button:hover { background: #f1f3f4; color: #1f1f1f; }
    @media (prefers-color-scheme: dark) {
      .menu { background: #292a2d; color: #e8eaed; box-shadow: 0 6px 24px rgb(0 0 0 / .5), 0 0 0 1px rgb(255 255 255 / .08); }
      .item:hover, .item.sel, .foot button:hover { background: #35363a; color: #e8eaed; }
      .item .u, .msg, .foot button { color: #9aa0a6; }
      .item.gen .n { color: #6a99f0; }
      .sep { background: #3c4043; }
      .key { background: #6a99f0; color: #0b1a36; }
    }`;

  let dead = false;
  async function ask(type, payload = {}) {
    if (dead) return null;
    try {
      const r = await chrome.runtime.sendMessage({ type, ...payload });
      return r?.ok ? r.data : null;
    } catch {
      dead = true; // extension reloaded or removed: stay silent
      teardown();
      return null;
    }
  }

  // ---------- field classification ----------
  // Field classification, first match wins (the same rules as the Android app's FormParser): a one-time code
  // field is recognised before anything else, so it is never taken for the username ("login_otp" is a code field).
  // The same classifier is in src/bg/fill.js (which must be self-contained): keep both in sync.
  const OTP_WORDS = /(^|[^a-z])(otp|totp|2fa|mfa)([^a-z]|$)|one[-_ ]?time|onetime|verification[-_ ]?code|auth(entication)?[-_ ]?code|authenticator|security[-_ ]?code|sms[-_ ]?code|two[-_ ]?factor|bestätigungscode|sicherheitscode|einmal/;
  const CODE_WORD = /code|token|(^|[^a-z])pin([^a-z]|$)/;
  const NOT_CODE = /zip|post|plz|promo|coupon|voucher|gutschein|country|area|vorwahl|captcha/;
  const USER_WORDS = /user|e-?mail|(^|[^a-z])mail([^a-z]|$)|login|account|ident|benutzer|anmelde|kennung/;
  // An extra secret field (PIN, passcode) next to the password is not the password: it is never chosen as the
  // password, generated into or captured as one. "New password"/confirmation fields stay passwords, and a form
  // whose only password field is called "pin" (e.g. online banking) stays a password field too.
  const NEW_HINT = /new|confirm|repeat|register|signup|sign-up|create|neu|wiederhol/i;
  const PIN_WORDS = /(^|[^a-z])(pin|pincode|pin[-_ ]?code|passcode|pass[-_ ]?code)([^a-z]|$)/;
  const hintText = (el) => `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder} ${el.getAttribute('aria-label') ?? ''}`;
  const pinHint = (el) => PIN_WORDS.test(hintText(el).toLowerCase());
  const newHint = (el) => (el.autocomplete || '').toLowerCase().split(/\s+/).includes('new-password') || NEW_HINT.test(hintText(el));
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 10 || r.height < 8) return false;
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0) return false; // off-screen to the left/top
    if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05;
  };
  const usable = (el) => el instanceof HTMLInputElement && !el.disabled && !el.readOnly && !el.hasAttribute('data-bwignore');
  const scopeOf = (el) => el.form ?? el.closest('form') ?? el.getRootNode?.() ?? document; // shadow root, not just the document
  const otpish = (el) => (el.autocomplete || '').toLowerCase().split(/\s+/).includes('one-time-code') || OTP_WORDS.test(hintText(el));
  // Fields the injected fill marked as extra secrets in this document (same isolated world). They are never a
  // password here either: a dynamic form that hides its password must not turn a filled PIN into the saved one.
  const isTrackedExtra = (el) => globalThis.__vaultconnectExtraFields instanceof Set
    && globalThis.__vaultconnectExtraFields.has(el) && el.isConnected;
  const primaryPassword = (el) => [...scopeOf(el).querySelectorAll('input[type=password]')]
    .some((o) => o !== el && usable(o) && visible(o) && !isTrackedExtra(o) && !pinHint(o) && !newHint(o) && !otpish(o));
  /** 'otp' | 'password' | 'extra' | 'username' | 'text' | null (not a field VaultConnect fills). */
  const classify = (el) => {
    const type = (el.getAttribute('type') ?? '').toLowerCase();
    const ac = (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/);
    const words = `${el.name} ${el.id} ${el.placeholder ?? ''} ${el.getAttribute('aria-label') ?? ''}`.toLowerCase();
    const numeric = type === 'number' || type === 'tel' || (el.getAttribute('inputmode') ?? '').toLowerCase() === 'numeric';
    const maxLen = el.maxLength > 0 ? el.maxLength : 0;
    if (ac.includes('one-time-code') || OTP_WORDS.test(words)) return 'otp';
    if (type !== 'password' && CODE_WORD.test(words) && !NOT_CODE.test(words) && (numeric || (maxLen >= 4 && maxLen <= 8))) return 'otp';
    if (type === 'password') return isTrackedExtra(el) || (pinHint(el) && !newHint(el) && primaryPassword(el)) ? 'extra' : 'password';
    if (!['text', 'email', 'tel', ''].includes(type)) return null;
    // "webauthn" marks the username field of a passkey sign-in (WebAuthn conditional mediation).
    if (ac.includes('username') || ac.includes('email') || ac.includes('webauthn') || type === 'email' || USER_WORDS.test(words)) return 'username';
    return 'text';
  };
  // Visible only: a hidden password input must not turn a PIN login into a new-password form, become a generator
  // target, or be captured as the saved password.
  const pwFields = (scope) => [...scope.querySelectorAll('input[type=password]')].filter((el) => usable(el) && visible(el) && classify(el) === 'password');

  function kindOf(el) {
    if (!usable(el)) return null;
    const k = classify(el);
    if (k === 'password') {
      const ac = (el.autocomplete || '').toLowerCase();
      if (ac === 'current-password') return 'login';
      if (newHint(el) || pwFields(scopeOf(el)).length >= 2) return 'new';
      return 'login';
    }
    // A username or email field, also alone (the first step of multi-step logins); a one-time code field gets the
    // login's current code.
    if (k === 'otp') return 'otp';
    // An extra secret field (PIN): the key offers logins that match, so their custom fields can fill it.
    if (k === 'extra') return 'login';
    return k === 'username' ? 'login' : null;
  }

  // ---------- clickjacking protection ----------
  // A malicious page may make our list invisible (opacity, filters, overlays) and trick the user into
  // clicking it. A fill is only allowed when our UI is demonstrably visible and on top.
  const MIN_SHOWN_MS = 400; // ignore clicks right after the list appears (double-click tricks)
  const HAS_IO2 = typeof IntersectionObserver !== 'undefined' && 'isVisible' in IntersectionObserverEntry.prototype;
  let menuShownAt = 0, menuVisible = !HAS_IO2, io = null;

  function trackVisibility(el) {
    io?.disconnect();
    if (!HAS_IO2) return;
    menuVisible = false;
    // IntersectionObserver v2: isVisible is false if anything covers the element or it (or an
    // ancestor) has opacity < 1, a filter or a transform.
    io = new IntersectionObserver((entries) => { for (const e of entries) menuVisible = e.isVisible; },
      { trackVisibility: true, delay: 100 });
    io.observe(el);
  }

  /** @param ev the click or key event; @param el the list entry it activates */
  function safeToFill(ev, el) {
    const why = (r) => { console.warn(`[VaultConnect] fill blocked: ${r}`); return false; };
    if (!ev.isTrusted) return why('not a real user action');
    if (!menu?.isConnected) return why('list gone');
    if (Date.now() - menuShownAt < MIN_SHOWN_MS) return why('clicked too soon after the list appeared');
    if (!menuVisible) return why('list is covered or made transparent by the page');
    if (menu.checkVisibility && !menu.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return why('list is hidden');
    const set = (v) => v && v !== 'none';
    for (let n = host; n; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (Number(cs.opacity) < 1 || cs.visibility !== 'visible' || set(cs.filter)) return why('page hides our UI');
      // Moves or cuts our UI away without IntersectionObserver v2 noticing (Firefox has none).
      if (set(cs.transform) || set(cs.clipPath) || set(cs.maskImage) || set(cs.mask) || set(cs.translate) || set(cs.scale) || set(cs.rotate)) {
        return why('page moves or clips our UI');
      }
    }
    // The entry must be inside the window and the topmost element: at the click position, or for the
    // keyboard (no position) at the centre of the selected entry.
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1 || r.left < 0 || r.top < 0 || r.right > innerWidth || r.bottom > innerHeight) return why('list is outside the window');
    const [x, y] = ev.clientX || ev.clientY ? [ev.clientX, ev.clientY] : [r.left + r.width / 2, r.top + r.height / 2];
    if (document.elementFromPoint(x, y) !== host) return why('something covers the list');
    // Checks that also work without IntersectionObserver v2 (Firefox), for overlays that let clicks
    // through (pointer-events: none) and therefore escape elementFromPoint:
    const m = menu.getBoundingClientRect();
    const overlaps = (el) => { const r = el.getBoundingClientRect(); return r.right > m.left && r.left < m.right && r.bottom > m.top && r.top < m.bottom; };
    // 1. Anything in the browser's top layer (popover, modal dialog, fullscreen) is drawn above us.
    for (const sel of [':popover-open', 'dialog:modal', ':fullscreen']) {
      let found = [];
      try { found = [...document.querySelectorAll(sel)]; } catch { /* selector unsupported */ }
      if (found.some((el) => el !== host && overlaps(el))) return why('a page layer is drawn above the list');
    }
    // 2. Same z-index as ours but later in the document = drawn above us. We append our element last.
    for (let n = host.nextElementSibling; n; n = n.nextElementSibling) {
      if (overlaps(n) && getComputedStyle(n).display !== 'none') return why('page element placed above the list');
    }
    return true;
  }

  // ---------- UI ----------
  let host, root, keyBtn, menu, field, kind, hideTimer, items = [], sel = -1;

  function ensureUi() {
    if (host?.isConnected) return;
    host = document.createElement('vaultconnect-ui');
    // Inline !important beats page CSS like "vaultconnect-ui { opacity: 0 !important }".
    for (const [k, v] of Object.entries({
      all: 'initial', position: 'fixed', top: '0', left: '0', width: '0', height: '0', 'z-index': '2147483647',
      opacity: '1', visibility: 'visible', display: 'block', filter: 'none', transform: 'none', 'clip-path': 'none',
      'pointer-events': 'auto', 'mix-blend-mode': 'normal',
    })) host.style.setProperty(k, v, 'important');
    root = host.attachShadow({ mode: 'closed' });
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(CSS);
      root.adoptedStyleSheets = [sheet];
    } catch {
      const st = document.createElement('style'); st.textContent = CSS; root.append(st);
    }
    keyBtn = document.createElement('button');
    keyBtn.className = 'key';
    keyBtn.type = 'button';
    keyBtn.title = 'VaultConnect';
    keyBtn.innerHTML = KEY_SVG;
    keyBtn.hidden = true;
    // Keep focus in the page's field while interacting with our UI.
    keyBtn.addEventListener('mousedown', (e) => e.preventDefault());
    keyBtn.addEventListener('click', (e) => { if (e.isTrusted) menu?.isConnected ? closeMenu() : openMenu(); });
    root.append(keyBtn);
    document.documentElement.append(host);
  }

  function teardown() {
    closeMenu();
    host?.remove();
    host = null;
    field = null;
  }

  function place() {
    if (!field || !keyBtn) return;
    const r = field.getBoundingClientRect();
    const visible = r.width >= 60 && r.height >= 18 && r.bottom > 0 && r.top < innerHeight;
    keyBtn.hidden = !visible;
    if (!visible) { closeMenu(); return; }
    keyBtn.style.left = `${Math.round(r.right - 22 - 6)}px`;
    keyBtn.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
    if (menu) {
      const w = Math.min(320, Math.max(240, r.width));
      menu.style.width = `${w}px`;
      menu.style.left = `${Math.round(Math.max(8, Math.min(r.left, innerWidth - w - 8)))}px`;
      const below = r.bottom + 6;
      const h = menu.offsetHeight || 120;
      menu.style.top = `${Math.round(below + h > innerHeight - 8 ? Math.max(8, r.top - h - 6) : below)}px`;
    }
  }

  const onViewport = () => place();
  function showKey(el, k) {
    ensureUi();
    field = el;
    kind = k;
    keyBtn.hidden = false;
    place();
    addEventListener('scroll', onViewport, { capture: true, passive: true });
    addEventListener('resize', onViewport, { passive: true });
  }

  function hideKey() {
    closeMenu();
    if (keyBtn) keyBtn.hidden = true;
    field = null;
    removeEventListener('scroll', onViewport, { capture: true });
    removeEventListener('resize', onViewport);
  }

  function closeMenu() {
    io?.disconnect();
    io = null;
    menu?.remove();
    menu = null;
    items = [];
    sel = -1;
  }

  function entry(cls, name, sub, onPick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `item ${cls}`;
    const n = document.createElement('span'); n.className = 'n'; n.textContent = name;
    b.append(n);
    if (sub) { const u = document.createElement('span'); u.className = 'u'; u.textContent = sub; b.append(u); }
    b.addEventListener('mousedown', (e) => e.preventDefault());
    b.addEventListener('click', (e) => { if (safeToFill(e, b)) onPick(); });
    items.push({ el: b, onPick });
    return b;
  }

  async function openMenu() {
    if (!field) return;
    const target = field;
    const data = await ask('page:matches', { kind });
    if (!data || target !== field) return;
    closeMenu();
    menu = document.createElement('div');
    menu.className = 'menu';
    menu.setAttribute('role', 'listbox');
    menu.addEventListener('mousedown', (e) => e.preventDefault());
    if (kind === 'new') {
      menu.append(entry('gen', 'Generate strong password', 'Fills the new password fields', () => generate()));
      if (data.items.length) menu.append(Object.assign(document.createElement('div'), { className: 'sep' }));
    }
    if (data.locked) {
      const m = document.createElement('div'); m.className = 'msg'; m.textContent = 'VaultConnect is locked'; menu.append(m);
    }
    for (const it of data.items) {
      menu.append(entry('', it.name || '(no name)', kind === 'otp' ? 'one-time code' : it.username || '', () => fillWith(it.id)));
    }
    menu.append(Object.assign(document.createElement('div'), { className: 'sep' }));
    const foot = document.createElement('div');
    foot.className = 'foot';
    const open = document.createElement('button'); open.type = 'button'; open.textContent = data.locked ? 'Unlock VaultConnect' : 'Open VaultConnect';
    open.addEventListener('mousedown', (e) => e.preventDefault());
    open.addEventListener('click', (e) => { if (e.isTrusted) { ask('page:openPopup'); closeMenu(); } });
    const block = document.createElement('button'); block.type = 'button'; block.textContent = "Don't show on this site";
    block.addEventListener('mousedown', (e) => e.preventDefault());
    block.addEventListener('click', (e) => { if (e.isTrusted) { ask('page:block'); hideKey(); } });
    foot.append(open, block);
    menu.append(foot);
    root.append(menu);
    place();
    if (host.nextElementSibling) document.documentElement.append(host); // stay on top of later page elements
    menuShownAt = Date.now();
    trackVisibility(menu);
  }

  function highlight(i) {
    sel = i;
    items.forEach((x, j) => x.el.classList.toggle('sel', j === i));
  }

  async function fillWith(id) {
    closeMenu();
    field?.focus();
    await ask('page:fill', { id });
  }

  async function generate() {
    closeMenu();
    const r = await ask('page:generate');
    if (!r?.password || !field) return;
    const scope = scopeOf(field);
    const targets = pwFields(scope).filter((p) => (p.autocomplete || '').toLowerCase() !== 'current-password' && !/current|old|alt/i.test(hintText(p)));
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    for (const p of targets.length ? targets : [field]) {
      setter.call(p, r.password);
      p.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      p.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
    }
    field.focus();
  }

  // ---------- events ----------
  let infoCache = null;
  async function pageInfo() {
    if (infoCache && Date.now() - infoCache.at < 5000 && infoCache.url === location.href) return infoCache.data;
    const data = await ask('page:info');
    // Short cache; none while locked, so the key appears right after unlocking.
    infoCache = data && !data.locked ? { at: Date.now(), url: location.href, data } : null;
    return data;
  }

  document.addEventListener('focusin', async (e) => {
    const el = e.composedPath?.()[0] ?? e.target;
    if (el === field) return;
    const k = kindOf(el);
    if (!k) return;
    clearTimeout(hideTimer);
    const info = await pageInfo();
    if (!info?.key || document.activeElement !== el && el.getRootNode()?.activeElement !== el) return;
    if (k === 'new' || info.hasMatches) showKey(el, k);
  }, true);

  document.addEventListener('focusout', (e) => {
    if ((e.composedPath?.()[0] ?? e.target) !== field) return;
    clearTimeout(hideTimer);
    hideTimer = setTimeout(hideKey, 120);
  }, true);

  // Keys from the page itself (dispatchEvent) are ignored completely: a page must not open the list or
  // choose an entry, and then wait for the user's next real Enter.
  document.addEventListener('keydown', (e) => {
    if (!e.isTrusted || !field || (e.composedPath?.()[0] ?? e.target) !== field) return;
    if (e.altKey && e.key === 'ArrowDown') { e.preventDefault(); openMenu(); return; }
    if (!menu) return;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeMenu(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); highlight(Math.min(sel + 1, items.length - 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); highlight(Math.max(sel - 1, 0)); }
    else if (e.key === 'Enter' && sel >= 0) { e.preventDefault(); e.stopPropagation(); if (safeToFill(e, items[sel].el)) items[sel].onPick(); }
  }, true);

  document.addEventListener('mousedown', (e) => {
    if (menu && !e.composedPath().includes(host)) closeMenu();
  }, true);

  // ---------- save detection ----------
  let lastSent = { pw: null, at: 0 };
  function captureLogin(form) {
    if (!(form instanceof HTMLFormElement)) return; // never document: only a real form may hold the login
    const pws = pwFields(form).filter((p) => p.value);
    if (!pws.length) return;
    // Change-password forms: prefer the last field that is not the current password.
    const pw = [...pws].reverse().find((p) => (p.autocomplete || '').toLowerCase() !== 'current-password' && !/current|old/i.test(hintText(p))) ?? pws[0];
    if (lastSent.pw === pw.value && Date.now() - lastSent.at < 3000) return;
    const inputs = [...form.querySelectorAll('input')].filter(usable);
    let user = null;
    for (let i = inputs.indexOf(pws[0]) - 1; i >= 0; i--) {
      const el = inputs[i];
      if ((classify(el) === 'username' || classify(el) === 'text') && el.value) { user = el.value; break; }
    }
    lastSent = { pw: pw.value, at: Date.now() };
    ask('page:submit', { username: user, password: pw.value });
  }

  document.addEventListener('submit', (e) => { if (e.isTrusted || e.submitter) captureLogin(e.target); }, true);
  document.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    const b = e.target.closest?.('button, input[type=submit], [role=button]');
    if (!b) return;
    const form = b.form ?? b.closest('form');
    if (!form) return;
    const isSubmit = b.type === 'submit' || /log ?in|sign ?in|anmeld|einlog|continue|next|weiter|submit|save|speichern|register/i.test(b.textContent ?? b.value ?? '');
    if (isSubmit) captureLogin(form);
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.isTrusted && e.key === 'Enter' && e.target instanceof HTMLInputElement && e.target.form) {
      captureLogin(e.target.form);
    }
  }, true);
})();
