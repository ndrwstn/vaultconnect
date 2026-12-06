// SPDX-License-Identifier: AGPL-3.0-or-later
// Injected on demand with chrome.scripting.executeScript. Must be self-contained (it is serialised).
// The field classifier is also in src/content/page.js (a content script cannot import): keep both in sync.

export function fillPage(expectedOrigin, username, password, totp = null, customFields = []) {
  // The tab may have navigated between the user's click and injection.
  if (location.origin !== expectedOrigin) return { error: 'Page changed, fill aborted' };

  // Only fields a person can actually see: not hidden by an ancestor (opacity/visibility/display),
  // not tiny, not moved off the page. Hidden fields are a classic way to harvest autofilled passwords.
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 10 || r.height < 8) return false;
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0) return false; // off-screen to the left/top
    if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05;
  };
  const usable = (el) => !el.disabled && !el.readOnly && !el.hasAttribute('data-bwignore') && visible(el);
  // Why a field is not used (for the debug log when nothing could be filled; no values, no names).
  const skipped = (el) => {
    if (el.disabled) return 'disabled';
    if (el.readOnly) return 'read-only';
    if (el.hasAttribute('data-bwignore')) return 'ignored';
    const r = el.getBoundingClientRect();
    if (r.width < 10 || r.height < 8) return `size ${Math.round(r.width)}x${Math.round(r.height)}`;
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0) return 'off-screen';
    if (!visible(el)) return 'hidden by style';
    return 'usable';
  };
  // Field classification, first match wins (the same rules as the Android app's FormParser): a one-time code
  // field is recognised before anything else, so it is never taken for the username ("login_otp" is a code field).
  const OTP_WORDS = /(^|[^a-z])(otp|totp|2fa|mfa)([^a-z]|$)|one[-_ ]?time|onetime|verification[-_ ]?code|auth(entication)?[-_ ]?code|authenticator|security[-_ ]?code|sms[-_ ]?code|two[-_ ]?factor|bestätigungscode|sicherheitscode|einmal/;
  const CODE_WORD = /code|token|(^|[^a-z])pin([^a-z]|$)/;
  const NOT_CODE = /zip|post|plz|promo|coupon|voucher|gutschein|country|area|vorwahl|captcha/;
  const USER_WORDS = /user|e-?mail|(^|[^a-z])mail([^a-z]|$)|login|account|ident|benutzer|anmelde|kennung/;
  // An extra secret field (PIN, passcode) next to the password is not the password: it is never chosen as the
  // password, generated into or captured as one. "New password"/confirmation fields stay passwords, and a form
  // whose only password field is called "pin" (e.g. online banking) stays a password field too.
  const NEW_HINT = /new|confirm|repeat|register|signup|sign-up|create|neu|wiederhol/i;
  const PIN_WORDS = /(^|[^a-z])(pin|pincode|pin[-_ ]?code|passcode|pass[-_ ]?code)([^a-z]|$)/;
  const hintText = (el) => `${el.name} ${el.id} ${el.getAttribute('aria-label') ?? ''} ${el.placeholder ?? ''}`.toLowerCase();
  const pinHint = (el) => PIN_WORDS.test(hintText(el));
  const newHint = (el) => (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('new-password') || NEW_HINT.test(hintText(el));
  const formOf = (el) => el.form ?? el.closest?.('form') ?? null; // shadow roots have no el.form
  const rootOf = (el) => formOf(el) ?? el.getRootNode?.() ?? document; // shadow root, not just the document
  const otpish = (el) => (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('one-time-code') || OTP_WORDS.test(hintText(el));
  const primaryPassword = (el) => [...rootOf(el).querySelectorAll('input[type=password]')]
    .some((o) => o !== el && usable(o) && !pinHint(o) && !newHint(o) && !otpish(o));
  /** 'otp' | 'password' | 'extra' | 'username' | 'text' | null (not a field VaultConnect fills). */
  const classify = (el) => {
    const type = (el.getAttribute('type') ?? '').toLowerCase();
    const ac = (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/);
    const words = `${el.name} ${el.id} ${el.placeholder ?? ''} ${el.getAttribute('aria-label') ?? ''}`.toLowerCase();
    const numeric = type === 'number' || type === 'tel' || (el.getAttribute('inputmode') ?? '').toLowerCase() === 'numeric';
    const maxLen = el.maxLength > 0 ? el.maxLength : 0;
    if (ac.includes('one-time-code') || OTP_WORDS.test(words)) return 'otp';
    if (type !== 'password' && CODE_WORD.test(words) && !NOT_CODE.test(words) && (numeric || (maxLen >= 4 && maxLen <= 8))) return 'otp';
    if (type === 'password') return pinHint(el) && !newHint(el) && primaryPassword(el) ? 'extra' : 'password';
    if (!['text', 'email', 'tel', ''].includes(type)) return null;
    // "webauthn" marks the username field of a passkey sign-in (WebAuthn conditional mediation).
    if (ac.includes('username') || ac.includes('email') || ac.includes('webauthn') || type === 'email' || USER_WORDS.test(words)) return 'username';
    return 'text';
  };

  // Include inputs inside open shadow roots.
  const all = [];
  const walk = (root) => {
    for (const el of root.querySelectorAll('input')) all.push(el);
    for (const host of root.querySelectorAll('*')) if (host.shadowRoot) walk(host.shadowRoot);
  };
  walk(document);
  const inputs = all.filter(usable);

  const kinds = new Map(inputs.map((i) => [i, classify(i)]));
  const focused = document.activeElement instanceof HTMLInputElement && usable(document.activeElement) ? document.activeElement : null;
  const pwFields = inputs.filter((i) => kinds.get(i) === 'password');
  const pwField = focused && kinds.get(focused) === 'password' ? focused : pwFields.find((i) => i.autocomplete !== 'new-password') ?? pwFields[0] ?? null;
  // The username goes into a username field, or a plain text field when the form has none; never into a one-time
  // code field. The focused field is preferred under the same rule ("first name" next to an email field: no).
  const hasUserField = inputs.some((i) => kinds.get(i) === 'username');
  const userish = (el) => kinds.get(el) === 'username' || (kinds.get(el) === 'text' && !hasUserField);

  let userField = null;
  if (focused && focused !== pwField && userish(focused)) userField = focused;
  else if (pwField) {
    const scope = pwField.form ? inputs.filter((i) => i.form === pwField.form) : inputs;
    const before = scope.slice(0, scope.indexOf(pwField));
    userField = before.findLast((i) => kinds.get(i) === 'username') ?? before.findLast((i) => kinds.get(i) === 'text') ?? null;
  } else {
    userField = inputs.find((i) => kinds.get(i) === 'username') ?? null;
  }

  const setValue = (el, v) => {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, v);
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  };

  // One-time code: the focused code field, else the first one. Split inputs (one box per digit) get one digit each.
  let filledOtp = false;
  const otpFields = inputs.filter((i) => kinds.get(i) === 'otp');
  if (totp && otpFields.length) {
    const boxes = otpFields.filter((i) => i.maxLength === 1);
    if (boxes.length >= totp.length) {
      [...totp].forEach((d, i) => setValue(boxes[i], d));
    } else {
      setValue(focused && kinds.get(focused) === 'otp' ? focused : otpFields[0], totp);
    }
    filledOtp = true;
  }

  let filledUser = false, filledPw = false, filledExtra = false;
  if (userField && username) { setValue(userField, username); filledUser = true; }
  if (pwField && password) { setValue(pwField, password); filledPw = true; }

  // Extra secret fields (PIN/passcode): a custom field fills the page field whose id, name, aria-label or
  // placeholder equals its name (exact, case-insensitive, as Bitwarden matches custom fields). Only the ones the
  // classifier marked 'extra' are touched, and only in the chosen password's form: without that form nothing is
  // filled (a missing form is not permission to write into every other form on the page). What this extension
  // wrote is remembered per field, so the next fill of another login clears a stale PIN. A value the user changed
  // in between is theirs and stays.
  const custom = Array.isArray(customFields) ? customFields : [];
  const customFor = (el) => {
    const names = [el.id, el.name, el.getAttribute('aria-label') ?? '', el.placeholder ?? '']
      .filter((v) => typeof v === 'string' && v !== '').map((v) => v.trim().toLowerCase());
    return custom.find((f) => f?.name && names.includes(String(f.name).trim().toLowerCase())) ?? null;
  };
  const extraFields = inputs.filter((i) => kinds.get(i) === 'extra');
  const pwScope = pwField ? formOf(pwField) : null;
  const scoped = pwScope ? extraFields.filter((e) => formOf(e) === pwScope) : [];
  // In this extension's isolated world, not the page: survives further fills of the same document.
  const prevFilled = globalThis.__vaultconnectFilledExtras instanceof Map ? globalThis.__vaultconnectFilledExtras : new Map();
  const nextFilled = new Map(prevFilled);
  for (const el of scoped.slice(0, 3)) {
    const f = customFor(el);
    if (f?.value) { setValue(el, f.value); filledExtra = true; nextFilled.set(el, f.value); }
    else if (prevFilled.has(el)) {
      if (el.value === prevFilled.get(el)) setValue(el, ''); // still ours: a stale PIN from the previous login
      nextFilled.delete(el); // anything else is the user's value now
    }
  }
  for (const el of nextFilled.keys()) if (!el.isConnected) nextFilled.delete(el);
  globalThis.__vaultconnectFilledExtras = nextFilled;

  (pwField ?? userField ?? (filledOtp ? otpFields[0] : null))?.focus();
  // Found: which fields the page has (a field may be found but stay empty when the login has no value for it).
  const r = { user: filledUser, password: filledPw, otp: filledOtp, extra: filledExtra,
    found: { user: !!userField, password: !!pwField, otp: otpFields.length > 0, extra: extraFields.length > 0 } };
  if (!filledUser && !filledPw && !filledOtp && !filledExtra) {
    // Nothing filled: what the page had, for the debug log (type / kind / why skipped), and where it was.
    r.seen = all.filter((el) => !['hidden', 'submit', 'button', 'checkbox', 'radio', 'image', 'reset', 'file'].includes((el.getAttribute('type') ?? '').toLowerCase()))
      .slice(0, 12).map((el) => `${(el.getAttribute('type') || 'text').toLowerCase()}/${classify(el) ?? '-'}/${skipped(el)}`);
    r.frames = document.querySelectorAll('iframe').length;
    r.top = window === window.top;
  }
  return r;
}
