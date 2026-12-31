<p align="center">
  <img src="icons/128.png" width="96" height="96" alt="VaultConnect logo">
</p>

<h1 align="center">VaultConnect</h1>

<p align="center">
  <b>A lightweight browser extension for Vaultwarden.</b><br>
  Logins and passkeys from your own server, filled on request.
</p>

<p align="center">
  Chrome · Chromium · Firefox &nbsp;|&nbsp; package under 500 KB &nbsp;|&nbsp; no framework, one dependency &nbsp;|&nbsp; AGPL-3.0<br>
  <a href="https://github.com/mrwiora/vaultconnect">github.com/mrwiora/vaultconnect</a>
</p>

---

VaultConnect is a browser extension for Vaultwarden that focuses on the everyday tasks of a password manager:
finding a login, filling it and saving new or changed credentials. It is designed for a small footprint (the
package stays under 500 KB) and a minimal attack surface: no framework, a single vendored dependency, no decrypted
data on disk and no scripts in web pages unless an on-page feature is explicitly enabled.

> VaultConnect is an independent project and is not affiliated with Bitwarden, Inc. or the Vaultwarden project.

## Features

| | |
|---|---|
| **Search and fill** | Search from the popup and fill with Enter, or fill the login for the current page with a keyboard shortcut. A one-time code field gets the login's current TOTP code (also split one-digit fields); a second secret field on the form (a PIN) gets the login's text or hidden custom field named like the field's `id` or `name` (never by its placeholder or label, which the page can word freely); only that custom field is handed to the page. |
| **Fast startup** | The popup loads about 35 KB of its own script. No script is injected into websites unless an on-page feature is enabled. |
| **Live sync** | Changes made on other devices appear in the browser within seconds. |
| **Organisations** | Organisations and collections, with read-only and hidden-password permissions enforced. |
| **Organize** | Settings → *Organize*: assign items to folders and collections by drag and drop, move items into, out of and between organisations, manage folders. A new login is placed right in the popup (*Change…*: search, owner, collections, an existing or a new folder); an existing one's *Organize…* opens the tab with it selected. |
| **Passkeys** | Create and use passkeys. They are stored in the vault in Bitwarden's format and are available in other Bitwarden clients. |
| **Two-step login** | Authenticator app (TOTP) or FIDO2 security key. |
| **Unlock with a security key** | Unlock with a FIDO2 security key and its PIN instead of the master password. |
| **Password generator** | Configurable length and character sets. |
| **Secure defaults** | No decrypted data on disk, clipboard cleared after copying, automatic lock, no "never lock" option. |

Optional features, disabled by default: a fill button inside login fields (only on sites with a stored login), a
save prompt on the toolbar icon for new or changed logins, and passkey support on websites.

Not supported: cards, identities, Send, SSO, importers.

## Getting started

**1. Install**

From the stores: VaultConnect is available in the **Chrome Web Store** (Chrome, Chromium, Edge, Brave, …) and on
**Firefox Add-ons** (addons.mozilla.org, Firefox 140 or later); search for *VaultConnect*.

From source (no build step: this folder is the extension, for both browsers):

- **Chrome / Chromium:** `chrome://extensions` → Developer mode → *Load unpacked* → this folder.
- **Firefox:** `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…* → `manifest.json` in this folder.

**Packages for the stores** (Node ≥ 22.2, no npm packages), run in the project folder:

```
node tools/build.mjs
```

This writes `dist/vaultconnect-<version>-chrome.zip`, `dist/vaultconnect-<version>-firefox.xpi` and
`dist/SHA256SUMS` (the `dist/` folder is cleared first; the build fails if a file named in `manifest.json` is
missing from a package). The version is taken from `manifest.json`; keep `version` in `manifest.json` and
`package.json` the same (three-part, e.g. `0.1.0`; fork builds may add a fourth component, e.g. `0.2.0.2`).

**Nix** (flake, XPI for Firefox-family browsers, Node 24 in the build):

```
nix build .#vaultconnect-xpi      # XPI at $out/vaultconnect.xpi, extid attribute
nix build .#vaultconnect-chrome   # Chrome Web Store zip
```

The flake exposes `packages.<system>.vaultconnect-xpi` (also `default`) and
`packages.<system>.vaultconnect-chrome`. In your own flake:

```nix
inputs.vaultconnect.url = "path:/path/to/vaultconnect"; # or github:<fork>/vaultconnect
inputs.vaultconnect.inputs.nixpkgs.follows = "nixpkgs";
```

With home-manager, the module installs the XPI into the enabled Firefox-family browser(s) — Firefox, LibreWolf
and Floorp, as provided by Home Manager/nixpkgs — and disables signature checks while the XPI is unsigned.
`vaultconnect.browsers` selects the browsers; when empty (the default), every supported browser with
`programs.<name>.enable = true` is used. `vaultconnect.installMethod` chooses how, resolved separately for each
selected browser:

- `policy` (default when home-manager installs the browser itself): the enterprise policy `ExtensionSettings`
  force-installs the XPI from the Nix store. No sideloading preference is changed; the user cannot remove it.
- `profile` (default with `programs.<browser>.package = null`): the XPI goes into each profile's `extensions/`
  directory, and `extensions.autoDisableScopes = 14` enables only that profile scope without asking. Add-ons placed
  in the user, application or system scope still need the user's confirmation (`0` would enable all of them).

```nix
imports = [ inputs.vaultconnect.homeModules.default ];

programs.firefox.enable = true;    # also programs.librewolf or programs.floorp
programs.firefox.package = null;   # keep a browser installed elsewhere (then: installMethod "profile")
vaultconnect.browsers = [ "firefox" ]; # optional: default uses every enabled supported browser
vaultconnect.install = true;       # profiles: vaultconnect.profiles = [ "default" ];
vaultconnect.allowUnsigned = true; # this XPI is unsigned: disables signature checks in managed profiles
```

`vaultconnect.install` installs the extension. Its settings come from the settings page, or from
`vaultconnect.managed` below for browser-managed values. Secrets (master password, tokens, security keys) are
never configured through Nix.

The flake builds an unsigned XPI, so it needs `vaultconnect.allowUnsigned = true;`; that switches off add-on
signature checks for the selected browser, not only for VaultConnect. Stock Firefox release builds ignore
`xpinstall.signatures.required`, so they need a signed `vaultconnect.package` or a build that allows unsigned
add-ons (LibreWolf and Firefox Developer Edition do). Prefer a signed build via `vaultconnect.package` (or your own
policy/signing flow) when sharing the module. Existing configurations that relied on the previous default must add
`vaultconnect.allowUnsigned = true;`; the module warns when the default unsigned XPI is used with signature checks
left on.

Without home-manager, use
`${inputs.vaultconnect.packages.${system}.vaultconnect-xpi}/vaultconnect.xpi` and install it yourself, for example
in the profile's `extensions/` directory with `xpinstall.signatures.required = false` and
`extensions.autoDisableScopes = 14`, or with the `ExtensionSettings` policy. `nix flake check` runs the unit tests and checks both packages.

**Managed settings** (browser policy, `storage.managed`):

The extension reads policy values at start-up. Managed settings are enforced (read-only in the settings page);
`blockedHosts` is added to the user's own list instead of replacing it. Values are never secrets: server,
email and non-secret preferences only.

Home-manager writes a per-user managed-storage manifest (Firefox: `~/Library/Application Support/Mozilla/ManagedStorage/`
on macOS and `~/.mozilla/managed-storage/` on Linux; LibreWolf and Floorp use the same layout with
`LibreWolf`/`.librewolf` and `Floorp`/`.floorp`) and the `3rdparty` policy when it wraps the selected browser:

```nix
vaultconnect.managed = {
  server = "https://vault.example.org";
  email = "user@example.org";
  lockMinutes = 30;
  blockedHosts = [ "example.com" ];
};
```

Supported keys: `server`, `email`, `lockMinutes` (0–1440), `clipboardSeconds` (0–3600), `liveSync`, `debugLog`,
`preferKeyUnlock`, `unlockOnStartup`, `blockedHosts`. Restart the browser after a change (Firefox reads managed
storage at start-up). `blockedHosts` is a union: policy entries cannot be removed in the settings page, and the
user's own entries survive removing the policy.

The per-user manifest is owned by the user (any program running as the user can change it, so it is a convenience,
not a security boundary); the `3rdparty` policy is the enforced variant for managed installs.
With `programs.<browser>.package = null` only the manifest is read: the policy is ignored. The extension never
writes managed values, so removing the policy restores the user's own settings.

While the browser gives no definitive answer (managed storage still starting, or a read fails), new logins
depend on whether this browser had a policy before (remembered in the extension's local storage): with one, they
are refused instead of falling back to an unmanaged server; without one, they proceed as on any ordinary install
and the policy is read again in the background. A successfully read, non-empty policy is also kept in browser
session storage, so a restarted background worker preserves enforcement while a later read fails. A definitive
empty answer (Chrome's `{}`, Firefox's "no manifest") means no policy and clears both.

`blockedHosts` entries may be written with international characters; they are compared in the ASCII (punycode)
form the browser uses for page addresses.

Without home-manager, use a Firefox `policies.json`:

```json
{
  "policies": {
    "3rdparty": {
      "Extensions": {
        "{3f6d1a52-7c4e-4f0b-9a8e-5b2d6c1e9f47}": {
          "server": "https://vault.example.org",
          "lockMinutes": 30,
          "blockedHosts": ["example.com"]
        }
      }
    }
  }
}
```

Chromium reads the same values from its enterprise policy under `3rdparty.extensions.<chrome-extension-id>`
(the store id, which differs from the Gecko id). Chrome validates the values against `managed-schema.json` and
applies changes without a restart; Firefox does not need the schema.

- **Linux:** a JSON file in `/etc/chromium/policies/managed/` (Chromium) or `/etc/opt/chrome/policies/managed/`
  (Chrome), for example `vaultconnect.json`:

  ```json
  {
    "3rdparty": {
      "extensions": {
        "<chrome-extension-id>": {
          "server": "https://vault.example.org",
          "lockMinutes": 30,
          "blockedHosts": ["example.com"]
        }
      }
    }
  }
  ```

- **Windows** (group policy or registry): `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<chrome-extension-id>\policy`,
  one value per key (`server` as REG_SZ, `lockMinutes` as REG_DWORD); `blockedHosts` as a subkey with values
  `1`, `2`, ... Microsoft Edge: `...\Policies\Microsoft\Edge\3rdparty\...`.
- **macOS:** a configuration profile for `com.google.Chrome.extensions.<chrome-extension-id>` with the same keys.

**2. Log in**

VaultConnect opens its settings. Enter your server's address and your email under **Server Login**, click **Log in**,
and type your master password in the window that appears. If your account uses two-step login, VaultConnect asks for
the code or the security key there.

**3. Use it**

| Shortcut | What it does |
|---|---|
| `Alt+Shift+U` | open VaultConnect |
| `Alt+Shift+L` | fill the login for this page (press again for the next match) |
| `Alt+Shift+K` | add a login (`Alt+N` inside the popup) |

The toolbar icon tells you the state: **grey** = not logged in, **yellow** = locked, **blue** = unlocked. A green
dot means live sync is connected.

<details>
<summary><b>More on installing</b> (Firefox permanently, updating, security keys)</summary>

- **Extension id:** fixed in the manifest (`akcobkeppmnfeociijgeoomhlljaapop`), so it does not depend on the folder
  you load VaultConnect from. Registrations of security keys stay valid when you move it. This applies to unpacked
  installs only: `tools/build.mjs` leaves `key` out of the packages (the Chrome Web Store rejects it and assigns its
  own id), so a store install has a different id and security keys for unlocking must be registered there again.
- **After code changes:** click *Reload* on the extensions page. VaultConnect's pages show a reload button themselves
  when the background is outdated.
- **Firefox, temporary add-on:** removed when Firefox restarts, and it gets a new internal id each time, so
  security keys for unlocking must be registered again.
- **Firefox, permanent:** release Firefox only installs add-ons signed by Mozilla. Either sign it yourself for
  free as an *unlisted* add-on (upload the `.xpi` at https://addons.mozilla.org/developers/ → *Submit a New
  Add-on* → *On your own*; change `browser_specific_settings.gecko.id` in `manifest.json` to your own id first), or use Firefox Developer
  Edition / Nightly / ESR with `xpinstall.signatures.required = false`.
- **Passkeys of a login:** the edit form lists them with account, website, creation date, key type and counter.
  The remove button marks a passkey; it is deleted with **Save** (only from the vault: remove it in the website's
  account settings as well).
  RP IDs must be the page's host itself or its registrable domain (eTLD+1), matching the URL standard.
  Intermediate subdomains are not independent registrable domains and are rejected. Password URI matching uses
  the same pinned Public Suffix List, so a saved host that is a public suffix never extends to sibling sites.
- **User verification for passkeys:** a website that asks for user verification gets it only after a fresh
  check: the passkey window asks for the master password or a registered security key, and only then sets the
  UV flag. Always for `userVerification: "required"`; for `"preferred"` (also the WebAuthn default when a site
  says nothing) while Settings → *Verify identity when a website prefers it* is on (the default). Switched
  off, such requests get user presence only (a click on the unlocked vault), and the UV flag stays clear.
- **Unlock with a security key:** Settings → *Unlock with security key* → **Add security key**. After that the
  locked popup asks for the key first; the master password always works too. In Firefox, unlocking (key or
  master password) always happens in a separate browser window, where Firefox shows its key and PIN prompt.
- **Something not working?** Settings → Advanced → *Debug log* records requests, sync and lock state, never
  secrets.

</details>

## Supported servers

VaultConnect is built and tested for **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (1.37, with the web
vault enabled, which the security-key two-step login needs).

Vaultwarden implements the Bitwarden API, so VaultConnect is expected to work with Bitwarden servers (cloud or
self-hosted) as well; this combination is currently untested. Known limitations:

- Accounts using Bitwarden's "V2" encryption are detected and rejected; this format is not supported yet.
- Additional sign-in checks that Vaultwarden does not use (such as new-device verification by email) are not
  implemented.

Feedback from Bitwarden server deployments is welcome.

## Comparison with the Bitwarden extension

The Bitwarden extension covers a much wider feature set and every Bitwarden-compatible server. VaultConnect covers
logins and passkeys with considerably less code and keeps less data on disk and in web pages.

Overview (Bitwarden 2026.10.2 from the Chrome Web Store compared with VaultConnect 0.1.0):

| | Bitwarden extension | VaultConnect |
|---|---|---|
| Installed size | 94.7 MB | 0.44 MB |
| Script loaded to open the popup | 7.3 MB | 35 KB plus shared modules |
| Script in every page you visit | yes, in every frame | none by default |
| Vault cache on disk | decrypted vault, re-encrypted with a key held in memory only | none; only the server-encrypted vault |
| Access to all websites | always | only if you turn on an on-page feature |

Sizes were measured on the unpacked extensions; Bitwarden's behaviour was determined from its manifest and code.
No timings were measured, so the figures describe how much code is loaded, not runtime performance.

<details>
<summary><b>The full comparison</b> (API compatibility, security, size, performance)</summary>

**API compatibility**

| | Bitwarden extension | VaultConnect |
|---|---|---|
| Servers | Bitwarden cloud, self-hosted Bitwarden, Vaultwarden | built and tested for Vaultwarden (1.37); Bitwarden servers speak the same API and will most probably work, but are untested |
| Item types | logins, cards, identities, notes, SSH keys and newer types | logins only; other types are left untouched on the server and not shown |
| Login fields | all, including custom fields and attachments | name, username, password, TOTP, URIs, notes, favourite; folder, owner and collections when adding (popup) and in the settings' Organize tab; text and hidden custom fields fill matching extra fields (for example a PIN) but are not editable here; attachments and unknown fields are preserved |
| Organisations | full, including policies and enterprise features | collections with read-only / hidden-password permissions; moving personal items in; moving out (to personal or another organisation) as copy and delete, after an explicit confirmation; no policies |
| Folders | create, rename, delete, move | the same (Organize tab) |
| Encryption formats | AES-CBC-HMAC (type 2), RSA (3/4), and the new "V2" format (type 7, XChaCha20-Poly1305) | types 2 and 3/4; V2 accounts are detected and refused |
| Key derivation | PBKDF2, Argon2id | PBKDF2, Argon2id, with minimums and a downgrade check |
| Two-step login | all providers (authenticator, email, Duo, YubiKey OTP, security key, …) | authenticator app and security key |
| Other logins | SSO, login with device, passkey login | master password only |
| Passkeys on websites | yes | yes, same storage format (`fido2Credentials`), usable from both |
| Master password re-prompt (per item) | yes | yes: every view, copy, fill and passkey sign-in of such an item asks again (master password or security key); the flag is set in the web vault |
| Live sync | yes | yes (same notification hub) |
| Send, importers, emergency access, vault health reports | yes | no |

**Security**

| | Bitwarden extension | VaultConnect |
|---|---|---|
| Vault cache on disk | decrypted vault, re-encrypted with a key held in memory only | none; only the server-encrypted vault, decrypted in memory when needed |
| "Never lock" | offered; then the vault key is stored on disk without extra protection | not offered; longest option is "until the browser restarts" |
| Unlock without master password | PIN (can be kept on disk), biometrics through the desktop app | FIDO2 security key with its PIN (PRF); nothing short to guess |
| Server tokens on disk | unencrypted | encrypted with the vault key |
| Scripts in web pages | a small script in every frame of every page, which loads the autofill script (0.2–1.7 MB depending on settings) | none by default; opt-in key / save prompt (18 KB) and passkey scripts (8 KB), top frame only |
| Browser permissions | all sites always; also `tabs`, `webRequest`, `webNavigation`, `clipboardRead`, `notifications`, `idle`, `sidePanel`, `unlimitedStorage`, … | `storage`, `activeTab`, `scripting`, `alarms`, `clipboardWrite`, `offscreen`; the server's address at login; all sites only when an on-page feature is switched on |
| Reachable from websites | some files are web-accessible (passkey script, notification bar, images) | no web-accessible files |
| Third-party code | Angular, RxJS, Bitwarden's Rust SDK (WebAssembly) and more | hash-wasm for Argon2id (30 KB) and a pinned Public Suffix List, both vendored and checksummed |

**Size**

| | Bitwarden extension | VaultConnect |
|---|---|---|
| Installed (unpacked) | 94.7 MB (58.3 MB without source maps) | 0.44 MB |
| JavaScript | 17.9 MB | 0.32 MB |
| WebAssembly | 16.7 MB | embedded in hash-wasm's 30 KB |
| Translations | 20.8 MB, 64 languages | 26 KB, English |
| Package | – | 160 KB (0.2.0: 244 KB, of which 51 KB is the Public Suffix List; the budget is under 500 KB) |

**Performance** (what has to load; not timed)

| | Bitwarden extension | VaultConnect |
|---|---|---|
| Opening the popup | an Angular application, 7.3 MB of JavaScript | 35 KB of JavaScript plus shared modules |
| Background start | 3.5 MB script plus the SDK's WebAssembly | 200 KB including Argon2 |
| Every page you visit | autofill script injected into each frame, scanning for fields | nothing, unless an on-page feature is on |
| Finding logins | decrypts the vault into a cache | decrypts names and addresses at unlock; secrets when used |

</details>

## Security

Privacy policy: [PRIVACY.md](PRIVACY.md) — everything is stored on your own device; the only server is the
Vaultwarden server you choose.

- The master password is never stored. Only server-encrypted data is written to disk; the unlocked vault key is
  held in memory and discarded when the browser closes.
- Websites cannot access VaultConnect's pages. On-page features are opt-in; filling requires a genuine click on a
  visible list and only targets visible fields of the matching site.
- The save prompt (the "+") takes a login only from the form it was typed in or, for a login without a form, from
  the smallest section around its button that holds the password field (never the whole page, never a section that
  also holds a form). It offers the login only once it worked: the login form is gone within 10 seconds (a new page
  without one, or a single-page app removing it). A login form shown again after the submit means a failed login;
  nothing is offered. These signals come from the page, so they only spare wrong prompts: saving or updating a login
  always needs your click in the popup.
- The server's key-derivation settings are checked against minimums and against previously seen values
  (downgrade protection).
- The Vaultwarden server is trusted for organisations (organisation keys and shared items); VaultConnect does not
  attempt to detect a server that supplies incorrect organisation keys.
- URI checksums are verified when indexing modern items (items with a per-item key); a missing checksum is
  treated as tampering there. Legacy items without a per-item key may omit it. The checksum covers the URI text
  only: the match mode, and whole URI-and-checksum pairs on legacy items, remain outside this integrity check.
- Server tokens are stored encrypted with the vault key, so a copied browser profile cannot use them while
  VaultConnect is locked.
- Items flagged "master password re-prompt" (set in the web vault) require the master password or a security key
  for every action: viewing, copying a password or code, filling and passkey sign-in.

### Login and unlock

A security key plays two different roles, and the browser treats them differently:

| | **Login** (first time, or after logging out) | **Unlock** (account logged in, vault locked) |
|---|---|---|
| Server involved | yes | no |
| What decrypts the vault key | the master password (KDF → master key) | a secret from the security key (WebAuthn PRF) — or the master password |
| What the security key does | proves possession: **signs** the server's challenge (second factor) | **gives a secret** (hmac-secret) that decrypts the locally stored vault key |
| Key's PIN | not needed: a touch is enough (the server does not require user verification) | always needed: browsers return a PRF secret only after user verification |

```mermaid
sequenceDiagram
  participant V as VaultConnect
  participant S as Vaultwarden
  participant K as Security key
  rect rgba(128,128,128,0.08)
  Note over V,K: Login: master password + security key as second factor
  V->>V: master password → KDF → master key → password hash
  V->>S: token request (email, password hash)
  S-->>V: second factor required (WebAuthn challenge)
  V->>K: get assertion for the challenge
  K-->>V: signature (touch)
  V->>S: token request + signature
  S-->>V: tokens + vault key, encrypted for the master key
  V->>V: vault key = decrypt with the stretched master key
  end
  rect rgba(128,128,128,0.08)
  Note over V,K: Unlock with a security key (no server)
  V->>K: get assertion with PRF (salt), user verification required
  K-->>V: PRF secret (after the PIN)
  V->>V: wrapping key = HKDF(PRF secret) → decrypt the stored vault key
  end
```

Why the PIN cannot be skipped for unlocking: a signature cannot replace the secret (ECDSA signatures are
randomised and cover a counter and per-request data, so they never decrypt anything), and Chrome and Firefox
pass the PRF request on to the key only with user verification. Without it they leave the request out (checked
against a software key with `tests/softkey/`): a touch alone would let anyone with the key and a copy of the
browser profile decrypt the vault. The Android app talks to the key directly and can offer unlocking with a touch
(see VaultConnect Mobile).

## Development

Plain HTML, CSS and ES modules on the browser's own APIs: no framework, no bundler, no npm packages. The only
third-party code is hash-wasm for Argon2id and the pinned Public Suffix List used for WebAuthn RP IDs.

How the parts talk to each other:

```mermaid
flowchart LR
  subgraph ext["VaultConnect (one extension, both browsers)"]
    popup["Popup and VaultConnect windows<br>src/popup, src/keyadd, src/passkey"]
    settings["Settings page<br>src/options"]
    bg["Background<br>src/bg: main (message table), auth, store,<br>items, onpage, passkeys, status"]
    content["Content scripts<br>src/content (optional)"]
  end
  page["Web page"]
  local[("storage.local<br>encrypted vault, tokens, keys")]
  session[("storage.session<br>unlocked user key")]
  server[("Vaultwarden")]
  popup -- "runtime.sendMessage" --> bg
  settings -- "runtime.sendMessage" --> bg
  content -- "page:* / pk:* messages" --> bg
  bg -- "vaultChanged, connectionChanged<br>(only to open pages)" --> popup
  bg -- "scripting.executeScript (fill.js)" --> page
  content -- "shadow DOM key, passkey shim" --- page
  bg --> local
  bg --> session
  bg -- "REST /identity, /api" --> server
  server -- "live sync (SignalR WebSocket)" --> bg
```

<details>
<summary><b>Code structure</b></summary>

```
vaultconnect/
├── README.md  AGENTS.md  LICENSE
├── flake.nix            Nix package: XPI for Firefox-family browsers and Chrome zip; Node 24, no npm
├── managed-schema.json  managed-storage policy schema (Chrome validates it; Firefox ignores it)
├── manifest.json        one manifest for Chrome and Firefox (each ignores the other's keys)
├── _locales/<lang>/     all UI text (browser i18n)
├── icons/               toolbar icons (blue / grey / yellow), generated by tools/make-icons.py
├── vendor/              third-party code, each with LICENSE + VENDOR.md (version, source, checksum)
│   ├── hash-wasm/       Argon2id
│   └── public-suffix/   pinned Public Suffix List (WebAuthn RP ID validation)
├── src/
│   ├── core/            ① logic without extension APIs; also runs in Node for the unit tests
│   ├── bg/              ② background (Chrome service worker / Firefox event page)
│   ├── content/         ③ on-page key and "+"; passkey page script + bridge (only when enabled)
│   ├── popup/           ④ toolbar popup (also used as login / unlock window); login.js: password + two-step login
│   ├── options/         ④ settings page (tabs General / Organize; organize.js: drag and drop)
│   ├── passkey/         ④ window to confirm creating / using a passkey
│   ├── keyadd/          ④ window to add a security key for unlocking (register → activate if needed → done)
│   ├── ui/              ④ shared CSS, SVG icons, i18n and messaging for the pages
│   └── offscreen/       Chrome only: clears the clipboard (Firefox does it in the background)
├── tests/               unit tests (node --test) and end-to-end tests for Chromium and Firefox
├── docs/                screenshots with demo data; docs/store/: 1280×800 store images (tools/store-screenshots.mjs)
└── tools/               store packages (build.mjs → dist/*.zip, *.xpi), store images (store-screenshots.mjs), icon generator
```

**① `src/core/`: no extension APIs**

| File | Purpose | Built on |
|---|---|---|
| `crypto.js` | PBKDF2, HKDF, EncString encrypt/decrypt, RSA org keys, KDF limits | WebCrypto (`crypto.subtle`) |
| `argon2.js` | Argon2id (WebCrypto has none) | hash-wasm (vendored) |
| `api.js` | Vaultwarden REST: prelogin, token, 2FA, sync, ciphers | `fetch` |
| `account.js` | login and unlock, user and org keys | crypto.js |
| `keyunlock.js` | unlock with a security key: wraps the vault key with a key derived from the WebAuthn PRF output | WebCrypto HKDF |
| `vault.js` | decrypt and encrypt items, passkeys (`fido2Credentials`), password history, sharing to orgs | crypto.js |
| `msgpack.js` | minimal MessagePack/SignalR decoder for live sync | own code |
| `fido2.js` | passkey authenticator: ES256 keys and signatures, CBOR, DER, authenticator data | WebCrypto ECDSA P-256 |
| `totp.js` | 2FA codes of stored logins | WebCrypto HMAC |
| `generator.js` | password generator | `crypto.getRandomValues` |
| `match.js` | matches a site to stored URIs | `URL` |
| `version.js` | API level shared by pages and background | |
| `managed.js` | validates and merges managed (enterprise policy) settings | |
| `env.js` | which browser VaultConnect runs in (for the few differences) | `navigator.userAgent` |

**② `src/bg/`: background, the only place with extension privileges**

| File | Purpose | Browser APIs |
|---|---|---|
| `main.js` | message table, keyboard commands, auto-lock, start-up wiring | `runtime`, `commands`, `alarms` |
| `store.js` | state, settings, sync, search index | `storage.local` (encrypted only), `storage.session` (keys, RAM) |
| `managed.js` | cached `chrome.storage.managed` read, change notifications | `storage.managed` |
| `items.js` | list, view, save, delete, fill | `tabs`, `scripting.executeScript` |
| `organize.js` | folders (move, create, rename, delete), collections, moving into, out of and between organisations | via core |
| `fill.js` | function injected to fill visible fields of the expected origin | DOM |
| `live.js` | live sync via the notification hub | `WebSocket` |
| `onpage.js`, `loginresult.js` | registers the on-page script for allowed sites only; "+" saves, offered once the login worked | `scripting.registerContentScripts`, `scripting.executeScript`, `permissions` |
| `passkeys.js` | passkey requests from sites: checks origin/rpId, opens the confirm window, signs | `windows`, `tabs` |
| `debug.js` | optional, redacted debug log | `storage.session` |
| `auth.js` | login, two-step login, remember device, unlock, security keys, lock/logout | WebCrypto via core |
| `status.js` | live sync, connection status pushed to pages, toolbar icon | `action`, `WebSocket` |
| `reprompt.js` | master password re-prompt: checks the confirmation, one-time grant per item and action | via `auth.js` |
| `clipboard.js`, `startup.js` | clipboard clearing; unlock prompt at browser start | `offscreen` (Chrome), `windows` |

**③ `src/content/`**: `passkey-page.js` runs in the page's world and hands `navigator.credentials` requests to
`passkey-bridge.js` (isolated world), which forwards them to the background; anything VaultConnect declines goes to
the browser unchanged. `page.js` (on-page key): closed Shadow DOM; the key follows its field and is shown only while the field rests (a moving field hides it and closes the list); clickjacking checks with IntersectionObserver v2 (Chrome),
`checkVisibility`, `elementFromPoint` and top-layer/element-order checks (both browsers). The page cannot open the
list (real clicks and keys only), and the list does not filter by what is typed in the field, so nothing a page can
measure depends on the field's value: no oracle for saved values as in "1Leak" (Terra Security, December 2026;
`tests/lib/leak-probe-scenario.mjs`, both browsers, with the on-page features off and all on).

**④ Pages**: plain HTML/CSS, SVG icons inline in `ui/icons.js`, text via `chrome.i18n`, messages to the
background via `runtime.sendMessage` (`ui/msg.js`). `ui/windows.js` opens every VaultConnect window (page and size in one
place) and is used by the background too. `ui/connection.js` shows the live-sync status, which the
background decides and pushes to open pages (`connectionChanged`); popup and settings render the same indicator. `ui/hwkey.js` runs the WebAuthn ceremonies for
"unlock with security key" (pages only: the background has no `navigator.credentials`). `ui/reprompt.js` asks for
the master password again for items that require it; `ui/form.js` handles master-password forms without submitting
them (so the browser's password manager does not offer to save the master password). `ui/placement.js` decides the
rows and choices of the popup's "Save to" for new items (no DOM, unit-tested); `bg/items.js` checks the result again on save.

**Browser differences** are kept in a few places: `manifest.json` (Chrome's service worker and Firefox's event
page side by side, Firefox's add-on id; `tools/build.mjs` leaves the other browser's keys out of each package),
`bg/clipboard.js` (offscreen document in Chrome, the background in Firefox), `bg/auth.js` (device type,
security-key relying party), `ui/windows.js`, `popup/popup.js`, `bg/startup.js` and `passkey/passkey.js` (Firefox
unlocks in a normal window, where its security-key and PIN prompt is shown), `options/options.js` (shortcut
hint) and `content/page.js` (IntersectionObserver v2 where available).

**Login** runs in a normal browser window (the popup UI at 800×600; the browser shows its own security-key and PIN prompt there as usual); the settings page only holds server URL and email.
The security-key step of a login uses Vaultwarden's own `webauthn-connector.html`, framed in that window (WebAuthn
is bound to the server's domain). Unlocking, including with a security key registered for VaultConnect, happens in the
toolbar popup.

**Development only:** tests and tools use Node built-ins only (`node:test`, `node:crypto` as reference
Argon2, `child_process` to drive Chromium via CDP and Firefox via WebDriver BiDi); `make-icons.py` uses the
Python standard library.

</details>

<details>
<summary><b>Rules for changes</b></summary>

- Prefer what the browser or Node already provides. A new third-party dependency needs a clear reason and is
  discussed before it is added.
- Third-party code is vendored (no CDN, no npm install at build time), pinned, checksummed in its
  `VENDOR.md` and covered by a test.
- `src/core/` stays free of extension APIs; extension APIs live in `src/bg/` (and the pages' messaging).
- Browser-specific code stays in the places listed above.
- Raise `API_LEVEL` in `src/core/version.js` whenever messages between pages and the background change. Unpacked
  extensions load new pages from disk while the old background keeps running; the level check makes outdated
  pages show a reload button instead of half-working.
- Every message a page sends needs a background handler (`tests/handlers.test.mjs` checks this).

</details>

<details>
<summary><b>Tests</b></summary>

```
node --test                              # unit tests, no server needed
```

The end-to-end tests drive real browsers (Chromium and Firefox, headless) against a Vaultwarden server:

```
node tests/run-e2e.mjs                    # all suites, local server, 4 at a time (about 100 s)
node tests/run-e2e.mjs chromium passkey   # a selection
node tests/run-e2e.mjs --jobs=2           # fewer browsers at once
```

By default the runner starts a **throwaway Vaultwarden** in Docker (`vaultwarden/server`, pinned in
`tests/lib/local-server.mjs`) on `https://vault.localhost` with a random port, creates a fresh account for every
suite (with two organisations, three collections and two logins) and removes everything afterwards. The login and
unauthenticated rate limits are lifted there, so the suites run in parallel without waiting. HTTPS uses a throwaway certificate authority
(2 days, made with `openssl`) that Node, Chromium and the Firefox test profile (`certutil` from NSS) trust for
the run. Needs: Docker, `openssl`, `certutil`, Chromium, Firefox. A suite that hangs is stopped after 5 minutes.

Several runs can run at the same time (two checkouts, two branches): each has its own container on its own port
(another one is tried when Docker reports the port taken), its own certificates, accounts and temporary folders,
and the browsers pick free debugging ports. Only the security-key suites (`softkey`, `softkey-firefox`) share a
device with the whole computer (`/dev/uhid`); they hold a lock file in the system's temporary directory, so a
second run waits for them. More runs at once mean more load: timing-sensitive checks fail more often.

Against a real server instead (one suite after the other, with pauses for its login rate limit and an automatic
retry in each suite, `tests/lib/ratelimit.mjs`):

```
cp tests/remote.env.example .local/remote.env      # once; fill in a test account (.local/ is git-ignored)
node tests/run-e2e.mjs --remote [suite …] [--pause=60]
node tests/e2e-chromium.mjs                        # a single suite, same configuration
```

Environment variables (`VAULTCONNECT_SERVER`, `VAULTCONNECT_EMAIL`, `VAULTCONNECT_PASSWORD`) take precedence over the file.

| File | Covers |
|---|---|
| `e2e-chromium.mjs` | main flows in Chromium: fill, add/edit/delete, organisations, live sync, on-page key, clickjacking, settings |
| `e2e-firefox.mjs` | main flows in Firefox |
| `e2e-webauthn.mjs`, `e2e-webauthn-firefox.mjs` | two-step login with a security key (virtual key; Firefox also with the login window losing focus) |
| `e2e-keyunlock.mjs`, `e2e-keyunlock-firefox.mjs` | registering a security key and unlocking with it (Firefox: virtual key over Marionette, built-in, no geckodriver) |
| `e2e-softkey.mjs`, `e2e-softkey-firefox.mjs` | registering a security key and unlocking with it through the browser's own key handling: a software FIDO2 key on USB HID (`softkey/`, soft-fido2) with a PIN typed into the browser's PIN dialog (browser UI on Xvfb, xdotool); also a wrong PIN first. Run one after the other at the end; skipped without `/dev/uhid` access, Xvfb or xdotool |
| `e2e-passkey.mjs`, `e2e-passkey-firefox.mjs` | passkeys against a local test site |
| `e2e-startup.mjs` | login through the UI, unlock prompt at browser start |
| `e2e-organize.mjs`, `e2e-organize-firefox.mjs` | Organize tab: drag and drop onto folders and collections, selections, moving into an organisation (confirmation, re-prompt), folder management, "Move to…", the popup's "Save to" for new items (search, new folder, collections, keyboard) and "Organize…" selecting the item (Firefox: drag started with real pointer actions, the drop dispatched by the test, as headless Firefox never ends a synthesized drag) |
| `e2e-managed-firefox.mjs` | managed settings from a managed-storage manifest (the browser runs with a temporary `HOME`): enforced and read-only, off-list values shown, international blocked hosts, logins pinned to the managed server |
| `e2e-passwords-firefox.mjs` | Firefox's password manager does not open its "save password" prompt for the master password |
| `e2e-reprompt.mjs`, `e2e-reprompt-firefox.mjs` | items that ask for the master password again (one confirmation per action) |
| `lib/` | shared: local server, extension copy, second client, Chromium (CDP) and Firefox (BiDi, Marionette) helpers, login retries, soft key and Xvfb helpers |
| `softkey/` | the software security key (Rust, soft-fido2 on Linux UHID); built on first use with `cargo`. Setup once: `/dev/uhid` and the key's `/dev/hidraw*` must be usable by the test user (group `uhid` via a udev rule, or ACLs) |

They create and delete their own items and never write credentials to disk. `e2e-webauthn` (and its Firefox
twin) adds a temporary security key to the account and removes it again; on a real server it refuses to run if
the account already has keys.

</details>

### Releases

Raise `version` in `manifest.json` and `package.json`, merge, then push a tag `X.Y.Z` (or `vX.Y.Z`) that matches
it, or create the release with that new tag on GitHub ("Draft a new release"):

```
git tag 0.2.0 && git push origin 0.2.0
```

A release created on GitHub gets the packages added to it. For a tag whose release exists without packages
already, run the workflow by hand: Actions → Release → "Run workflow" with the tag.

`.github/workflows/release.yml` then checks that the tag (without `v`) equals `manifest.json`'s version (and
`package.json`'s), runs `node --test` (not the Docker end-to-end suites), builds with `node tools/build.mjs` and
creates the GitHub Release with generated notes (or adds to the existing one) three files: the Chromium zip, the Firefox XPI and
`SHA256SUMS`. The packages are unsigned and are not uploaded to any store. The job uses only `actions/checkout`
and `actions/setup-node` (pinned to commit SHAs), the preinstalled `gh` and the built-in `GITHUB_TOKEN` with
`contents: write`.

## Licence

Copyright © 2026 the VaultConnect authors.

VaultConnect is free software under the **GNU Affero General Public License**, version 3 or (at your option) any later
version. It comes without any warranty. See [`LICENSE`](LICENSE).

`vendor/hash-wasm` is MIT-licensed and `vendor/public-suffix` is MPL-2.0 licensed (see their `LICENSE` files).
