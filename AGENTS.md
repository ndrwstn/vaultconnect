# AGENTS.md

## Repo

- `origin` is the fork `ndrwstn/vaultconnect`; `upstream` is `mrwiora/vaultconnect` and is fetch-only.
- `dev` is the integration branch. PR branches are cut from `upstream/main` and carry only that PR's commits.
- This repo is the browser extension; the mobile apps are separate.

## Commands

- `node --test` — unit tests, no server.
- `node tests/run-e2e.mjs` — Chromium + Firefox against a throwaway Vaultwarden in Docker (~100 s).
- `node tests/run-e2e.mjs <suite> [...]` — selected suites.
- `node tools/build.mjs` — `dist/vaultconnect-<version>-chrome.zip` and `-firefox.xpi`.
- `nix build .#vaultconnect-xpi` / `nix build .#vaultconnect-chrome` — Nix packages (Node 24).
- `npm test` / `npm run e2e:all` — package aliases.

## PR requirements

- Keep Chrome/Chromium and Firefox working from the same sources; Safari stays best-effort and untested.
- Use browser and Node built-ins; ask before adding a dependency. `vendor/hash-wasm` and
  `vendor/public-suffix` are the only vendored code.
- Use `vault.example.org`, `vault.localhost`, or environment variables for server addresses.
  Keep credentials out of tracked files.
- Keep private data out of tracked files; commit a template and gitignore the real file.
- Keep `src/core/` free of extension APIs; browser-specific code stays where README
  "Browser differences" says.
- Bump `API_LEVEL` in `src/core/version.js` when page↔background messages change, and add
  the background handler and test (`tests/handlers.test.mjs`).
- Keep `manifest.json` and `package.json` versions in sync. Fork builds may use a fourth
  component (e.g. `0.1.2.1`).
- Call out security issues explicitly as a WARNING when reviewing code.

## Notes

- README is the source of truth for architecture, security model, browser differences,
  and test layout.
- Use one logical change per commit with conventional prefixes (`fix:`, `test:`, `docs:`, `chore:`).
- Run `node --test` before committing; run the relevant e2e suite for behavior changes.
