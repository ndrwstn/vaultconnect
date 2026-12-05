# AGENTS.md

# OVERALL GUIDELINES - maintained by Owner
    
## Engineering principles 
        
- **Future-ready by default.** Every change you implement must be modular,
  cleanly separated, and secure. Structure code so that future changes are easy
  to add without rewriting what already exists. Prefer clear interfaces,
  minimal coupling, and sensible defaults.
- **Security is not optional.** Validate inputs, handle errors explicitly, and
  never expose secrets or credentials in code, that is subject to be commited.
  If you find in existing project a security issue - bring this up with a WARNING!
- **Privacy is not optional.** Solutions we design and work on are subject
  to be published. Do not include there private data. If such is needed,
  always create a template configuration file, fill the private data into a
  gitignored file.
  
## Planning — mandatory before any programming task
            
When the user requests a programming task, **do not start coding immediately.**
        
1. Read the existing `PLAN.md` in the project root (if it exists).
2. Create or update `PLAN.md` to reflect the requested task. Include:
   - **Goal:** what the user asked for, in your own words.
   - **Steps:** a numbered breakdown of what you will implement.
   - **Open questions:** anything you need clarified before starting.
3. Present the plan to the user and wait for confirmation before writing code.
4. As you complete steps, update `PLAN.md` to mark them done
   (e.g. `- [x] step`).
5. Keep `PLAN.md` up to date when requirements change mid-conversation.

## Coding principles

- if you have to decide for a programming language at the beginning of a project
  tell the user about the decision for one language and give him possiblities to weigthen
  the use of a language by himself.
- Use if possible always the possibilities of a programming language it ships 
  with instead of using a library
- If you have use a library, use as less as possible, focus on broadly used libraries
  that cover a lot of requirements at once.
- If you refactor code, do not leave a History Text at the place, where code has been removed.
  If the refactoring was due to some security issue, add the history text to a HISTORY.md

## Interfacing principles

- The user you are communicating with is an experienced Developer.
  Reduce your output to concrete formulations. If requested to explain something
  you can focus on technical in-depth explanations
- When giving command instructions, mark them with code blocks 
  ```
  code
  ``` 
  To make them clearly different from the text instructions

## Testing
    
- We like solutions, that can be tested. Especially Integration Testing.
  However if the task is complex to simulate ask the user about the plan to 
  implement for testing specifically.
        
## Backwards compatibility
        
- **We are in Developer Mode.** Do not preserve backwards compatibility unless
  the user explicitly asks for it.
- However, if a change you are about to make **breaks existing functionality**,
  warn the user clearly before proceeding. Explain what will break and why.
        
## Diagrams         
                    
- When visualising architecture, flows, or relationships, use **Mermaid**
  diagrams (in Markdown fenced code blocks with `mermaid` as language).
- Place diagrams in `PLAN.md`, `README.md`, or inline in your response —
  wherever they add the most clarity.

## Storage Location

- If you write helper scripts, never store something in /tmp/ - sessions might be continued after reboot and
  /tmp/* will be gone. Use /tmp/* only in case it is really temporary work - e.g. in the scripts you produce.

## Reviewing principles

- If you read code (explicitly also foreign code) and you find security issues, you highlight that specifically 
  
# PROJECT SPECIFIC GUIDELINES - maintained by LLM

Instructions for coding agents (and humans) working on VaultConnect. Background: `README.md` (structure, security,
tests).

## Project specifics

- **Every feature in both worlds.** A requested feature is built for the browser extension (Chrome and Firefox;
  Safari best effort, as far as it is supported) and for the mobile apps (currently Android; iOS later), unless
  the user limits it explicitly. Repositories: `vaultconnect` (extension) and `vaultconnect-mobile` (apps). Plan
  both parts together in `../PLAN.md` (the folder containing both repositories); a feature is done when it works and is tested in both.
- **Chrome and Firefox, always both.** Every feature must work in Chromium-based browsers and in Firefox, from
  the same sources (one `manifest.json`, the project folder loads in both). A change is only done when it works
  in both browsers; the end-to-end suites cover both (`node tests/run-e2e.mjs`). Where the browsers differ,
  detect the feature (`chrome.x?.y`) or use `src/core/env.js` (`IS_FIREFOX`), and keep such code in the places
  listed in the README ("Browser differences").
- **Safari: best effort, untested.** Prefer standard WebExtension APIs and feature detection, which keeps the
  door open for Safari. No Safari-specific code and no claim of support: packaging and testing a Safari
  extension needs macOS with Xcode, which this project does not have.
- **No dependencies without asking.** Browser built-ins (WebCrypto, WebAuthn, WebSocket, the extension APIs) and
  Node's standard library. The only vendored code is `vendor/hash-wasm` (Argon2id). Ask before adding anything.
- **Server addresses never in code or docs.** Real servers come from environment variables (tests: `--remote`);
  examples use `vault.example.org`-style names, local tests `vault.localhost`.
- **Trust model** (README, "Security in short"): the Vaultwarden server is trusted for organisations; still checked are KDF
  minimums and downgrades, the login salt, match types that widen filling, and everything web pages control.
- **Messages between pages and background:** raise `API_LEVEL` in `src/core/version.js` when they change; every
  message a page sends needs a background handler (`tests/handlers.test.mjs`).

## Before committing

- Unit tests: `node --test tests/` (every source file must parse, `tests/modules.test.mjs`).
- End-to-end: `node tests/run-e2e.mjs` (throwaway Vaultwarden in Docker, both browsers, about 100 s).
- Commit only with zero failures; one logical step per commit.
