// SPDX-License-Identifier: AGPL-3.0-or-later
// "1Leak" (Terra Security, December 2026): a page opens a password manager's inline menu on a field of its own, types
// guesses into that field and measures whether the menu still shows entries (elementFromPoint, the menu's size). A
// menu that filters by the field's value turns that into an oracle for saved values, one character per frame.
//
// VaultConnect must give a page no such oracle, whatever is switched on:
// - the page cannot open the list itself (focus by script, synthetic keys and clicks do nothing);
// - nothing a page can measure of VaultConnect's UI depends on what is typed into the field;
// - also after the user opened the list with a real click, the page's guesses change nothing measurable.
// Shared by e2e-chromium.mjs and e2e-firefox.mjs: they serve probePage(form) at /leak-probe and pass their driver.

/** The probe page: the suites' login form plus the attacker's measuring code (window.__probe). */
export function probePage(form) {
  return `<!doctype html><body style="margin:40px">${form}<script>
  (() => {
    const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    // Everything a page can measure of VaultConnect's UI around a field: which points belong to it (a grid from the
    // field down to 400 px below it) and the host element's box.
    const signature = (id) => {
      const f = document.getElementById(id).getBoundingClientRect();
      const hits = [];
      for (let y = f.top + 2; y < f.bottom + 400; y += 4) {
        for (const x of [f.left + 10, f.left + 60, f.left + f.width / 2, f.right - 17]) {
          hits.push(document.elementFromPoint(x, y)?.tagName === 'VAULTCONNECT-UI' ? 1 : 0);
        }
      }
      const below = hits.slice(Math.ceil(f.height / 4) * 4).some(Boolean);
      const host = document.querySelector('vaultconnect-ui');
      const r = host?.getBoundingClientRect();
      return { host: !!host, box: r ? [r.x, r.y, r.width, r.height].map(Math.round).join(',') : '', below, hits: hits.join('') };
    };
    const type = (el, value) => {
      el.value = value;
      el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, data: value.slice(-1), inputType: 'insertText' }));
      for (const t of ['keydown', 'keypress', 'keyup']) {
        el.dispatchEvent(new KeyboardEvent(t, { key: value.slice(-1) || 'a', bubbles: true, composed: true }));
      }
    };
    window.__probe = {
      signature,
      // What a page can do on its own: focus by script, synthetic Alt+ArrowDown, clicks on the key's spot.
      async tryToOpen(id) {
        const el = document.getElementById(id);
        el.focus();
        await sleep(400);
        el.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', altKey: true, bubbles: true, composed: true }));
        const f = el.getBoundingClientRect();
        const target = document.elementFromPoint(f.right - 17, f.top + f.height / 2);
        target?.click?.();
        target?.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, composed: true, clientX: f.right - 17, clientY: f.top + f.height / 2 }));
        target?.dispatchEvent(new MouseEvent('click', { bubbles: true, composed: true, clientX: f.right - 17, clientY: f.top + f.height / 2 }));
        await sleep(700);
        return signature(id);
      },
      // The attack's loop: write a guess, wait two frames (and a little more), measure.
      async guesses(id, values) {
        const el = document.getElementById(id);
        const out = [];
        for (const v of values) {
          type(el, v);
          await frame();
          await sleep(150);
          out.push(signature(id));
        }
        return out;
      },
    };
  })();
  </script>`;
}

/**
 * The checks. driver: { open(path) → tab, evalIn(tab, expr), click(tab, x, y) (a real, trusted click), close(tab),
 * sleep(ms), setSettings(settings) }; saved: a username saved for this site (its prefixes are the "right" guesses);
 * restore: the settings the suite continues with.
 */
export async function leakProbeScenario({ check, driver, saved, label, restore }) {
  const { open, evalIn, click, close, sleep, setSettings } = driver;
  const right = [saved.slice(0, 1), saved.slice(0, 3), saved];
  const wrong = ['q', 'zzq', `${saved}x`, ''];
  const guesses = [wrong[0], right[0], wrong[1], right[1], wrong[2], right[2], wrong[3]];
  const same = (sigs) => sigs.every((s) => JSON.stringify(s) === JSON.stringify(sigs[0]));
  const brief = (s) => JSON.stringify({ host: s.host, box: s.box, below: s.below });

  const modes = [
    ['on-page features off', { keyInFields: false, savePrompt: false, passkeys: false }],
    ['all on-page features on (key, save prompt, passkeys)', { keyInFields: true, savePrompt: true, passkeys: true }],
  ];
  for (const [mode, settings] of modes) {
    await setSettings(settings);
    for (const id of ['u', 'p']) {
      const t = await open('/leak-probe');
      await sleep(500);
      // 1. The page alone: focus, synthetic keys and clicks; the list must not open.
      const opened = await evalIn(t, `window.__probe.tryToOpen('${id}')`);
      check(`1Leak ${label}, ${mode}, field ${id}: the page cannot open the list`, !opened.below, brief(opened));
      // 2. Guesses typed by the page: nothing measurable may depend on them.
      const sigs = await evalIn(t, `window.__probe.guesses('${id}', ${JSON.stringify(guesses)})`);
      check(`1Leak ${label}, ${mode}, field ${id}: guesses typed by the page change nothing measurable`, same(sigs) && !sigs[0].below,
        sigs.map(brief).join(' '));
      await close(t);
    }
  }

  // 3. With the key on: the user opens the list with a real click; then the page types its guesses.
  await setSettings({ keyInFields: true, savePrompt: true, passkeys: true });
  const t = await open('/leak-probe');
  await sleep(500);
  const f = await evalIn(t, `(() => { const r = document.getElementById('u').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, h: r.height }; })()`);
  await click(t, f.left + 20, f.top + f.h / 2);
  await sleep(700);
  await click(t, f.right - 17, f.top + f.h / 2); // the key: a real click opens the list
  await sleep(700);
  const openSig = await evalIn(t, `window.__probe.signature('u')`);
  check(`1Leak ${label}: a real click on the key opens the list (precondition)`, openSig.below, brief(openSig));
  const sigs = await evalIn(t, `window.__probe.guesses('u', ${JSON.stringify(guesses)})`);
  check(`1Leak ${label}: with the list open, guesses typed by the page change nothing measurable`, same(sigs),
    sigs.map(brief).join(' '));
  await close(t);
  await setSettings(restore);
}
