// Packages the extension for the stores: dist/vaultconnect-<version>-chrome.zip and -firefox.xpi plus SHA256SUMS,
// straight from the sources (no copied folders). The project folder itself loads in both browsers (one manifest.json for both);
// each package gets that manifest without the other browser's keys. No dependencies.
// Usage: node tools/build.mjs
import { readFile, writeFile, rm, mkdir, readdir, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { deflateRawSync, crc32 } from 'node:zlib';
import { createHash } from 'node:crypto';

const root = new URL('..', import.meta.url).pathname;
const dist = join(root, 'dist');
const SHARED = ['_locales', 'icons', 'src', 'vendor', 'LICENSE', 'managed-schema.json'];

const base = JSON.parse(await readFile(join(root, 'manifest.json'), 'utf8'));
// `key` pins the extension id for unpacked installs only: the Chrome Web Store rejects it (the store assigns the
// id) and Firefox uses browser_specific_settings.gecko.id.
delete base.key;

/** Chrome Web Store: without Firefox's keys. */
function chromeManifest() {
  const m = structuredClone(base);
  delete m.browser_specific_settings;
  delete m.background.scripts;
  delete m.action.default_area;
  return m;
}

/** addons.mozilla.org: without Chrome's keys (Firefox runs the background as an event page). */
function firefoxManifest() {
  const m = structuredClone(base);
  delete m.minimum_chrome_version;
  delete m.background.service_worker;
  m.permissions = m.permissions.filter((p) => p !== 'offscreen'); // Firefox: the background clears the clipboard
  return m;
}

/** Every file a manifest points to; a package without one of them would not load. */
function referencedFiles(m) {
  const refs = [
    ...Object.values(m.icons ?? {}),
    ...Object.values(m.action?.default_icon ?? {}),
    m.action?.default_popup,
    m.background?.service_worker,
    ...(m.background?.scripts ?? []),
    m.options_ui?.page,
    m.storage?.managed_schema,
    m.default_locale && `_locales/${m.default_locale}/messages.json`,
  ];
  return refs.filter(Boolean);
}

async function walk(dir) {
  const out = [];
  for (const name of await readdir(dir)) {
    const p = join(dir, name);
    if ((await stat(p)).isDirectory()) out.push(...await walk(p));
    else out.push(p);
  }
  return out.sort();
}

/** Minimal ZIP writer (deflate), enough for browser extension packages. entries: [{ name, data }] */
function zip(entries) {
  const chunks = [], central = [];
  let offset = 0;
  for (const { name: n, data } of entries) {
    const name = Buffer.from(n);
    const comp = deflateRawSync(data, { level: 9 });
    const crc = crc32(data) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0, 6); local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10); local.writeUInt16LE(0x21, 12); // fixed date/time (reproducible builds)
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(comp.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26); local.writeUInt16LE(0, 28);
    chunks.push(local, name, comp);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0, 8); c.writeUInt16LE(8, 10);
    c.writeUInt16LE(0, 12); c.writeUInt16LE(0x21, 14); c.writeUInt32LE(crc, 16); c.writeUInt32LE(comp.length, 20); c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(name.length, 28); c.writeUInt32LE(offset, 42);
    central.push(c, name);
    offset += local.length + name.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, cd, end]);
}

await rm(dist, { recursive: true, force: true });
await mkdir(dist);
const files = [];
for (const p of SHARED) {
  const full = join(root, p);
  for (const f of (await stat(full)).isDirectory() ? await walk(full) : [full]) {
    files.push({ name: relative(root, f).split('\\').join('/'), data: await readFile(f) });
  }
}
const packages = [
  ['chrome', chromeManifest(), 'zip', files],
  ['firefox', firefoxManifest(), 'xpi', files.filter((f) => !f.name.startsWith('src/offscreen/'))], // Chrome only
];
const sums = [];
for (const [target, manifest, ext, entries] of packages) {
  const names = new Set(entries.map((e) => e.name));
  const missing = referencedFiles(manifest).filter((f) => !names.has(f));
  if (missing.length) throw new Error(`${target}: manifest.json references missing files: ${missing.join(', ')}`);
  const pkg = join(dist, `vaultconnect-${base.version}-${target}.${ext}`);
  const data = zip([{ name: 'manifest.json', data: Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`) }, ...entries]);
  await writeFile(pkg, data);
  sums.push(`${createHash('sha256').update(data).digest('hex')}  ${relative(dist, pkg)}\n`);
  console.log(`${target.padEnd(8)} ${relative(root, pkg)}  ${(data.length / 1024).toFixed(0)} KB`);
}
await writeFile(join(dist, 'SHA256SUMS'), sums.join(''));
console.log(`checksums dist/SHA256SUMS`);
