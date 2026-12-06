import { test } from 'node:test';
import assert from 'node:assert/strict';
import { uriMatches, sameSite } from '../src/core/match.js';

test('domain match: saved host and its subdomains only', () => {
  assert.ok(uriMatches('https://bank.com', null, 'https://bank.com/login'));
  assert.ok(uriMatches('https://bank.com', null, 'https://login.bank.com/'));
  assert.ok(uriMatches('https://www.bank.com', null, 'https://bank.com/'));
  assert.ok(uriMatches('bank.com', null, 'https://app.bank.com/'));
  assert.ok(!uriMatches('https://login.bank.com', null, 'https://evil.bank.com/'));
  assert.ok(!uriMatches('https://bank.com', null, 'https://notbank.com/'));
});

test('domain match: siblings under shared suffixes never match', () => {
  assert.ok(!uriMatches('https://bank.com.ng', null, 'https://evil.com.ng/'));
  assert.ok(!uriMatches('https://bank.com.ua', null, 'https://evil.com.ua/'));
  assert.ok(!uriMatches('https://myhome.duckdns.org', null, 'https://myhome-login.duckdns.org/'));
  assert.ok(!uriMatches('https://shop.myshopify.com', null, 'https://evil.myshopify.com/'));
  assert.ok(!sameSite('10.0.0.1', '1.10.0.0.1'));
});

test('public-suffix rules also cover less common shared suffixes', () => {
  assert.ok(!sameSite('foo.ck', 'bar.foo.ck')); // *.ck is a public suffix
  assert.ok(sameSite('bar.foo.ck', 'x.bar.foo.ck'));
  assert.ok(!sameSite('a.github.io', 'b.github.io'));
  assert.ok(sameSite('foo.github.io', 'x.foo.github.io'));
  assert.ok(!sameSite('amazonaws.com', 'execute-api.us-east-1.amazonaws.com')); // nested public suffix
  assert.ok(!sameSite('amazonaws.com', 'x.execute-api.us-east-1.amazonaws.com'));
  assert.ok(sameSite('amazonaws.com', 'foo.amazonaws.com'));
  assert.ok(!sameSite('nom.br', 'foo.nom.br'));
  assert.ok(sameSite('www.github.io', 'x.www.github.io'));
  assert.ok(sameSite('www.ck', 'x.www.ck'));
  assert.ok(sameSite('www.foo.ck', 'x.www.foo.ck'));
  assert.ok(sameSite('www.example.com', 'example.com'));
  assert.ok(sameSite('www.example.com', 'login.example.com'));
});

test('app URIs never match web pages', () => {
  assert.ok(!uriMatches('androidapp://com.amazon.mShop.android.shopping', null, 'https://android.shopping/'));
  assert.ok(!uriMatches('iosapp://com.bank.app', 1, 'https://com.bank.app/'));
});

test('insecure pages: plain http except this computer', async () => {
  const { isInsecurePage } = await import('../src/core/match.js');
  assert.ok(isInsecurePage('http://login.bank.com/'));
  assert.ok(!isInsecurePage('https://login.bank.com/'));
  assert.ok(!isInsecurePage('http://localhost:8080/'));
  assert.ok(!isInsecurePage('http://127.0.0.1/'));
  assert.ok(isInsecurePage('not a url'));
});

test('starts-with needs the same origin', async () => {
  assert.ok(uriMatches('https://bank.com/app', 2, 'https://bank.com/app/login'));
  assert.ok(!uriMatches('https://bank.com', 2, 'https://bank.com.evil.example/'));
  assert.ok(!uriMatches('https://bank.com', 2, 'https://bank.com@evil.example/'));
});

test('regular-expression rules are never a direct match, only a "pattern" that needs confirmation', async () => {
  const { entryMatches, entryMatchKind } = await import('../src/core/match.js');
  const e = { uris: [{ uri: 'https://bank.com', match: 4 }] };
  const evil = 'https://evil.example/#https://bank.com';
  assert.equal(entryMatches(e, evil), false);
  assert.equal(entryMatchKind(e, evil), 'pattern');
  assert.equal(entryMatchKind(e, 'https://other.example/'), null);
  assert.equal(entryMatchKind({ uris: [{ uri: 'https://bank.com', match: null }] }, 'https://bank.com/'), 'match');
});

test('regular expressions: only patterns with a bounded worst case run', async () => {
  const { safePattern } = await import('../src/core/match.js');
  const refused = [
    '^(.+)+X$', '(a|aa)*$', '((ab)*)+', '(\\w+\\s?)*$', '(a)\\1', '.*a.*b.*c', 'x{2,}y{3,}z+', 'a'.repeat(300),
    // nested repetition with only ? or {m,n} inside, polynomial blow-up
    '(..?)+#', '(.?.?.?.?)+#', '.{0,999}.{0,999}.{0,999}.{0,999}#', '(?:a?)+b', '(a{1,2}){5,}', '(a|b)+c',
    'a?a?a?a?a?a?aaaaaa', '^.*.*.*$', '.*.*', '(?=.*a)(?=.*b).*c', '(', '[abc', '*a', 'a**',
    // bounded ranges are wide, anchoring is per top-level alternative
    '^x|.{0,16}.{0,16}.{0,16}.{0,16}.*.*\\x00', '^x|.*.*#', '.{0,16}.{0,16}#', '^.{0,9}.{0,9}.{0,9}#',
    '^a|b.*c.*d', '(?:^a|.*b).*c',
  ];
  for (const p of refused) assert.ok(!safePattern(p), p);
  const allowed = [
    '^https://(www|app)\\.bank\\.com/', '^https://.*\\.bank\\.com/.*$', 'bank\\.(com|de)', '[(+*]+x',
    '\\d{3}-\\d{4}', '^https?://(www\\.)?example\\.com/', 'login', '^https://[^/]+\\.example\\.org/',
    '^https://a\\.example/.*|^https://b\\.example/.*', '(ab){3}.*x', 'a{2,3}.*b',
  ];
  for (const p of allowed) assert.ok(safePattern(p), p);
});

test('regular expressions: every accepted pattern stays fast on worst-case URLs (randomised)', async () => {
  const { safePattern } = await import('../src/core/match.js');
  let seed = 12345;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const atoms = ['.', 'a', 'b', '[a-z]', '[^#]', '\\w', '\\.', '/'];
  const quants = ['', '', '?', '*', '+', '{0,3}', '{0,16}', '{2,5}', '{1,999}', '{2}', '{40}', '*?', '{0,16}?'];
  const gen = (depth) => {
    let out = '';
    for (let n = 1 + rnd(6); n > 0; n--) {
      const r = rnd(10);
      let piece = r < 7 || depth > 2 ? atoms[rnd(atoms.length)] : r < 9 ? `(${gen(depth + 1)})` : `(${gen(depth + 1)}|${gen(depth + 1)})`;
      out += piece + quants[rnd(quants.length)];
    }
    return out;
  };
  const inputs = ['https://example.com/' + 'a'.repeat(2028), 'https://' + 'ab'.repeat(1020), 'https://x.com/' + 'a/'.repeat(1017)];
  let tried = 0, worst = 0, worstPattern = '';
  for (let k = 0; k < 8000 && tried < 600; k++) {
    const branch = () => (rnd(2) ? '^' : '') + gen(0);
    const p = (rnd(3) ? branch() : `${branch()}|${branch()}`) + '#';
    if (!safePattern(p)) continue;
    tried++;
    const re = new RegExp(p, 'i');
    for (const s of inputs) {
      const t0 = performance.now(); re.test(s); const dt = performance.now() - t0;
      if (dt > worst) { worst = dt; worstPattern = p; }
    }
  }
  assert.ok(tried >= 100, `only ${tried} accepted patterns`);
  assert.ok(worst < 250, `slowest accepted pattern ${worstPattern}: ${worst.toFixed(0)} ms`);
  if (process.env.VAULTCONNECT_SHOW_WORST) console.log(`slowest accepted: ${worstPattern} ${worst.toFixed(1)} ms of ${tried}`);
});

test('regular expressions share one time budget per lookup', async () => {
  const { matcherFor } = await import('../src/core/match.js');
  const url = 'https://example.com/' + 'a'.repeat(2028);
  const items = Array.from({ length: 200 }, () => ({ uris: [{ uri: '^.*a.*#', match: 4 }] }));
  const kind = matcherFor(url);
  const t0 = performance.now();
  for (const e of items) kind(e);
  assert.ok(performance.now() - t0 < 1000, `200 slow patterns took ${(performance.now() - t0).toFixed(0)} ms`);
  assert.equal(matcherFor('https://app.bank.com/x')({ uris: [{ uri: '^https://(www|app)\\.bank\\.com/', match: 4 }] }), 'pattern');
});

test('a saved host that is a public suffix never matches other sites', () => {
  for (const saved of ['https://com', 'https://www.com', 'https://co.uk', 'https://www.co.uk', 'https://gov.ua', 'https://github.io', 'https://www.duckdns.org']) {
    assert.ok(!uriMatches(saved, null, 'https://bank.com/'), saved);
    assert.ok(!uriMatches(saved, null, 'https://bank.co.uk/'), saved);
    assert.ok(!uriMatches(saved, null, 'https://x.github.io/'), saved);
    assert.ok(!uriMatches(saved, null, 'https://me.duckdns.org/'), saved);
  }
  // ordinary sites keep working, including under such suffixes
  assert.ok(uriMatches('https://bank.co.uk', null, 'https://login.bank.co.uk/'));
  assert.ok(uriMatches('https://me.github.io', null, 'https://me.github.io/app'));
  assert.ok(uriMatches('https://example.de', null, 'https://www.example.de/'));
  assert.ok(uriMatches('https://example.io', null, 'https://app.example.io/'));
});

test('this computer: localhost and its subdomains count as local', async () => {
  const { isLoopbackHost, isInsecurePage } = await import('../src/core/match.js');
  for (const h of ['localhost', 'vault.localhost', '127.0.0.1', '[::1]']) assert.ok(isLoopbackHost(h), h);
  for (const h of ['localhost.evil.com', 'notlocalhost', 'evil-localhost', '10.0.0.1']) assert.ok(!isLoopbackHost(h), h);
  assert.ok(!isInsecurePage('http://vault.localhost:8080/'));
  assert.ok(isInsecurePage('http://localhost.evil.com/'));
});
