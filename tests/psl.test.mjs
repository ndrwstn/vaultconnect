import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { PSL_TEXT } from '../vendor/public-suffix/list.js';
import { normalizeHost, isIp, publicSuffixLabels, registrableDomain, validRpId } from '../src/core/psl.js';

const RAW_SHA256 = 'e9de58df2a953240db833fd0a7d7c173ac75e5b3c09a69e93cd85ca0b76eeb2c';

test('the pinned public suffix list is the reviewed snapshot', () => {
  const raw = readFileSync(new URL('./fixtures/public_suffix_list.dat', import.meta.url));
  assert.equal(createHash('sha256').update(raw).digest('hex'), RAW_SHA256);
  const rules = raw.toString('utf8').split('\n').filter((l) => l.trim() && !l.trim().startsWith('//'));
  assert.equal(PSL_TEXT, rules.join('\n'));
});

test('host normalisation rejects non-host input and punycodes IDN', () => {
  assert.equal(normalizeHost(' Example.COM. '), 'example.com');
  assert.equal(normalizeHost('https://example.com'), null);
  assert.equal(normalizeHost('example.com:443'), null);
  assert.equal(normalizeHost('*.example.com'), null);
  assert.equal(normalizeHost('localhost'), 'localhost');
  assert.ok(isIp('127.0.0.1'));
  assert.equal(normalizeHost('例え.テスト'), 'xn--r8jz45g.xn--zckzah');
});

test('registrable domains use ICANN and private PSL rules', () => {
  assert.equal(registrableDomain('www.example.com'), 'example.com');
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
  assert.equal(registrableDomain('a.github.io'), 'a.github.io'); // private suffix
  assert.equal(registrableDomain('github.io'), null);
  assert.equal(registrableDomain('x.co.uk'), 'x.co.uk');
  assert.equal(registrableDomain('co.uk'), null);
  assert.equal(registrableDomain('bar.foo.ck'), 'bar.foo.ck'); // *.ck
  assert.equal(registrableDomain('www.ck'), 'www.ck'); // !www.ck exception
  assert.equal(registrableDomain('http://example.com'), null);
  assert.equal(registrableDomain('nom.br'), 'nom.br'); // base of *.nom.br is registrable
  assert.equal(registrableDomain('foo.nom.br'), null);
  assert.equal(registrableDomain('bar.foo.nom.br'), 'bar.foo.nom.br');
  assert.equal(registrableDomain('kawasaki.jp'), 'kawasaki.jp');
  assert.equal(registrableDomain('foo.kawasaki.jp'), null);
  assert.equal(registrableDomain('sch.uk'), 'sch.uk');
  assert.equal(registrableDomain('aivencloud.com'), 'aivencloud.com');
});

test('RP IDs are the host or its registrable domain only', () => {
  assert.equal(validRpId('example.com', 'login.example.com'), true);
  assert.equal(validRpId('example.com', 'a.b.example.com'), true);
  assert.equal(validRpId('b.example.com', 'a.b.example.com'), false);
  assert.equal(validRpId('github.io', 'a.github.io'), false);
  assert.equal(validRpId('a.github.io', 'a.github.io'), true);
  assert.equal(validRpId('co.uk', 'x.co.uk'), false);
  assert.equal(validRpId('x.co.uk', 'x.co.uk'), true);
  assert.equal(validRpId('localhost', 'localhost'), true);
  assert.equal(validRpId('localhost', 'app.localhost'), false);
  assert.equal(validRpId('127.0.0.1', '127.0.0.1'), true);
  assert.equal(validRpId('127.0.0.1', 'app.127.0.0.1'), false);
  assert.equal(validRpId('https://example.com', 'example.com'), false);
  assert.equal(validRpId('example.com:443', 'example.com'), false);
  assert.equal(validRpId('', 'example.com'), false);
});
