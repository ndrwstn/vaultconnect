import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { camelize, ApiError, VaultwardenApi, DeviceType } from '../src/core/api.js';

const device = { type: DeviceType.ChromeExtension, identifier: 'test-device', name: 'test' };

const listen = (handler) => new Promise((resolve, reject) => {
  const server = http.createServer(handler);
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => resolve(server));
});

const close = (server) => new Promise((resolve) => {
  server.closeAllConnections?.();
  server.close(resolve);
});

const portOf = (server) => server.address().port;

test('camelize handles Vaultwarden error bodies with empty keys', () => {
  const body = camelize(JSON.parse('{"Message":"Too many login requests","ValidationErrors":{"":["Too many login requests"]},"error":"","error_description":""}'));
  assert.equal(body.message, 'Too many login requests');
  assert.equal(new ApiError(429, body).message, 'Too many login requests');
});

test('API requests refuse redirects and never send the body to another origin', async (t) => {
  const received = [];
  const target = await listen((req, res) => {
    received.push({ method: req.method, url: req.url });
    req.resume();
    res.setHeader('content-type', 'application/json');
    res.end('{}');
  });
  const redirector = await listen((req, res) => {
    req.resume();
    res.writeHead(307, { location: `http://127.0.0.1:${portOf(target)}/leak` });
    res.end();
  });
  t.after(async () => {
    await close(redirector);
    await close(target);
  });

  const api = new VaultwardenApi({ baseUrl: `http://127.0.0.1:${portOf(redirector)}`, device });
  await assert.rejects(api.login('user@example.com', 'server-password-hash'), TypeError);
  assert.deepEqual(received, [], 'the redirect target must not receive the request');
});

test('API requests without a redirect still work', async (t) => {
  const server = await listen((req, res) => {
    req.resume();
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ kdf: 0, iterations: 600000 }));
  });
  t.after(() => close(server));

  const api = new VaultwardenApi({ baseUrl: `http://127.0.0.1:${portOf(server)}`, device });
  const pre = await api.prelogin('user@example.com');
  assert.equal(pre.kdf.kdfType, 0);
  assert.equal(pre.kdf.iterations, 600000);
});
