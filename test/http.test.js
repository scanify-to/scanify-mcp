// The hosted endpoint: the free tier and its limits, the signed-in /account
// address, callers' own keys, and which key each call runs on.
//
//   npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createHttpHandler } from '../src/http.js';

const SAFE = {
  url: 'https://github.com/x', final_url: 'https://github.com/x', recommendation: 'allow', risk_score: 0, risk_level: 'safe',
  summary: 'No red flags found', signals: [], redirects: { count: 0 }, domain: { name: 'github.com' },
};
const PAGE = {
  url: 'https://a.example/login', final_url: 'https://a.example/login', intent: 'login', recommendation: 'allow', safe_to_enter: true,
  advice: 'No red flags found.', brand: {}, warnings: [], notes: [], page: { checked: false }, link: { risk_level: 'safe', risk_score: 0, signals: [] },
};
const PUBLIC = 'https://mcp.example.test';
const ACCOUNT = PUBLIC + '/account';
// Sign-in tokens the fake scanify.to knows: good, expired, and one issued for another server.
const TOKENS = { 'tok-good-0000': { active: true, exp: Math.floor(Date.now() / 1000) + 3600, aud: ACCOUNT }, 'tok-other-aud': { active: true, exp: Math.floor(Date.now() / 1000) + 3600, aud: 'https://elsewhere.test/mcp' }, 'tok-no-aud-00': { active: true, exp: Math.floor(Date.now() / 1000) + 3600 } };
const introspections = [];

const seen = [];
const servers = [];
async function start(opts) {
  const fetchImpl = async (url, init) => {
    if (url === 'http://api.test/oauth/introspect') {
      const token = new URLSearchParams(init.body).get('token');
      introspections.push({ token, auth: init.headers.Authorization });
      if (opts.introspectDown) return new Response('{}', { status: 502 });
      return new Response(JSON.stringify(TOKENS[token] || { active: false }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    seen.push({ url, auth: init.headers.Authorization, client: init.headers['X-Scanify-Client'], end: init.headers['X-Scanify-End-Caller'], onBehalf: init.headers['X-Scanify-On-Behalf-Of'] });
    return new Response(JSON.stringify(url.includes('/check/') ? PAGE : SAFE), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const handler = createHttpHandler({ apiUrl: 'http://api.test/v1', publicUrl: PUBLIC, fetchImpl, ...opts });
  const server = http.createServer((req, res) => { handler(req, res); });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  return `http://127.0.0.1:${server.address().port}`;
}
test.after(() => servers.forEach(s => s.close()));

test('www permanently redirects the original request path and query for every method', async () => {
  const base = await start({});
  const path = '/developers/agents?tag=a%2Fb&tag=c%20d';
  for (const method of ['GET', 'HEAD', 'POST']) {
    const response = await new Promise((resolve, reject) => {
      const req = http.request(base + path, { method, headers: { Host: 'WWW.Scanify.to:443' } }, resolve);
      req.on('error', reject);
      req.end();
    });
    assert.equal(response.statusCode, 308);
    assert.equal(response.headers.location, 'https://scanify.to' + path);
    response.resume();
  }
  assert.equal((await fetch(base + '/health')).status, 200);
});

const PARTNER = { partnerKey: 'sfy_partnerkey000000' };

async function connect(base, { token, ip, path = '/mcp' } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (ip) headers['X-Forwarded-For'] = ip;
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(base + path), { requestInit: { headers } }));
  return client;
}
const link = (c, url = 'https://github.com/x') => c.callTool({ name: 'check_link', arguments: { url } });
const login = c => c.callTool({ name: 'check_before_login', arguments: { url: 'https://a.example/login', brand: 'Acme' } });

test('no key needed: free calls run on the partner key and name the end user', async () => {
  const base = await start(PARTNER);
  seen.length = 0;
  const c = await connect(base, { ip: '198.51.100.1' });
  const r = await link(c);
  await c.close();
  assert.match(r.content[0].text, /^ALLOW/);
  assert.equal(seen[0].auth, 'Bearer sfy_partnerkey000000');
  assert.match(seen[0].client, /\(free\)$/);
  assert.match(seen[0].end, /^[A-Za-z0-9_-]{16}$/);
});

test('each user gets their own daily allowance, then is pointed to the signed-in address', async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 2, page: 1, total: 1000 } });
  const a = await connect(base, { ip: '198.51.100.2' });
  assert.match((await link(a)).content[0].text, /^ALLOW/);
  assert.match((await link(a)).content[0].text, /^ALLOW/);
  const over = await link(a);
  assert.equal(over.isError, true);
  assert.match(over.content[0].text, /used today's free Scanify checks \(2 link checks and 1 page check a day\)/);
  assert.ok(over.content[0].text.includes(ACCOUNT), 'names the signed-in address');
  assert.match(over.content[0].text, /Scanify credits/);
  assert.doesNotMatch(over.content[0].text, /xpay|pay per check/i);
  assert.match(over.content[0].text, /treat the link as unchecked/);
  // Page checks have their own allowance.
  assert.match((await login(a)).content[0].text, /^ALLOW/);
  assert.equal((await login(a)).isError, true);
  await a.close();
  // Someone else still has theirs.
  const b = await connect(base, { ip: '198.51.100.3' });
  assert.match((await link(b)).content[0].text, /^ALLOW/);
  await b.close();
});

test('the allowance follows the address Railway adds, not one the caller writes', async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 1, page: 1, total: 1000 } });
  const a = await connect(base, { ip: '203.0.113.9' });
  await link(a);
  await a.close();
  const spoofed = await connect(base, { ip: '10.9.9.9, 203.0.113.9' });
  assert.equal((await link(spoofed)).isError, true);
  await spoofed.close();
});

test('all free use together is capped', async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 10, page: 10, total: 2 } });
  for (const ip of ['192.0.2.1', '192.0.2.2']) { const c = await connect(base, { ip }); await link(c); await c.close(); }
  const c = await connect(base, { ip: '192.0.2.3' });
  const r = await link(c);
  await c.close();
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /used up for today\. To keep checking, connect to https:\/\/mcp\.example\.test\/account/);
});

test('listing tools is free and never counted', async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 1, page: 1, total: 1 } });
  const c = await connect(base, { ip: '192.0.2.50' });
  for (let i = 0; i < 3; i++) assert.equal((await c.listTools()).tools.length, 5);
  assert.match((await link(c)).content[0].text, /^ALLOW/);
  await c.close();
});

test('the old xpay proxy secret is no longer a way in', async () => {
  const base = await start({ ...PARTNER, proxyToken: 'proxy-secret-123' });
  await assert.rejects(connect(base, { token: 'proxy-secret-123' }));
  assert.equal(introspections.at(-1).token, 'proxy-secret-123', 'treated as a sign-in token and refused by scanify.to');
});

const rpc = (base, path, headers = {}) => fetch(base + path, {
  method: 'POST',
  headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } }),
});

test('/account without a token asks the client to sign in at scanify.to', async () => {
  const base = await start(PARTNER);
  const r = await rpc(base, '/account');
  assert.equal(r.status, 401);
  const header = r.headers.get('www-authenticate');
  assert.match(header, /^Bearer /);
  assert.ok(header.includes('resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/account"'));
  const meta = await (await fetch(base + '/.well-known/oauth-protected-resource/account')).json();
  assert.equal(meta.resource, ACCOUNT);
  assert.deepEqual(meta.authorization_servers, ['http://api.test']);
  assert.deepEqual(await (await fetch(base + '/.well-known/oauth-protected-resource')).json(), meta);
});

test('a signed-in caller has no daily allowance and is charged through the partner key, on behalf of their account', async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 1, page: 1, total: 1 } });
  seen.length = 0;
  const c = await connect(base, { token: 'tok-good-0000', path: '/account' });
  for (let i = 0; i < 3; i++) assert.match((await link(c)).content[0].text, /^ALLOW/);
  assert.match((await login(c)).content[0].text, /^ALLOW/);
  await c.close();
  assert.equal(seen.length, 4);
  assert.ok(seen.every(s => s.auth === 'Bearer sfy_partnerkey000000' && s.onBehalf === 'tok-good-0000' && s.end === undefined && /\(account\)$/.test(s.client)));
  assert.ok(introspections.filter(i => i.token === 'tok-good-0000').every(i => i.auth === 'Bearer sfy_partnerkey000000'));
});

test('a sign-in token works on /mcp too, and is checked with scanify.to only once a minute', async () => {
  const base = await start(PARTNER);
  const before = introspections.filter(i => i.token === 'tok-good-0000').length;
  for (let i = 0; i < 2; i++) { const c = await connect(base, { token: 'tok-good-0000' }); await link(c); await c.close(); }
  assert.equal(introspections.filter(i => i.token === 'tok-good-0000').length - before, 1);
});

test('an expired or foreign sign-in gets 401 invalid_token so the client signs in again', async () => {
  const base = await start(PARTNER);
  for (const token of ['tok-expired', 'tok-other-aud', 'tok-no-aud-00']) {
    const r = await rpc(base, '/account', { Authorization: `Bearer ${token}` });
    assert.equal(r.status, 401);
    assert.match(r.headers.get('www-authenticate'), /error="invalid_token"/);
  }
});

test('when scanify.to cannot be reached, a sign-in is not mistaken for a bad one', async () => {
  const base = await start({ ...PARTNER, introspectDown: true });
  const r = await rpc(base, '/account', { Authorization: 'Bearer tok-unknown-1' });
  assert.equal(r.status, 503);
  assert.equal(r.headers.get('www-authenticate'), null);
});

test("a caller's own key is used for their checks, with no allowance", async () => {
  const base = await start({ ...PARTNER, freeLimits: { link: 1, page: 1, total: 1 } });
  seen.length = 0;
  const c = await connect(base, { token: 'sfy_callerkey1234567' });
  for (let i = 0; i < 2; i++) assert.match((await link(c)).content[0].text, /^ALLOW/);
  await c.close();
  assert.ok(seen.every(s => s.auth === 'Bearer sfy_callerkey1234567' && s.end === undefined));
});

test('a token that is neither a key nor a sign-in is refused', async () => {
  const base = await start(PARTNER);
  await assert.rejects(connect(base, { token: 'not-a-real-token' }));
});

test('without a partner key there is no free tier', async () => {
  const base = await start({ partnerKey: '' });
  const r = await fetch(base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
  assert.equal(r.status, 401);
  assert.match((await r.json()).error.message, /developers\/agents#local-install/);
});

test('health says which ways in are on', async () => {
  const base = await start(PARTNER);
  const r = await (await fetch(base + '/health')).json();
  assert.equal(r.free, true);
  assert.equal(r.signin, true);
  assert.equal(r.proxy, undefined);
});

test('the usage log counts apps, tools and routes, and keeps no links or addresses', async () => {
  const { createUsage } = await import('../src/usage.js');
  const lines = [];
  const usage = createUsage({ log: l => lines.push(l) });
  const base = await start({ ...PARTNER, freeLimits: { link: 2, page: 1, total: 1000 }, usage });
  const c = await connect(base, { ip: '203.0.113.77' }); // the test client calls itself "test"
  await link(c, 'https://secret-reset.example/reset?token=abc123');
  await link(c);
  await link(c); // over the free limit
  await c.close();
  const stats = await (await fetch(base + '/stats')).json();
  const today = stats.days[0];
  assert.equal(today.connects_by_app.test, 1);
  assert.equal(today.calls_by_app.test, 3);
  assert.equal(today.calls_by_tool.check_link, 3);
  assert.equal(today.calls_by_route.free, 3);
  assert.equal(today.stopped_by_free_limit, 1);
  assert.equal(today.distinct_users, 1);
  const everything = JSON.stringify(stats) + lines.join('\n');
  for (const secret of ['203.0.113.77', 'secret-reset', 'token=abc123', 'github.com']) {
    assert.ok(!everything.includes(secret), `"${secret}" must not appear`);
  }
});
