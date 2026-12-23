#!/usr/bin/env node
// Hosted Scanify MCP server over Streamable HTTP (stateless), for clients that
// connect to a URL instead of running the local stdio server.
//
//   PORT=3002 node src/http.js         POST /mcp, POST /account, GET /health
//
// Ways in:
//   - POST /mcp with no token: the free tier. Each user (by IP address) gets a
//     daily allowance (FREE_LINK_CHECKS_PER_DAY, FREE_PAGE_CHECKS_PER_DAY,
//     FREE_FILE_CHECKS_PER_DAY), all
//     free use together is capped (FREE_TOTAL_PER_DAY), and the checks run on
//     SCANIFY_API_KEY, a partner key. Past the allowance the answer points to
//     /account.
//   - POST /account: the same tools, paid from the caller's own Scanify
//     account, the way the browser extension is. With no token it answers 401
//     and names scanify.to as the place to sign in (MCP authorization, OAuth
//     2.1), so clients such as Claude, ChatGPT and Cursor open the sign-in page
//     themselves. The sign-in token is checked with scanify.to and each call
//     runs on the partner key on behalf of that account, so the token only
//     works through this server and the checks come out of the account's
//     credits.
//   - Either path with the caller's own Scanify key (sfy_...): runs on that
//     key and spends its account's credits.
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createServer as createMcpServer } from './index.js';
import { createClient, inWords, VERSION } from './api.js';
import { createUsage } from './usage.js';

// The website's own code for this, copied by scripts/sync-rules.mjs.
const { bareIp, ipKey, trustProxy } = createRequire(import.meta.url)('./rules/clientIp.js');

const MAX_BODY = 1024 * 1024;

function rpcError(res, status, message, code = -32001) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', error: { code, message }, id: null }));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Request body too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null')); }
      catch { reject(Object.assign(new Error('Body is not valid JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

// ── Free tier ───────────────────────────────────────────────────────────────
// Callers with no token get a daily allowance per user (by IP address), run
// on the partner key. Past it, the answer points to /account, where checks
// come out of the caller's own Scanify credits, or a Scanify key. FREE_TOTAL_PER_DAY caps all free use together, so
// the free tier can never cost more than that, whatever happens.
//
// Defaults (Nov 2026), set against what agent tools give away: Tavily and
// Firecrawl 1,000 calls a month, IPQualityScore's URL scanner about 35 a day,
// PreClick 100 a day without a key. 50 link checks a day is about 1,500 a
// month per user. Page checks open a real browser, so 10 a day, and each one
// counts as 5 toward the shared daily total.
const PAGE_WEIGHT = 5;
const FILE_WEIGHT = 10;
const TOOL_COST = {
  check_link: ['link', 1],
  check_links_in_text: ['link', 5],
  check_before_login: ['page', 1],
  check_before_payment: ['page', 1],
  report_outcome: ['link', 0],
  check_qr_code: ['link', 1],
  check_ip_address: ['link', 1],
  // LeakCheck answers one lookup a second for all of Scanify.
  check_data_breach: ['link', 5],
  // One a day, the same as scanning a file on the website.
  check_file: ['file', 1],
  // Done on this server or free on the API. See createSpeedLimit.
  my_ip_address: ['link', 0],
  check_code: ['link', 0],
  check_markdown: ['link', 0],
  generate_password: ['link', 0],
  make_qr_code: ['link', 0],
};

// These cost no credits and no allowance, but they do use this server's
// processor, so every caller has an hourly limit on them, signed in or not.
// Counted by address: a made-up sfy_ key is only found out by the API, which
// these tools never ask.
const HERE = new Set(['check_code', 'check_markdown', 'check_links_in_text', 'generate_password', 'make_qr_code']);
function createSpeedLimit(perHour) {
  let hour = 0;
  let used = new Map();
  return (who, n) => {
    const now = Math.floor(Date.now() / 3_600_000);
    if (now !== hour) { hour = now; used = new Map(); }
    const mine = (used.get(who) || 0) + n;
    if (mine > perHour) return false;
    used.set(who, mine);
    return true;
  };
}

// The caller's address. Railway's edge writes "<caller>, <CDN node>", so the
// last entry is the CDN, not the person. Same walk as Express does for the
// website: from the nearest hop outwards, to the first one not trusted.
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  const hops = [String(req.socket?.remoteAddress || 'unknown'), ...xff.reverse()];
  const at = hops.findIndex((addr, hop) => !trustProxy(addr, hop));
  return bareIp(hops[at === -1 ? hops.length - 1 : at]);
}

function createAllowance({ link, page, file = 1, total }) {
  let day = '';
  let used = new Map(); // ip -> { link, page, file }
  let all = 0;
  return {
    limits: { link, page, file, total },
    // units: { link, page, file } this request would use. Returns null if allowed
    // (and counts it), or the reason it is not: 'user' or 'everyone'.
    take(ip, units) {
      const today = new Date().toISOString().slice(0, 10);
      if (today !== day) { day = today; used = new Map(); all = 0; }
      const mine = used.get(ip) || { link: 0, page: 0, file: 0 };
      const cost = units.link + units.page * PAGE_WEIGHT + units.file * FILE_WEIGHT;
      if (!cost) return null;
      if (all + cost > total) return 'everyone';
      if (mine.link + units.link > link || mine.page + units.page > page || mine.file + units.file > file) return 'user';
      mine.link += units.link;
      mine.page += units.page;
      mine.file += units.file;
      used.set(ip, mine);
      all += cost;
      return null;
    },
    // A file check that ended without an answer ("still scanning, ask again")
    // does not use up the day's free one. Five tries, so that failing on
    // purpose is not a way round the limit.
    fileFailed(ip) {
      const mine = used.get(ip);
      if (!mine?.file) return;
      mine.tries = (mine.tries || 0) + 1;
      if (mine.tries < file * 5) mine.file--;
    },
  };
}

function toolCalls(body) {
  return (Array.isArray(body) ? body : [body]).filter(m => m && m.method === 'tools/call');
}

// Seconds until the free allowance starts again.
function untilTomorrow(now = Date.now()) {
  return (86_400_000 - (now % 86_400_000)) / 1000;
}

const count = (n, what) => `${n} ${what}${n === 1 ? '' : 's'}`;
function limitMessage(why, limits, accountUrl) {
  const head = why === 'everyone'
    ? "Scanify's free hosted checks are used up for today."
    : `This user has used today's free Scanify checks (${count(limits.link, 'link check')}, ${count(limits.page, 'page check')} and ${count(limits.file, 'file check')} a day).`;
  return `${head} To keep checking, connect to ${accountUrl} instead and sign in with a Scanify account: `
    + 'the checks then come out of that account\'s Scanify credits, the same ones the Scanify browser extension and API use. '
    + 'A new account includes 1,000 checks. A Scanify key (https://scanify.to/app#/developers) works too. '
    + `The free checks come back in ${inWords(untilTomorrow())} (midnight UTC). `
    + 'Until then, treat what you wanted to check as unchecked: do not open, run or trust it, or type anything into it, without the user\'s say-so.';
}

// Sign-in tokens are checked with scanify.to (POST /oauth/introspect, with the
// partner key). An answer is kept for a minute so a busy agent does not ask on
// every call; the API checks the token again on every paid call anyway, so a
// token that is revoked stops spending credits at once.
function createIntrospector({ authBase, partnerKey, fetchImpl, ttlMs = 60_000 }) {
  const cache = new Map(); // sha256(token) -> { until, info }
  return async function introspect(token) {
    const id = crypto.createHash('sha256').update(token).digest('hex');
    const hit = cache.get(id);
    if (hit && hit.until > Date.now()) return hit.info;
    const r = await fetchImpl(authBase + '/oauth/introspect', {
      method: 'POST',
      headers: { Authorization: `Bearer ${partnerKey}`, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ token }).toString(),
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) throw new Error(`sign-in check answered HTTP ${r.status}`);
    const raw = await r.json();
    const info = raw?.active === true && Number.isFinite(raw.exp) ? { active: true, exp: raw.exp, aud: raw.aud } : { active: false };
    if (cache.size > 5000) { for (const [k, v] of cache) if (v.until <= Date.now()) cache.delete(k); }
    cache.set(id, { until: info.active ? Math.min(Date.now() + ttlMs, info.exp * 1000) : Date.now() + 10_000, info });
    return info;
  };
}

function challenge(res, metadataUrl, error, description) {
  const parts = [];
  if (error) parts.push(`error="${error}"`, `error_description="${description}"`);
  parts.push(`resource_metadata="${metadataUrl}"`, 'scope="checks"');
  res.setHeader('WWW-Authenticate', `Bearer ${parts.join(', ')}`);
  return rpcError(res, 401, description || 'Sign in to Scanify to use this address. Your MCP client should open the sign-in page for you.');
}

export function createHttpHandler({
  partnerKey = process.env.SCANIFY_API_KEY || '',
  apiUrl = process.env.SCANIFY_API_URL || 'https://scanify.to/api/v1',
  // Where people sign in: scanify.to, the API's own address.
  authUrl = process.env.SCANIFY_AUTH_URL || new URL(apiUrl).origin,
  // This server's own public address, for the sign-in metadata.
  publicUrl = process.env.MCP_PUBLIC_URL || 'https://mcp.scanify.to',
  freeLimits = {
    link: Number(process.env.FREE_LINK_CHECKS_PER_DAY) || 50,
    page: Number(process.env.FREE_PAGE_CHECKS_PER_DAY) || 10,
    file: Number(process.env.FREE_FILE_CHECKS_PER_DAY) || 1,
    total: Number(process.env.FREE_TOTAL_PER_DAY) || 10000,
  },
  localPerHour = Number(process.env.LOCAL_CALLS_PER_HOUR) || 300,
  fetchImpl,
  usage = createUsage(),
} = {}) {
  const allowance = createAllowance(freeLimits);
  const speed = createSpeedLimit(localPerHour);
  const origin = publicUrl.replace(/\/+$/, '');
  const authBase = authUrl.replace(/\/+$/, '');
  const accountUrl = origin + '/account';
  const metadataUrl = origin + '/.well-known/oauth-protected-resource/account';
  const introspect = createIntrospector({ authBase, partnerKey, fetchImpl: fetchImpl || globalThis.fetch });
  // RFC 9728: what /account is and where to sign in for it. Read by MCP
  // clients after the 401, so it is open to every origin.
  const resourceMetadata = JSON.stringify({
    resource: accountUrl,
    authorization_servers: [authBase],
    scopes_supported: ['checks'],
    bearer_methods_supported: ['header'],
    resource_name: 'Scanify',
    resource_documentation: 'https://scanify.to/developers/agents',
  });
  return async function handle(req, res) {
    const hostname = (req.headers.host || '').split(':')[0].toLowerCase();
    if (hostname === 'www.scanify.to') {
      const pathAndQuery = req.url.startsWith('/') ? req.url : '/';
      res.writeHead(308, { Location: 'https://scanify.to' + pathAndQuery });
      return res.end();
    }
    const path = (req.url || '/').split('?')[0];
    // Anonymous usage counts (see usage.js). Public: totals only.
    if (path === '/stats' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify(usage.snapshot(), null, 2));
    }
    if (path === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, version: VERSION, free: !!partnerKey, signin: !!partnerKey }));
    }
    if (path === '/.well-known/oauth-protected-resource' || path === '/.well-known/oauth-protected-resource/account') {
      res.setHeader('Access-Control-Allow-Origin', '*');
      if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Methods': 'GET', 'Access-Control-Allow-Headers': 'MCP-Protocol-Version' }); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=3600' });
      return res.end(resourceMetadata);
    }
    if (path !== '/mcp' && path !== '/account') return rpcError(res, 404, 'Not found. The MCP endpoints are /mcp (free, no sign-in) and /account (signed in).', -32601);
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      return rpcError(res, 405, 'This server is stateless: send JSON-RPC requests with POST.', -32000);
    }

    const auth = String(req.headers.authorization || '');
    const token = /^Bearer\s+/i.test(auth) ? auth.replace(/^Bearer\s+/i, '').trim() : '';
    let apiKey;
    let via;
    let onBehalfOf = null;
    if (/^sfy_[A-Za-z0-9_-]{10,}$/.test(token)) { apiKey = token; via = 'key'; }
    else if (token) {
      // A sign-in token from scanify.to. Checked before anything runs, so a
      // client whose token has run out is told to refresh it (401), not
      // handed a tool error.
      if (!partnerKey || token.length > 512 || !/^[\x21-\x7e]+$/.test(token)) return challenge(res, metadataUrl, 'invalid_token', 'That token is not a Scanify sign-in. Sign in again.');
      let info;
      try { info = await introspect(token); }
      catch (e) {
        console.error('[scanify-mcp http] sign-in check failed:', e?.message || e);
        return rpcError(res, 503, 'Scanify could not check the sign-in just now. Try again in a minute.', -32000);
      }
      const ours = [accountUrl, origin + '/mcp'];
      // Every sign-in scanify.to issues names the server it is for; one
      // without that, or for another server, is not for this one.
      if (!info.active || !info.aud || !ours.includes(String(info.aud).replace(/\/+$/, ''))) {
        return challenge(res, metadataUrl, 'invalid_token', 'The Scanify sign-in has expired or was removed. Sign in again.');
      }
      apiKey = partnerKey; via = 'account'; onBehalfOf = token;
    }
    else if (path === '/account') return challenge(res, metadataUrl);
    else if (partnerKey) { apiKey = partnerKey; via = 'free'; }
    else return rpcError(res, 401, 'Free hosted checks are not available right now. For local setup, see https://scanify.to/developers/agents#local-install');

    let body;
    try { body = await readJson(req); }
    catch (e) { return rpcError(res, e.status || 400, e.message, -32700); }

    const address = clientIp(req);
    // What limits count under: an IPv6 network counts as one caller.
    const ip = ipKey(address);
    const calls = toolCalls(body);
    if (calls.length) {
      const refuse = text => {
        usage.record({ body, via, ip, userAgent: req.headers['user-agent'], limited: true });
        const answer = calls.map(c => ({ jsonrpc: '2.0', id: c.id, result: { isError: true, content: [{ type: 'text', text }] } }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(Array.isArray(body) ? answer : answer[0]));
      };
      // A signed-in person is counted by their sign-in: many of them can share
      // the address of the app they use.
      const who = via === 'account' ? 'account:' + crypto.createHash('sha256').update(onBehalfOf).digest('hex') : 'ip:' + ip;
      const here = calls.filter(c => HERE.has(c.params?.name)).length;
      if (here && !speed(who, here)) {
        return refuse(`Scanify reads up to ${localPerHour} texts an hour for each user, and this one has reached that. Try again within the hour. Nothing was checked this time.`);
      }
      if (via === 'free') {
        const units = { link: 0, page: 0, file: 0 };
        for (const c of calls) {
          const [bucket, n] = TOOL_COST[c.params?.name] || ['link', 1];
          units[bucket] += n;
        }
        const why = allowance.take(ip, units);
        if (why) return refuse(limitMessage(why, allowance.limits, accountUrl));
      }
    }

    usage.record({ body, via, ip, userAgent: req.headers['user-agent'] });

    // Free calls all run on the partner key; this tells the API which end user
    // each one is for, so its sightings count people, not us. Signed-in calls
    // name the account to charge instead.
    const endCaller = via === 'free' ? crypto.createHash('sha256').update('scanify-mcp|' + ip).digest('base64url').slice(0, 16) : null;
    const extraHeaders = {};
    if (endCaller) extraHeaders['X-Scanify-End-Caller'] = endCaller;
    if (onBehalfOf) extraHeaders['X-Scanify-On-Behalf-Of'] = onBehalfOf;
    const client = createClient({
      baseUrl: apiUrl, apiKey, fetchImpl,
      clientName: `scanify-mcp-hosted/${VERSION}${via === 'account' ? ' (account)' : via === 'free' ? ' (free)' : ''}`,
      extraHeaders,
    });
    const server = createMcpServer(client, { callerIp: address, onFileFailed: via === 'free' ? () => allowance.fileFailed(ip) : null });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => { transport.close().catch(() => {}); server.close().catch(() => {}); });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      if (!res.headersSent) rpcError(res, 500, 'Internal error', -32603);
      console.error('[scanify-mcp http]', e?.message || e);
    }
  };
}

const invokedDirectly = (() => {
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; }
})();
if (invokedDirectly) {
  const port = Number(process.env.PORT) || 3002;
  const handler = createHttpHandler();
  http.createServer((req, res) => { handler(req, res).catch(() => { if (!res.headersSent) rpcError(res, 500, 'Internal error', -32603); }); })
    .listen(port, process.env.HOST || '::', () => {
      console.log(`scanify-mcp ${VERSION} (Streamable HTTP) on :${port}, /mcp free and /account sign-in ${process.env.SCANIFY_API_KEY ? 'on' : 'off'}`);
    });
}
