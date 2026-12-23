// A small client for the Scanify API (https://scanify.to/developers).
// Works without a key (limited per IP address); SCANIFY_API_KEY raises the limits.
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
export const VERSION = pkg.version;

// "42 seconds", "23 minutes", "4 hours 12 minutes": how long until a limit
// lifts, so an agent can tell its user, or wait, instead of retrying in a loop.
export function inWords(seconds) {
  const s = Math.max(1, Math.ceil(Number(seconds) || 0));
  const say = (n, unit) => `${n} ${unit}${n === 1 ? '' : 's'}`;
  if (s < 90) return say(s, 'second');
  const minutes = Math.ceil(s / 60);
  if (minutes < 90) return say(minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  return say(hours, 'hour') + (minutes % 60 ? ` ${say(minutes % 60, 'minute')}` : '');
}

export class ScanifyError extends Error {
  constructor(message, { status = 0, code = 'error' } = {}) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function createClient({
  baseUrl = process.env.SCANIFY_API_URL || 'https://scanify.to/api/v1',
  apiKey = process.env.SCANIFY_API_KEY || '',
  fetchImpl = globalThis.fetch,
  clientName = `scanify-mcp/${VERSION}`,
  extraHeaders = {},
} = {}) {
  const base = (baseUrl || 'https://scanify.to/api/v1').replace(/\/+$/, '');
  const headers = {
    ...extraHeaders,
    'X-Scanify-Client': clientName,
    'User-Agent': clientName,
    Accept: 'application/json',
    ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
  };

  // body: sent as JSON. bytes: a file, sent as it is, with its name.
  async function request(method, path, { query, body, bytes, name = 'file', timeoutMs = 20000, what = 'link' } = {}) {
    const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')) : '';
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(base + path + qs, {
        method,
        headers: bytes ? { ...headers, 'Content-Type': 'application/octet-stream', 'X-Filename': encodeURIComponent(name.slice(0, 255)) }
          : body ? { ...headers, 'Content-Type': 'application/json' } : headers,
        body: bytes || (body ? JSON.stringify(body) : undefined),
        signal: ctl.signal,
      });
    } catch (e) {
      throw new ScanifyError(e.name === 'AbortError'
        ? `Scanify did not answer in time. Treat the ${what} as unchecked.`
        : `Could not reach Scanify (${e.message}). Treat the ${what} as unchecked.`, { code: 'unreachable' });
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      const err = data?.error || {};
      let message = err.message || `Scanify answered HTTP ${res.status}.`;
      const wait = Number(err.retry_after ?? res.headers.get('retry-after'));
      if (res.status === 429 && wait > 0) message += ` It works again in ${inWords(wait)}; trying sooner will fail too.`;
      if (res.status === 429 && !apiKey) message += ' A free key (https://scanify.to/app#/developers) raises the limit; set it as SCANIFY_API_KEY.';
      throw new ScanifyError(message, { status: res.status, code: err.code || 'http_error' });
    }
    return data;
  }

  return {
    hasKey: !!apiKey,
    checkLink: (url, { visit } = {}) => request('GET', '/check', { query: { url, visit }, timeoutMs: 15000 }),
    checkLogin: (url, { brand, officialDomains, visit } = {}) =>
      request('POST', '/check/login', { body: { url, brand, official_domains: officialDomains, visit }, timeoutMs: 45000 }),
    checkPayment: (url, { merchant, officialDomains, visit } = {}) =>
      request('POST', '/check/payment', { body: { url, merchant, official_domains: officialDomains, visit }, timeoutMs: 45000 }),
    extract: text => request('POST', '/extract', { body: { text }, timeoutMs: 45000 }),
    // Just past the API's own limit for a file (50 s), so its answer about a slow scan arrives.
    checkFileUrl: (url, { visit } = {}) => request('POST', '/check/file', { body: { url, visit }, timeoutMs: 57000, what: 'file' }),
    checkFile: (bytes, name) => request('POST', '/check/file', { bytes, name, timeoutMs: 57000, what: 'file' }),
    checkQrUrl: imageUrl => request('POST', '/check/qr', { body: { image_url: imageUrl }, timeoutMs: 40000, what: 'QR code' }),
    checkQr: bytes => request('POST', '/check/qr', { bytes, timeoutMs: 40000, what: 'QR code' }),
    checkIp: ip => request('POST', '/check/ip', { body: { ip }, what: 'address' }),
    whereIs: ip => request('GET', '/ip', { query: { ip }, what: 'address' }),
    checkBreach: email => request('POST', '/check/breach', { body: { email }, timeoutMs: 45000, what: 'email address' }),
    reportOutcome: (checkId, outcome, comment) =>
      request('POST', '/report_outcome', { body: { check_id: checkId, outcome, comment }, timeoutMs: 15000 }),
  };
}

// Links in free text, for when no key is set (/extract needs one). Same idea
// as the server's extractor, kept simple: http(s) links and bare domains.
//
// The regex runs on one stretch of link characters at a time, and on at most
// its first 2,048: over a whole message, text such as "a.a.a.a..." made it
// backtrack so much that 100 KB held the server for seconds.
const LINK = /\bhttps?:\/\/[^\s<>"'()[\]{}]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:\/[^\s<>"'()[\]{}]*)?/gi;
const STRETCH = /[^\s<>"'()[\]{}]+/g;
export function findLinks(text, max = 5) {
  const s = String(text || '');
  const out = [];
  const seen = new Set();
  for (const run of s.matchAll(STRETCH)) {
    for (const m of run[0].slice(0, 2048).matchAll(LINK)) {
      if (s[run.index + m.index - 1] === '@') continue; // the domain of an email address
      const u = m[0].replace(/[.,;:!?)\]]+$/, '');
      const key = u.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(u);
      if (out.length >= max) return out;
    }
  }
  return out;
}
