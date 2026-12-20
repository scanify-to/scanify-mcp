// A small client for the Scanify API (https://scanify.to/developers).
// Works without a key (limited per IP address); SCANIFY_API_KEY raises the limits.
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
export const VERSION = pkg.version;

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

  async function request(method, path, { query, body, timeoutMs = 20000 } = {}) {
    const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')) : '';
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(base + path + qs, {
        method,
        headers: body ? { ...headers, 'Content-Type': 'application/json' } : headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: ctl.signal,
      });
    } catch (e) {
      throw new ScanifyError(e.name === 'AbortError'
        ? 'Scanify did not answer in time. Treat the link as unchecked.'
        : `Could not reach Scanify (${e.message}). Treat the link as unchecked.`, { code: 'unreachable' });
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      const err = data?.error || {};
      let message = err.message || `Scanify answered HTTP ${res.status}.`;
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
