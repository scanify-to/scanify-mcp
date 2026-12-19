// Anonymous usage counts for the hosted server, so real agents can be told
// apart from tests and bots. Kept per day for 14 days, in memory (a restart
// starts the counts again; each event is also one line in the logs).
//
// What is counted: the app name an MCP client sends when it connects
// (clientInfo.name, such as "claude-code" or "cursor"), which tools are
// called, and whether each call came through the free tier, a signed-in
// Scanify account or the caller's own key. What is never kept: links, domains, keys or IP
// addresses. An IP is only hashed in memory for a day, to match a client's
// tool calls to the app name it connected with.
import crypto from 'node:crypto';

const KEEP_DAYS = 14;
const MATCH_MS = 24 * 60 * 60 * 1000;

const clean = s => String(s || '').toLowerCase().replace(/[^a-z0-9._ -]/g, '').trim().slice(0, 40) || 'unknown';
// "claude-code/1.2.3 (...)" -> "claude-code"
const agentFamily = ua => clean(String(ua || '').split(/[/\s]/)[0]);
const bump = (o, k, n = 1) => { o[k] = (o[k] || 0) + n; };

export function createUsage({ log = line => console.log(line), now = () => Date.now() } = {}) {
  const days = new Map();       // 'YYYY-MM-DD' -> counts
  const lastClient = new Map(); // hashed address -> { name, at }
  const hash = ip => crypto.createHash('sha256').update('scanify-usage|' + ip).digest('base64url').slice(0, 12);

  function today() {
    const key = new Date(now()).toISOString().slice(0, 10);
    if (!days.has(key)) {
      days.set(key, { connects: {}, calls: {}, via: {}, callsByApp: {}, limited: 0, users: new Set() });
      for (const k of [...days.keys()].sort().slice(0, Math.max(0, days.size - KEEP_DAYS))) days.delete(k);
    }
    return days.get(key);
  }

  // body: the JSON-RPC request (or batch). via: free | account | key.
  function record({ body, via, ip, userAgent, limited = false }) {
    const d = today();
    const who = hash(ip || 'unknown');
    const t = now();
    for (const m of Array.isArray(body) ? body : [body]) {
      if (!m || typeof m !== 'object') continue;
      if (m.method === 'initialize') {
        const app = clean(m.params?.clientInfo?.name) === 'unknown' ? agentFamily(userAgent) : clean(m.params?.clientInfo?.name);
        bump(d.connects, app);
        lastClient.set(who, { name: app, at: t });
        log(JSON.stringify({ usage: 'connect', app, via }));
      } else if (m.method === 'tools/call') {
        const seen = lastClient.get(who);
        const app = seen && t - seen.at < MATCH_MS ? seen.name : agentFamily(userAgent);
        const tool = clean(m.params?.name);
        bump(d.calls, tool);
        bump(d.via, via);
        bump(d.callsByApp, app);
        d.users.add(who);
        if (limited) d.limited++;
        log(JSON.stringify({ usage: 'call', tool, app, via, limited }));
      }
    }
    if (lastClient.size > 5000) {
      for (const [k, v] of lastClient) if (t - v.at > MATCH_MS) lastClient.delete(k);
    }
  }

  // What /stats shows: totals per day, newest first. No addresses, no links.
  function snapshot() {
    return {
      kept_days: KEEP_DAYS,
      note: 'Anonymous counts since the server last started. Apps are the names MCP clients send when they connect.',
      days: [...days.entries()].sort((a, b) => b[0].localeCompare(a[0])).map(([day, d]) => ({
        day,
        tool_calls: Object.values(d.calls).reduce((a, b) => a + b, 0),
        distinct_users: d.users.size,
        connects_by_app: d.connects,
        calls_by_app: d.callsByApp,
        calls_by_tool: d.calls,
        calls_by_route: d.via,
        stopped_by_free_limit: d.limited,
      })),
    };
  }

  return { record, snapshot };
}
