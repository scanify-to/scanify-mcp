// Reads code, Markdown and the wording of messages. The rules for that are
// Scanify's own and are not in the public copy of this package. There, code and
// Markdown are sent to mcp.scanify.to, which reads them in memory, keeps
// nothing and sends back the answer.
import { existsSync } from 'node:fs';
import { ScanifyError, VERSION } from './api.js';
import { formatText, formatClues } from './format.js';

export const RULES_HERE = existsSync(new URL('./text.js', import.meta.url));
const rules = RULES_HERE ? await import('./text.js') : null;

const text = s => ({ content: [{ type: 'text', text: s }] });

// One call to the same tool on Scanify's hosted server. It needs no account.
export async function askScanify(tool, args, { fetchImpl = fetch, url = process.env.SCANIFY_MCP_URL || 'https://mcp.scanify.to/mcp', timeoutMs = 20000 } = {}) {
  let body;
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'User-Agent': `scanify-mcp/${VERSION}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: args } }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    body = await res.json();
  } catch { throw new ScanifyError('Scanify could not be reached, so this text was not read. Try again in a moment.', { code: 'unreachable' }); }
  const said = (body?.result?.content || []).filter(c => c?.type === 'text' && typeof c.text === 'string').map(c => c.text).join('\n');
  if (!said) throw new ScanifyError('Scanify gave no answer, so this text was not read. Try again in a moment.', { code: 'no_answer' });
  return { ...text(said.slice(0, 20000)), ...(body.result.isError ? { isError: true } : {}) };
}

export function createReader({ rulesHere = RULES_HERE, ask = askScanify } = {}) {
  return {
    rulesHere,
    code: async code => (rulesHere ? text(formatText(await rules.checkText(code, 'code'), 'code')) : ask('check_code', { code })),
    markdown: async markdown => (rulesHere ? text(formatText(await rules.checkText(markdown, 'markdown'), 'markdown')) : ask('check_markdown', { markdown })),
    async wording(message) {
      if (!rulesHere) return 'Wording: this copy of the server checks only the links. Judge what the message asks for as well.';
      // The link results still stand if this part fails, and the answer says what is missing.
      try { return formatClues(await rules.messageClues(message)); }
      catch { return 'Wording: could not be read this time, so it is unchecked.'; }
    },
  };
}
