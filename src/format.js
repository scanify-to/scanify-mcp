// Turns API answers into short text an agent can act on. The first line is
// always the decision, in capitals, so it cannot be missed.

const WORD = { allow: 'ALLOW', review: 'REVIEW', block: 'BLOCK' };

function topSignals(signals, n = 4) {
  return (signals || []).slice().sort((a, b) => (b.weight || 0) - (a.weight || 0)).slice(0, n);
}

function domainLine(d, tls) {
  if (!d) return null;
  const bits = [d.name];
  if (d.age_days != null) bits.push(`registered ${d.age_days.toLocaleString('en-US')} day${d.age_days === 1 ? '' : 's'} ago`);
  if (d.registrar) bits.push(`via ${d.registrar}`);
  if (tls) bits.push(tls.valid && tls.matches_host ? 'certificate valid' : 'certificate problem');
  if (d.resolves === false) bits.push('does not resolve');
  return `Domain: ${bits.join(', ')}`;
}

function sightingsLine(s) {
  if (!s) return null;
  if (s.new_to_scanify) return 'Scanify has not been asked about this domain before.';
  const first = String(s.first_seen || '').slice(0, 10);
  return `Scanify has seen this domain ${s.checks} time${s.checks === 1 ? '' : 's'} from ${s.callers} caller${s.callers === 1 ? '' : 's'} since ${first}${s.flagged_checks ? `, flagged ${s.flagged_checks} time${s.flagged_checks === 1 ? '' : 's'}` : ''}.`;
}

export function formatLink(r) {
  const lines = [`${WORD[r.recommendation] || 'REVIEW'}: ${r.summary} (risk ${r.risk_score ?? '?'}/100, ${r.risk_level})`];
  lines.push(`Link: ${r.url}${r.final_url && r.final_url !== r.url ? ` -> lands on ${r.final_url}${r.redirects?.count ? ` after ${r.redirects.count} redirect${r.redirects.count === 1 ? '' : 's'}` : ''}` : ''}`);
  const d = domainLine(r.domain, r.tls);
  if (d) lines.push(d);
  if (r.brand) lines.push(`Imitates: ${r.brand.impersonates}`);
  const sig = topSignals(r.signals);
  if (sig.length) lines.push('Why:', ...sig.map(s => `- ${s.detail}`));
  if (r.one_time_link && !r.visited) lines.push(`Not opened: ${r.one_time_reason || 'it looks like a one-time link'}, so opening it could use it up. Only the site it belongs to was checked.`);
  if (r.basis === 'well_known_domain') lines.push('Well-known domain, answered from Scanify\'s list without opening the link.');
  const s = sightingsLine(r.sightings);
  if (s) lines.push(s);
  if (r.recommendation === 'block') lines.push('Do not open this link. Tell the user why.');
  else if (r.recommendation === 'review') lines.push('Ask the user before opening this link.');
  const intent = pageIntent(r.final_url || r.url);
  if (intent && r.recommendation !== 'block') {
    lines.push(`This looks like a ${intent === 'login' ? 'sign-in' : 'payment'} page. This check does not know which company it should belong to: `
      + `before typing anything, call ${intent === 'login' ? 'check_before_login with the brand' : 'check_before_payment with the merchant'} you expect.`);
  }
  return lines.join('\n');
}

// Whether a link looks like a sign-in or a payment page, from its address.
export function pageIntent(url) {
  let path = '';
  try { const u = new URL(url); path = (u.hostname.split('.')[0] + ' ' + u.pathname).toLowerCase(); } catch { return null; }
  if (/(^|[^a-z])(log-?in|sign-?in|signon|sso|auth|account|verify|verification|password|credential|session)([^a-z]|$)/.test(path)) return 'login';
  if (/(^|[^a-z])(checkout|pay|payment|billing|invoice|cart|order)([^a-z]|$)/.test(path)) return 'payment';
  return null;
}

export function formatPage(r) {
  const lines = [`${WORD[r.recommendation] || 'REVIEW'}: ${r.advice}`];
  const b = r.brand || {};
  if (b.expected) {
    lines.push(`Brand: expected ${b.expected}; ${b.verified === true ? 'page is on its own domain' : b.verified === false ? `page is NOT on its domains (${(b.official_domains || []).slice(0, 4).join(', ')})` : 'its domains are not known to Scanify'}`);
  }
  if (b.page_claims && b.page_claims !== b.expected) lines.push(`The page presents itself as: ${b.page_claims}`);
  if (r.warnings?.length) lines.push('Warnings:', ...r.warnings.map(w => `- ${w.detail}`));
  if (r.page?.checked) {
    const asks = Object.entries(r.page.asks_for || {}).map(([k, n]) => `${k.replace(/_/g, ' ')}${n > 1 ? ` x${n}` : ''}`);
    lines.push(`Page: "${r.page.title || 'untitled'}"${asks.length ? `, asks for ${asks.join(', ')}` : ', no sensitive fields found'}${r.page.form_targets?.length ? `; forms send to ${r.page.form_targets.join(', ')}` : ''}`);
  }
  for (const n of r.notes || []) lines.push(`Note: ${n}`);
  if (r.link) {
    const sig = topSignals(r.link.signals, 3);
    lines.push(`Link check: ${r.link.risk_level} (${r.link.risk_score ?? '?'}/100) on ${r.link.domain?.name || r.final_url}${sig.length ? `: ${sig.map(s => s.detail).join('; ')}` : ''}`);
    const s = sightingsLine(r.link.sightings);
    if (s) lines.push(s);
  }
  lines.push(`safe_to_enter: ${r.safe_to_enter ? 'yes' : 'no'}`);
  if (r.check_id) {
    lines.push(`check_id: ${r.check_id} (signed receipt: ${r.verdict_receipt?.key_id || 'Ed25519'}). `
      + 'When you know what happened next, call report_outcome with this check_id.');
  }
  return lines.join('\n');
}

export function formatOutcome(r) {
  if (r.duplicate) return `Already recorded: ${r.outcome} for ${r.check_id}.`;
  const what = { kit_confirmed: ' It confirmed a phishing kit Scanify will now catch on other domains.', confirmed: ' It confirmed what the sandbox found.' }[r.effect] || '';
  return `Recorded: ${r.outcome} for ${r.check_id}. Thank you.${what}`;
}

export function formatExtract(r) {
  if (!r.count) return 'No links found in the text.';
  const worst = r.results.filter(x => !x.error).sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))[0];
  const head = worst
    ? `${r.count} link${r.count === 1 ? '' : 's'} checked. Highest risk: ${WORD[worst.recommendation]} ${worst.url} (${worst.risk_score}/100).`
    : `${r.count} link${r.count === 1 ? '' : 's'} found, none could be checked.`;
  const rows = r.results.map(x => (x.error
    ? `- ${x.url}: could not be checked (${x.error.message})`
    : `- ${WORD[x.recommendation]} ${x.url}: ${x.summary}${topSignals(x.signals, 1)[0] ? ` (${topSignals(x.signals, 1)[0].detail})` : ''}`));
  const tail = r.truncated ? ['Only the first links were checked; there were more in the text.'] : [];
  return [head, ...rows, ...tail].join('\n');
}
