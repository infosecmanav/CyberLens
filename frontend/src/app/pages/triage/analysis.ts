export const phishing = `INC-00421 / P3 · Account verification email
From support@verification[.]example
The user clicked hxxps://account-verification[.]example/login
Observed redirect to hxxps://authentication-portal[.]example/session
Destination IP 192.0.2.45. The user entered credentials on the destination page.`;

export const planned = `INC-00422 / P4 · Unexpected connection
Source 192.0.2.18 contacted updates[.]example during scheduled maintenance.
Change request CHG-104 covers this endpoint and time window.`;

function flatten(input: string): string {
  if (!/^(?:\{|\[\s*(?:[{"\[]|\]))/.test(input.trim())) return input;
  try {
    const lines: string[] = [];
    JSON.parse(input, (_, v) => {
      if (typeof v === 'string') lines.push(v);
      return v;
    });
    return lines.join('\n');
  } catch {
    throw new Error('Invalid or deeply nested JSON. Check the input and try again.');
  }
}

export function extract(input: string) {
  if (input.length > 50000) throw new Error('Use up to 50,000 characters.');
  const text = flatten(input).replace(/\[\.\]|\(\.\)/g, '.').replace(/\bhxxp(s?):/gi, 'http$1:');
  const found = new Map<string, {type: string; value: string; count: number}>();
  function add(type: string, value: string) {
    const key = type + ':' + value;
    const item = found.get(key);
    if (item) item.count++;
    else found.set(key, {type, value, count: 1});
  }
  // Consume URLs first so query strings and credentials never become standalone indicators.
  const rest = text.replace(/\bhttps?:\/\/[^\s<>"']+/gi, raw => {
    try {
      const url = new URL(raw.replace(/[.,;)]+$/, ''));
      add('URL', url.origin + url.pathname);
      if (url.hostname.startsWith('[')) add('IPv6', url.hostname.slice(1,-1));
      else if (url.hostname.includes('.')) add(/^[\d.]+$/.test(url.hostname) ? 'IPv4' : 'Domain', url.hostname);
    } catch { /* Ignore malformed URLs. */ }
    return ' ';
  });
  for (const [token] of rest.matchAll(/[a-z0-9._%+@:-]+/gi)) {
    const v = token.replace(/^\.+/, '').replace(/(?<!\.)\.+$/, '').toLowerCase();
    if (/^cve-\d{4}-\d{4,}$/.test(v)) add('CVE', v.toUpperCase());
    else if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(v)) add('Hash', v);
    else if (/^[a-f0-9:]+$/.test(v) && v.includes(':')) {
      try { add('IPv6', new URL('http://[' + v + ']').hostname.slice(1,-1)); } catch {}
    } else {
      const host = v.split('@').pop()!.replace(/:\d+$/, '');
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && host.split('.').every(n => +n <= 255)) add('IPv4', host);
      else if (host.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) {
        if (/^[^@]+@[^@]+$/.test(v)) add('Email', v);
        add('Domain', host);
      }
    }
  }
  return [...found.values()];
}

export function assess(input: string, demo: boolean) {
  const rows = extract(input);
  const malicious = demo && input === phishing;
  const approved = demo && input === planned;
  return {
    rows, simulated: malicious || approved,
    verdict: malicious ? 'Malicious' : approved ? 'Likely false positive' : 'Inconclusive',
    score: malicious ? 9 : approved ? 1 : null,
    summary: malicious ? 'Escalate and review the affected account. The simulated feed flags the final destination (7 points). Reported credential entry adds 2 points. Reported link click maps to T1204.001.'
      : approved ? 'Verify change CHG-104 before deciding. The simulated maintenance record matches both the endpoint and time window. The demo rule assigns 1 point.'
      : 'Local extraction only. No reputation evidence was queried. Validate the candidates and alert context before deciding.',
  };
}
