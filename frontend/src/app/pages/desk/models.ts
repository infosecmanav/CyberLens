export type Score = number | null;
export interface Indicator {
  network?: string;
  asn?: string;
  value: string;
  type: string;
  score: Score;
}
export interface Fact {
  source: string;
  status: string;
  points: Score;
  reason: string;
  group: string;
  checked: string;
  observed: string | null;
}
export interface Row extends Indicator {
  count: number;
  lines: number[];
  reason: string;
  conflict: boolean;
  evidence: Fact[];
}
export interface Hop {
  start: string;
  end: string;
  origin: string;
  line: number | null;
  time?: string;
}
export interface Technique {
  code: string;
  tactic: string;
  name: string;
  stage: string;
  line: number;
  match: string;
  basis: string;
}
export interface Ticket {
  id: string;
  reference: string;
  title: string;
  kind: string;
  priority: string;
  mode: string;
  decision: string;
  created: string;
  updated: string;
  revision: number;
  shared: boolean;
  verdict: string;
  score: Score;
  indicators: Indicator[];
  links: Hop[];
  techniques: Technique[];
}
export interface Queue {
  items: Ticket[];
  more: boolean;
  member: boolean;
  live: boolean;
}
export interface Assessment {
  verification?: {
    inventory: string;
    reviewer: string;
    checked: string;
    note: string;
    indices: number[];
    activity: null | { reference: string; observed: string; start: string; end: string };
  };
  attack_version?: string;
  version: string;
  timestamp: string;
  verdict: string;
  score: Score;
  confidence: string;
  summary: string;
  coverage: Score;
  completed: number;
  requested: number;
  evaluated: number;
  rows: Row[];
  techniques: Technique[];
  links: Hop[];
  skill: null | { name: string; version: string; matched: boolean; recommendation: string };
}
export interface Detail extends Ticket {
  original: string;
  duplicate?: boolean;
  assessment: Assessment;
  plan: string[][];
  history: {
    actor: string;
    action: string;
    revision: number;
    created: string;
    note: string;
    snapshot: boolean;
  }[];
}
export interface Member {
  id: string;
  email: string;
  role: string;
  enabled: boolean;
}
export interface Entry extends Indicator {
  tickets: Ticket[];
}

export function defang(value: string): string {
  return value.replace(/https?:\/\//gi, (m) => m.replace(/^http/i, 'hxxp')).replaceAll('.', '[.]');
}
export function closed(ticket: Ticket): boolean {
  return ['False positive', 'Close benign', 'Reviewed'].includes(ticket.decision);
}
export function inventory(tickets: Ticket[]): Entry[] {
  const unique = new Map<string, Entry>();
  for (const ticket of tickets) {
    for (const row of ticket.indicators) {
      const key = row.type + '|' + row.value;
      const current = unique.get(key);
      if (current) {
        current.tickets.push(ticket);
        if ((row.score ?? 0) > (current.score ?? 0)) current.score = row.score;
      } else unique.set(key, { ...row, tickets: [ticket] });
    }
  }
  return [...unique.values()].sort(
    (a, b) => b.tickets.length - a.tickets.length || (b.score ?? 0) - (a.score ?? 0),
  );
}
export function host(value: string) {
  try {
    return new URL(value).hostname;
  } catch {
    return value;
  }
}
export function paths(ticket: Ticket): Hop[] {
  const result: Hop[] = [];
  for (const link of ticket.links) {
    const previous = result.at(-1);
    if (
      previous &&
      previous.origin === 'Reported' &&
      link.origin === 'Reported' &&
      previous.line === link.line &&
      previous.end === link.start
    ) {
      previous.end = link.end;
    } else result.push({ ...link });
  }
  return result;
}
export function related(ticket: Ticket, tickets: Ticket[]) {
  const values = new Set(ticket.indicators.map((i) => i.value));
  const destinations = new Set(paths(ticket).map((link) => host(link.end)));
  return tickets
    .filter((t) => t.id !== ticket.id && (t.mode === 'Demo') === (ticket.mode === 'Demo'))
    .map((t) => ({
      ticket: t,
      common: t.indicators.filter((r) => values.has(r.value)).map((r) => r.value),
      shared: paths(t).some((link) => destinations.has(host(link.end))),
    }))
    .filter((hit) => hit.common.length || hit.shared)
    .sort((a, b) => Number(b.shared) - Number(a.shared) || b.common.length - a.common.length);
}
export function layer(tickets: Ticket[]) {
  const ids = new Set(tickets.flatMap((t) => t.techniques.map((m) => m.code)));
  return {
    name: 'TriageLens • reported and inferred techniques',
    domain: 'enterprise-attack',
    versions: { layer: '4.5', attack: '18' },
    techniques: [...ids].map((techniqueID) => ({
      techniqueID,
      score: tickets.filter((t) => t.techniques.some((m) => m.code === techniqueID)).length,
    })),
  };
}
export function download(name: string, data: unknown) {
  const el = document.createElement('a');
  el.href = URL.createObjectURL(
    new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 2)], {
      type: name.endsWith('.csv') ? 'text/csv' : 'application/json',
    }),
  );
  el.download = name;
  el.click();
  setTimeout(() => URL.revokeObjectURL(el.href), 1000);
}
export function csv(tickets: Ticket[]): string {
  return [
    [
      'ID',
      'Reference',
      'Title',
      'Type',
      'Mode',
      'Verdict',
      'Risk',
      'Decision',
      'Created',
      'Severity',
    ],
    ...tickets.map((t) => [
      t.id,
      t.reference,
      t.title,
      t.kind,
      t.mode,
      t.verdict,
      t.score ?? '',
      t.decision,
      t.created,
      t.priority,
    ]),
  ]
    .map((row) =>
      row
        .map((field) => {
          const text = String(field).replaceAll('"', '""');
          return '"' + (/^[\s\u0000-\u001f]*[=+@-]/.test(text) ? "'" : '') + text + '"';
        })
        .join(','),
    )
    .join('\r\n');
}
