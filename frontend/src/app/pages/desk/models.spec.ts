import { csv, inventory, related, layer, Ticket } from './models';

function sample(id: string, mode = 'Demo'): Ticket {
  return {
    id,
    reference: id,
    title: '=Dangerous cell',
    kind: 'Report',
    mode,
    priority: '—',
    decision: 'Pending',
    created: '',
    updated: '',
    revision: 1,
    shared: false,
    score: null,
    verdict: 'Inconclusive',
    indicators: [{ type: 'DOMAIN', value: 'one.example', score: null }],
    techniques: [
      {
        code: 'T1078',
        name: 'Valid Accounts',
        line: 1,
        match: 'T1078',
        tactic: 'Initial Access',
        basis: 'Referenced',
        stage: 'Reference',
      },
    ],
    links: [{ start: id, end: 'https://dest.example/', origin: 'Reported', line: 1 }],
  };
}

describe('Queue projections', () => {
  it('separates fixture relationships from local submissions', () => {
    const source = sample('source');
    const matches = related(source, [source, sample('other'), sample('private', 'Local')]);
    expect(matches.length).toBe(1);
    expect(matches[0].shared).toBe(true);
  });
  it('aggregates recurrence without changing original scores', () => {
    const a = sample('a');
    const b = sample('b');
    b.indicators[0].score = 7;
    const rows = inventory([a, b]);
    expect(rows.length).toBe(1);
    expect(rows[0].score).toBe(7);
    expect(a.indicators[0].score).toBeNull();
    expect(layer([a, b]).techniques[0].score).toBe(2);
  });
  it('compares final hosts across different paths without losing redirect hops', () => {
    const a = sample('source');
    const b = sample('b');
    a.links.unshift({ start: 'first', end: 'source', origin: 'Reported', line: 1 });
    b.links[0].end = 'https://dest.example/alternate';
    b.indicators = [];
    expect(related(a, [b])[0].shared).toBe(true);
    expect(a.links.length).toBe(2);
  });
  it('escapes formulas when exporting the queue', () => {
    expect(csv([sample('a')])).toContain("'=Dangerous cell");
  });
});
