import { Component, EventEmitter, Input, OnChanges, Output } from '@angular/core';

import { Ticket, defang, inventory, paths, host } from './models';

interface LaneNode {
  id: string;
  value: string;
  label: string;
  level: number;
  x: number;
  y: number;
  tickets: Ticket[];
  kind: string;
}
interface Edge {
  path: string;
  source: string;
  target: string;
  label: string;
}

@Component({
  selector: 'app-triage-map',

  templateUrl: 'map.html',
  styleUrl: 'map.scss',
})
export class ThreatMap implements OnChanges {
  @Input({ required: true }) tickets: Ticket[] = [];
  @Output() opened = new EventEmitter<Ticket>();
  nodes: LaneNode[] = [];
  edges: Edge[] = [];
  height = 360;
  active?: LaneNode;
  mode = 'Redirects';
  cols: string[] = [];
  note = '';
  defang = defang;
  ngOnChanges() {
    this.rebuild();
  }
  rebuild() {
    this.active = undefined;
    const domains = this.mode === 'Destination hosts';
    const redirect = this.mode === 'Redirects' || domains;
    const network = this.mode === 'Networks';
    const map = new Map<string, LaneNode>();
    const pairs = new Map<string, { a: LaneNode; b: LaneNode; label: string }>();
    const node = (level: number, value: string, kind: string, t: Ticket) => {
      const id = level + '|' + value;
      const n = map.get(id) ?? {
        id,
        level,
        value,
        kind,
        x: 0,
        y: 0,
        label: kind === 'Ticket' ? t.reference || t.title : defang(value),
        tickets: [] as Ticket[],
      };
      if (!n.tickets.includes(t)) n.tickets.push(t);
      map.set(id, n);
      return n;
    };
    const connect = (a: LaneNode, b: LaneNode, label: string) =>
      pairs.set(JSON.stringify([a.id, b.id]), { a, b, label });
    this.cols = redirect
      ? ['Source record', 'Initial URL', domains ? 'Destination host' : 'Last observed URL']
      : ['Source record', network ? 'IP ranges and ASNs' : 'Recurring indicator', ''];
    const repeats = new Set(
      inventory(this.tickets)
        .filter((r) => r.tickets.length > 1)
        .map((r) => r.value),
    );
    let total = 0;
    for (const t of this.tickets) {
      if (redirect) {
        for (const path of paths(t)) {
          if (++total > 24) continue;
          const first = node(1, path.start, 'URL', t);
          connect(node(0, t.id, 'Ticket', t), first, 'mentions');
          connect(
            first,
            node(2, domains ? host(path.end) : path.end, domains ? 'Host' : 'URL', t),
            path.origin,
          );
        }
      } else if (network) {
        const ids = new Set(t.indicators.flatMap((i) => [i.network, i.asn]).filter(Boolean));
        for (const id of ids) {
          if (!id || ++total > 48) continue;
          connect(
            node(0, t.id, 'Ticket', t),
            node(1, id, id.startsWith('AS') ? 'ASN' : 'Network', t),
            'network context',
          );
        }
      } else {
        for (const r of t.indicators.filter((r) => repeats.has(r.value))) {
          if (++total > 48) continue;
          connect(node(0, t.id, 'Ticket', t), node(1, r.value, r.type, t), 'mentions');
        }
      }
    }
    this.note =
      total > (redirect ? 24 : 48)
        ? 'Showing the first ' +
          (redirect ? 24 : 48) +
          ' relationships. Narrow the filters to see more.'
        : '';
    this.nodes = Array.from(map.values());
    const lanes = this.cols.map((_, i) => this.nodes.filter((n) => n.level === i));
    this.height = Math.max(315, ...lanes.map((l) => l.length * 76 + 42));
    lanes.forEach((lane, index) =>
      lane.forEach((n, i) => {
        n.x = (redirect ? [123, 460, 797] : [190, 730])[index];
        n.y = 32 + ((i + 0.5) * (this.height - 32)) / lane.length;
      }),
    );
    this.edges = [...pairs.values()].map(({ a, b, label }) => {
      const m = (a.x + b.x) / 2;
      return {
        path:
          'M ' +
          (a.x + 112) +
          ' ' +
          a.y +
          ' C ' +
          m +
          ' ' +
          a.y +
          ' ' +
          m +
          ' ' +
          b.y +
          ' ' +
          (b.x - 112) +
          ' ' +
          b.y,
        source: a.id,
        target: b.id,
        label,
      };
    });
  }
}
