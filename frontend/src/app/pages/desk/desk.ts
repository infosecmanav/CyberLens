import { DatePipe } from '@angular/common';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { AuthService } from '../../core/auth.service';
import { ThreatMap } from './map';
import {
  Assessment,
  Detail,
  Entry,
  Member,
  Queue,
  Ticket,
  closed,
  csv,
  defang,
  download,
  inventory,
  layer,
  related,
} from './models';

const api = '/api/v1/triage';
const emptyContext = () => ({
  inventory: '',
  note: '',
  reference: '',
  observed: '',
  start: '',
  end: '',
  indices: [] as number[],
  approved: false,
  confirmed: false,
});
const blank = () => ({
  kind: 'Incident',
  priority: 'P3',
  title: '',
  reference: '',
  original: '',
  shared: false,
});

@Component({
  imports: [FormsModule, RouterLink, DatePipe, ThreatMap],
  templateUrl: './desk.html',
  styleUrl: './desk.scss',
})
export class Desk {
  readonly auth = inject(AuthService);
  private http = inject(HttpClient);
  readonly tabs = ['Queue', 'IOC explorer', 'Threat map', 'ATT&CK', 'Review metrics'];
  readonly panels = ['Evidence', 'ATT&CK', 'Relationships', 'Original', 'Activity'];
  readonly judgments = [
    'Malicious',
    'Suspicious',
    'Likely benign',
    'Likely false positive',
    'Inconclusive',
  ];
  tab = 'Queue';
  panel = 'Evidence';
  busy = false;
  error = '';
  notice = '';
  demo = false;
  live = false;
  member = false;
  more = false;
  editing = false;
  draft = blank();
  context = emptyContext();
  canVerify(t: Detail) {
    return (
      t.mode !== 'Demo' &&
      t.kind === 'Incident' &&
      ['P3', 'P4'].includes(t.priority) &&
      ['ADMIN', 'ANALYST'].includes(this.auth.user()?.role ?? '') &&
      !closed(t) &&
      !!t.assessment.rows.length
    );
  }
  toggleVerification(i: number) {
    const c = this.context;
    c.indices = c.indices.includes(i) ? c.indices.filter((n) => n !== i) : [...c.indices, i];
    c.confirmed = false;
  }
  async verify(box: HTMLDetailsElement, remove = false) {
    const c = this.context;
    this.error = '';
    let activity = null;
    if (!remove && c.approved) {
      const utc = (s: string) => s + 'Z';
      const eventTime = Date.parse(utc(c.observed));
      if (
        !(
          Date.parse(utc(c.start)) <= eventTime &&
          eventTime < Date.parse(utc(c.end)) &&
          eventTime <= Date.now()
        ) ||
        Date.parse(utc(c.end)) - Date.parse(utc(c.start)) > 31 * 86400000
      ) {
        this.error =
          'Enter a past event within an approved UTC window of up to 31 days. The end time is exclusive.';
        return;
      }
      if (c.reference.trim().toLowerCase() === c.inventory.trim().toLowerCase()) {
        this.error = 'Activity approval and inventory must use different records.';
        return;
      }
      activity = {
        reference: c.reference,
        observed: utc(c.observed),
        start: utc(c.start),
        end: utc(c.end),
      };
    }
    const verification = remove
      ? null
      : { inventory: c.inventory, confirmed: c.confirmed, indices: c.indices, activity };
    await this.change('verification', { note: c.note, verification });
    if (!this.error) box.open = false;
    window.scrollTo(0, 0);
  }
  query = signal('');
  kind = signal('');
  verdict = signal('');
  state = signal('');
  priority = signal('');
  days = signal(0);
  tickets = signal<Ticket[]>([]);
  selected = signal<Detail | null>(null);
  selectedIOC: Entry | null = null;
  sourceIndex = -1;
  articleUrl = '';
  selectedIndices: number[] = [];
  orderedRows = computed(
    () =>
      this.selected()
        ?.assessment.rows.map((row, index) => ({ row, index }))
        .sort((a, b) => (b.row.score ?? 0) - (a.row.score ?? 0)) ?? [],
  );
  switchRow(i: number) {
    this.selectedIndices = this.selectedIndices.includes(i)
      ? this.selectedIndices.filter((n) => n !== i)
      : [...this.selectedIndices, i];
  }
  importArticle() {
    return this.work(async () => {
      const data = await firstValueFrom(
        this.http.post<{ text: string; publisher: string }>(api + '/article', {
          url: this.articleUrl,
        }),
      );
      this.draft.original = data.text;
      if (!this.draft.reference) this.draft.reference = data.publisher;
      this.notice = 'Check the imported text before saving. No links were followed.';
    });
  }
  hist?: Assessment;
  note = '';
  action = '';
  members: Member[] = [];
  usersOpen = false;
  profile: unknown = null;
  profileName = '';
  defang = defang;
  closed = closed;
  viewOnly = computed(() => this.auth.user()?.role === 'VIEWER');
  filtered = computed(() => {
    const q = this.query().trim().toLowerCase().replaceAll('[.]', '.');
    return this.tickets().filter(
      (t) =>
        (!this.kind() || t.kind === this.kind()) &&
        (!this.verdict() || t.verdict === this.verdict()) &&
        (!this.priority() || t.priority === this.priority()) &&
        (!this.state() || (this.state() === 'Open' ? !closed(t) : closed(t))) &&
        (!this.days() || Date.parse(t.created) >= Date.now() - 86400000 * this.days()) &&
        (!q ||
          [
            t.reference,
            t.title,
            t.decision,
            ...t.indicators.flatMap((r) => [r.value, r.network ?? '', r.asn ?? '']),
            ...t.techniques.flatMap((m) => [m.code, m.name, m.tactic]),
            ...t.links.map((l) => l.end),
          ].some((v) => v.toLowerCase().includes(q))),
    );
  });
  order = signal('Risk');
  orderedTickets = computed(() => {
    const tickets = [...this.filtered()];
    switch (this.order()) {
      case 'Risk':
        return tickets.sort(
          (a, b) => (b.score ?? -1) - (a.score ?? -1) || a.reference.localeCompare(b.reference),
        );
      case 'Severity':
        return tickets.sort((a, b) =>
          (a.kind === 'Incident' ? a.priority : 'Z').localeCompare(
            b.kind === 'Incident' ? b.priority : 'Z',
          ),
        );
      case 'Updated':
        return tickets.sort((a, b) => Date.parse(b.updated) - Date.parse(a.updated));
      default:
        return tickets;
    }
  });
  items = computed(() => inventory(this.filtered()));
  recurring = computed(() => this.items().filter((i) => i.tickets.length > 1));
  activity = computed(() => {
    const rows = this.filtered();
    return {
      open: rows.filter((t) => !closed(t)).length,
      elevated: rows.filter((t) => (t.score ?? 0) >= 6).length,
      reports: rows.filter((t) => t.kind === 'Report').length,
      reviewed: rows.filter(closed).length,
      distribution: this.judgments.map((label) => ({
        label,
        items: rows.filter((t) => t.verdict === label),
      })),
      falsePositives: rows.filter((t) => t.decision === 'False positive').length,
      escalated: rows.filter((t) => t.decision === 'Escalate').length,
    };
  });
  mappings = computed(() => {
    const rows = this.filtered();
    const techniques = new Map(rows.flatMap((t) => t.techniques.map((m) => [m.code, m] as const)));
    return [...techniques.values()].map((m) => ({
      ...m,
      items: rows.filter((t) => t.techniques.some((x) => x.code === m.code)),
    }));
  });
  similar = computed(() => {
    const t = this.selected();
    return t ? related(t, this.tickets()) : [];
  });
  actions = computed(() => {
    const t = this.selected();
    if (!t || this.viewOnly()) return [];
    if (t.kind === 'Incident' && this.auth.user()?.role === 'HUNTER')
      return closed(t) ? [] : ['Escalate', 'Investigate'];
    return closed(t)
      ? ['Reopen']
      : [
          'Escalate',
          'Investigate',
          ...(t.kind === 'Report' ? ['Reviewed'] : ['Close benign', 'False positive']),
        ];
  });
  constructor() {
    if (this.auth.signedIn()) void this.refresh();
  }
  private async work(fn: () => Promise<void>) {
    if (this.busy) return;
    this.busy = true;
    this.error = '';
    this.notice = '';
    try {
      await fn();
    } catch (e) {
      if (e instanceof HttpErrorResponse) {
        if (e.status === 401) {
          this.auth.logout();
          this.tickets.set([]);
          this.reset();
          this.draft = blank();
          this.members = [];
          this.usersOpen = false;
        }
        this.error =
          typeof e.error?.detail === 'string'
            ? e.error.detail
            : e.status === 422
              ? 'Check the form and field lengths.'
              : 'Request failed. Check the connection and session.';
      } else this.error = e instanceof Error ? e.message : 'Unable to finish.';
    } finally {
      this.busy = false;
    }
  }
  private async load(demo: boolean, append = false) {
    const offset = append ? this.tickets().length : 0;
    const page = await firstValueFrom(this.http.get<Queue>(api, { params: { demo, offset } }));
    this.tickets.set(append ? [...this.tickets(), ...page.items] : page.items);
    this.demo = demo;
    this.more = page.more;
    this.member = page.member;
    this.live = page.live;
    this.selectedIOC = null;
  }
  refresh(demo = this.demo, append = false) {
    return this.work(async () => {
      await this.load(demo, append);
      if (!append) this.reset();
    });
  }
  reset() {
    this.selected.set(null);
    this.editing = false;
    this.selectedIOC = null;
    this.tab = 'Queue';
    this.notice = this.error = '';
    this.clear();
  }
  clear() {
    this.query.set('');
    this.kind.set('');
    this.verdict.set('');
    this.state.set('');
    this.priority.set('');
    this.days.set(0);
    this.selectedIOC = null;
  }
  newTicket() {
    this.reset();
    this.draft = blank();
    this.articleUrl = '';
    this.editing = true;
  }
  seed() {
    return this.work(async () => {
      const { added } = await firstValueFrom(this.http.post<{ added: number }>(api + '/demo', {}));
      await this.load(true);
      this.reset();
      this.notice = added
        ? added + ' simulated investigations added.'
        : 'The demo library is already loaded.';
    });
  }
  upload(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    return this.work(async () => {
      if (file.size > 4000000) throw new Error('Choose a file up to 4 MB.');
      const ext = file.name.split('.').pop()?.toLowerCase();
      if (!ext || !['txt', 'docx', 'json', 'pdf'].includes(ext))
        throw new Error('Unsupported file type.');
      const { text } = await firstValueFrom(
        this.http.post<{ text: string }>(api + '/documents/' + ext, file),
      );
      this.draft.original = text;
      if (!this.draft.title) this.draft.title = file.name.slice(0, 160);
      this.notice = 'Review the extracted text before saving.';
    });
  }
  submit() {
    return this.work(async () => {
      const result = await firstValueFrom(this.http.post<Detail>(api, this.draft));
      this.reset();
      this.show(result);
      this.draft = blank();
      if (result.duplicate)
        this.notice =
          'Duplicate submission. Opened the original record without changing its metadata or permissions.';
      await this.load(false);
    });
  }
  open(t: Ticket) {
    return this.work(async () => {
      this.show(await firstValueFrom(this.http.get<Detail>(api + '/' + t.id)));
      window.scrollTo(0, 0);
    });
  }
  private show(t: Detail) {
    this.context = emptyContext();
    this.selected.set(t);
    this.selectedIndices = [];
    this.panel = 'Evidence';
    this.note = this.action = '';
    this.sourceIndex = -1;
    this.hist = undefined;
    this.profile = null;
    this.profileName = '';
  }
  back() {
    this.selected.set(null);
    this.selectedIOC = null;
    this.editing = false;
    this.notice = this.error = '';
    this.draft = blank();
  }
  change(path: string, payload: object) {
    const t = this.selected();
    if (!t) return;
    return this.work(async () => {
      const updated = await firstValueFrom(
        this.http.post<Detail>(api + '/' + t.id + '/' + path, { ...payload, revision: t.revision }),
      );
      this.tickets.update((rows) => rows.map((r) => (r.id === t.id ? updated : r)));
      this.show(updated);
      this.notice = 'Saved revision ' + updated.revision + '.';
    });
  }
  snapshot(rev: number) {
    return this.work(async () => {
      this.hist = await firstValueFrom(
        this.http.get<Assessment>(api + '/' + this.selected()!.id + '/snapshot/' + rev),
      );
    });
  }
  importProfile(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    this.profile = null;
    this.profileName = '';
    return this.work(async () => {
      if (file.size > 8000) throw new Error('Use a JSON profile up to 8 KB.');
      try {
        this.profile = JSON.parse(await file.text());
      } catch {
        throw new Error('Invalid profile JSON.');
      }
      if (!this.profile) throw new Error('Choose a profile object.');
      this.profileName = file.name;
    });
  }
  loadMembers() {
    return this.work(async () => {
      this.members = await firstValueFrom(this.http.get<Member[]>(api + '/members'));
      this.usersOpen = true;
    });
  }
  grant(m: Member) {
    return this.work(async () => {
      await firstValueFrom(
        this.http.put(api + '/members/' + m.id, { enabled: m.enabled, role: m.role }),
      );
      this.notice = 'Permissions saved. Sign in again to refresh the account interface.';
    });
  }
  exportRecord(t: Detail) {
    const { original, plan, ...review } = t;
    download('triagelens-' + t.id + '.json', review);
  }
  exportLayer(t?: Ticket) {
    download('triagelens-attack.json', layer(t ? [t] : this.filtered()));
  }
  exportCsv() {
    download('triagelens-queue.csv', csv(this.filtered()));
  }
  snapshotText(a: Assessment) {
    return defang(JSON.stringify(a, null, 2));
  }
  print() {
    const collapsed = Array.from(
      document.querySelectorAll<HTMLDetailsElement>('.review details:not([open])'),
    );
    for (const d of collapsed) d.open = true;
    window.print();
    for (const d of collapsed) d.open = false;
  }
  risk(score: number | null) {
    return score === null
      ? ''
      : score >= 8
        ? 'critical'
        : score >= 6
          ? 'high'
          : score >= 4
            ? 'medium'
            : 'low';
  }
}
