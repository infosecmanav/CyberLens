import { RouterLink } from '@angular/router';
import { Component } from '@angular/core';
import { assess, phishing, planned } from './analysis';

@Component({imports:[RouterLink],templateUrl: './triage.html', styleUrl: './triage.scss'})
export class Triage {
  input = '';
  demo = false;
  result?: ReturnType<typeof assess>;
  error = '';
  decision = '';
  edit(value: string) {
    this.input = value;
    this.result = undefined;
    this.demo = false;
    this.error = this.decision = '';
  }
  sample(attack: boolean) {
    this.edit(attack ? phishing : planned);
    this.demo = true;
    this.run();
  }
  run() {
    this.error = '';
    try { this.result = assess(this.input, this.demo); }
    catch (e) { this.error = (e as Error).message; }
  }
  exportReview() {
    const data = JSON.stringify({mode: this.demo ? 'simulation' : 'local extraction', ...this.result,
      decision: this.decision || 'Pending', exportedAt: new Date().toISOString()}, null, 2);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([data], {type: 'application/json'}));
    a.download = 'triagelens-review.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
}
