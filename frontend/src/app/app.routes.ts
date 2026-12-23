import { Routes } from '@angular/router';
import { Dashboard } from './pages/dashboard/dashboard';

export const routes: Routes = [
  { path: '', loadComponent: () => import('./pages/desk/desk').then(m=>m.Desk), title: 'Incident triage · TriageLens' },
  { path: 'operations', component: Dashboard, title: 'Overview · TriageLens' },
  { path: 'triage', loadComponent: () => import('./pages/triage/triage').then(m => m.Triage), title: 'Incident triage · TriageLens' },
  { path: 'sources', loadComponent: () => import('./pages/sources/sources').then((module) => module.Sources), title: 'Sources · TriageLens' },
  { path: 'investigations', loadComponent: () => import('./pages/investigations/investigations').then((module) => module.Investigations), title: 'Investigations · TriageLens' },
  { path: 'intelligence', loadComponent: () => import('./pages/intelligence/intelligence').then((module) => module.Intelligence), title: 'Intelligence · TriageLens' },
  { path: 'graph', loadComponent: () => import('./pages/graph/graph').then((module) => module.Graph), title: 'Threat graph · TriageLens' },
  { path: 'detections', loadComponent: () => import('./pages/detections/detections').then((module) => module.Detections), title: 'Detections · TriageLens' },
  { path: 'cases', loadComponent: () => import('./pages/cases/cases').then((module) => module.Cases), title: 'Cases · TriageLens' },
  { path: 'playbooks', loadComponent: () => import('./pages/playbooks/playbooks').then((module) => module.Playbooks), title: 'Playbooks · TriageLens' },
  { path: 'monitoring', loadComponent: () => import('./pages/monitoring/monitoring').then((module) => module.Monitoring), title: 'Monitoring · TriageLens' },
  { path: 'settings', loadComponent: () => import('./pages/settings/settings').then((module) => module.Settings), title: 'Settings · TriageLens' },
  { path: '**', redirectTo: '' },
];
