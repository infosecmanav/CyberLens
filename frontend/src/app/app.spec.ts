import { provideHttpClient } from '@angular/common/http';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { routes } from './app.routes';

describe('App', () => {
  let fixture: ComponentFixture<App>;
  beforeEach(async () => {
    localStorage.clear();
    await TestBed.configureTestingModule({ imports: [App], providers: [provideHttpClient(), provideRouter([])] }).compileComponents();
    fixture = TestBed.createComponent(App);
    fixture.detectChanges();
  });
  afterEach(() => { fixture.destroy(); localStorage.clear(); document.documentElement.removeAttribute('data-theme'); });
  it('creates the application shell', () => expect(fixture.componentInstance).toBeTruthy());
  it('renders the ThreatLens brand and navigation', () => {
    const element = fixture.nativeElement as HTMLElement;
    expect(element.querySelector('.brand')?.textContent).toContain('ThreatLens');
    const paths = ['/', '/investigations', '/intelligence', '/sources', '/graph', '/cases', '/playbooks', '/monitoring', '/settings'];
    const links = Array.from(element.querySelectorAll('nav a'), (link) => link.getAttribute('href'));
    expect(links).toEqual(paths);
    expect(routes.filter((route) => route.path !== '**').map((route) => '/' + route.path).sort())
      .toEqual([...paths].sort());
  });
  it('opens the command palette with the keyboard shortcut', () => {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    expect(element.querySelector('[role="dialog"]')).toBeTruthy();
    const commands = Array.from(element.querySelectorAll('.command-results strong'), (label) => label.textContent);
    const links = Array.from(element.querySelectorAll('nav a span'), (label) => label.textContent);
    expect(commands).toEqual(links);
  });
  it('toggles dark mode from the top bar', () => {
    const button = fixture.nativeElement.querySelector('.theme-toggle') as HTMLButtonElement;
    button.click();
    fixture.detectChanges();
    expect(document.documentElement.dataset['theme']).toBe('dark');
  });
});
