import { assess, extract, phishing, planned } from './analysis';

describe('Local incident review', () => {
  it('extracts and groups defanged candidates', () => {
    expect(extract(phishing).length).toBe(7);
    expect(extract('EXAMPLE.test example[.]test')).toEqual([{type:'Domain',value:'example.test',count:2}]);
  });
  it('ignores invalid addresses and removes URL secrets', () => {
    const rows = extract(JSON.stringify({url:'https://user:secret@a.example/path?key=secret#secret',ip:'999.0.0.1'}));
    expect(rows.length).toBe(2);
    expect(JSON.stringify(rows)).not.toContain('secret');
  });
  it('recognizes IPv6, CVEs and hashes', () => {
    expect(extract('2001:db8::1 CVE-2025-1234 ' + 'a'.repeat(64)).length).toBe(3);
  });
  it('keeps demo verdicts separate', () => {
    expect(assess(phishing,true).score).toBe(9);
    expect(assess(planned,true).score).toBe(1);
    expect(assess(planned,false).score).toBeNull();
    expect(assess(phishing+' edited',true).score).toBeNull();
  });
  it('rejects malformed JSON and oversized input', () => {
    expect(() => extract('{"broken"')).toThrow();
    expect(() => extract('a'.repeat(50001))).toThrow();
  });
});
