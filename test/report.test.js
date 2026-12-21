// Whole-domain runs, propagation, output formats and the CLI, all on fake resolvers.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { FakeResolver, fakeFactory } from './fake-resolver.js';
import { checkDomain } from '../src/check.js';
import { checkPropagation } from '../src/propagation.js';
import { parseResolverSpec } from '../src/resolvers.js';
import { formatTable, formatJson, formatMarkdown, wrap } from '../src/format.js';
import { main, parseCli } from '../src/cli.js';

const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const SOA = { nsname: 'ns1.dns.example', hostmaster: 'hostmaster.dns.example', serial: 2026121601, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 };

// A healthy domain, as a Pakistani shop on Google Workspace might have it.
function zone(overrides = {}) {
  return {
    'example.com.pk': {
      A: ['192.0.2.10'],
      MX: [{ priority: 1, exchange: 'smtp.google.com' }],
      TXT: [['v=spf1 include:_spf.google.com -all'], ['google-site-verification=abc123']],
      NS: ['ns1.dns.example', 'ns2.dns.example'],
      SOA,
      CAA: [{ critical: 0, issue: 'letsencrypt.org' }, { critical: 0, iodef: 'mailto:security@example.com.pk' }],
      ...overrides,
    },
    'www.example.com.pk': { CNAME: ['example.com.pk'] },
    'smtp.google.com': { A: ['192.0.2.25'] },
    '_spf.google.com': { TXT: [['v=spf1 ip4:192.0.2.0/24 ~all']] },
    '_dmarc.example.com.pk': { TXT: [['v=DMARC1; p=reject; rua=mailto:dmarc@example.com.pk']] },
    'google._domainkey.example.com.pk': { TXT: [[`v=DKIM1; k=rsa; p=${key}`]] },
    'ns1.dns.example': { A: ['198.51.100.1'] },
    'ns2.dns.example': { A: ['198.51.100.2'] },
  };
}

function resolvers({ main: mainZone = zone(), cloudflare } = {}) {
  const authoritative = new FakeResolver({ 'example.com.pk': { SOA } });
  return fakeFactory({
    system: new FakeResolver(mainZone),
    google: new FakeResolver(mainZone),
    cloudflare: new FakeResolver(cloudflare ?? mainZone),
    quad9: new FakeResolver(mainZone),
    '198.51.100.1': authoritative,
    '198.51.100.2': authoritative,
  });
}

const specs = ['google', 'cloudflare', 'quad9'].map(parseResolverSpec);

test('a healthy domain is OK end to end', async () => {
  const report = await checkDomain('https://Example.com.pk/', { createResolver: resolvers(), propagation: specs });
  assert.equal(report.domain, 'example.com.pk');
  assert.equal(report.status, 'ok', JSON.stringify(report.checks.flatMap((c) => c.findings.filter((f) => f.status !== 'ok')), null, 2));
  assert.equal(report.exists, true);
  assert.deepEqual(report.records.MX.values, ['1 smtp.google.com']);
  assert.deepEqual(report.checks.map((c) => c.id), ['ns', 'soa', 'mx', 'spf', 'dmarc', 'dkim', 'caa', 'www']);
  assert.ok(report.checks.every((c) => c.status === 'ok'));
  assert.equal(report.propagation.status, 'ok');
  assert.equal(report.summary.error, 0);
  assert.equal(report.summary.warn, 0);
});

test('problems surface in the summary and status', async () => {
  const broken = zone({ TXT: [['v=spf1 +all'], ['v=spf1 -all']] });
  delete broken['_dmarc.example.com.pk'];
  const report = await checkDomain('example.com.pk', { createResolver: resolvers({ main: broken }), propagation: [] });
  assert.equal(report.status, 'error');
  assert.equal(report.checks.find((c) => c.id === 'spf').status, 'error');
  assert.equal(report.checks.find((c) => c.id === 'dmarc').status, 'warn');
  assert.equal(report.propagation, null);
});

test('a domain that does not exist stops early', async () => {
  const report = await checkDomain('missing.example', { createResolver: resolvers(), propagation: specs });
  assert.equal(report.exists, false);
  assert.equal(report.status, 'error');
  assert.match(report.checks[0].findings[0].message, /does not exist \(NXDOMAIN\)/);
});

test('a subdomain is not judged as if it were the apex of a zone', async () => {
  const main = zone();
  main['shop.example.com.pk'] = { CNAME: ['shops.provider.example'] };
  main['shops.provider.example'] = { A: ['203.0.113.9'], NS: ['ns1.dns.example'], SOA };
  main['blog.example.com.pk'] = { A: ['192.0.2.20'] };
  for (const domain of ['shop.example.com.pk', 'blog.example.com.pk']) {
    const report = await checkDomain(domain, { createResolver: resolvers({ main }), propagation: [], dkimSelectors: ['google'], checks: ['ns', 'soa', 'mx', 'www'] });
    const findings = report.checks.flatMap((c) => c.findings);
    assert.deepEqual([...new Set(findings.map((f) => f.status))], ['info'], `${domain}: ${JSON.stringify(findings, null, 2)}`);
    assert.equal(report.status, 'ok');
  }
  const shop = await checkDomain('shop.example.com.pk', { createResolver: resolvers({ main }), propagation: [], checks: ['ns'] });
  assert.match(shop.checks[0].findings[0].message, /is a CNAME to shops\.provider\.example.*Check example\.com\.pk for the zone/);
});

test('only the selected checks run', async () => {
  const report = await checkDomain('example.com.pk', { createResolver: resolvers(), propagation: [], checks: ['spf', 'dmarc'], dkimSelectors: ['google'] });
  assert.deepEqual(report.checks.map((c) => c.id), ['spf', 'dmarc']);
});

test('propagation: differences and failing resolvers are reported per type', async () => {
  const moved = zone({ A: ['203.0.113.7'] });
  const createResolver = fakeFactory({
    google: new FakeResolver(zone()),
    cloudflare: new FakeResolver(moved),
    quad9: new FakeResolver(zone(), { errors: { 'example.com.pk': { '*': 'ETIMEOUT' } } }),
  });
  const result = await checkPropagation('example.com.pk', specs, { createResolver });
  assert.equal(result.types.A.consistent, false);
  assert.deepEqual(result.types.A.groups.map((g) => [g.values, g.resolvers]), [[['192.0.2.10'], ['google']], [['203.0.113.7'], ['cloudflare']]]);
  assert.equal(result.types.MX.consistent, true);
  assert.equal(result.types.A.answers.quad9.error, 'timed out');
  const text = result.findings.map((f) => f.message).join('\n');
  assert.match(text, /Quad9 did not answer every query/);
  assert.match(text, /Resolvers disagree on A\./);
});

test('propagation: SOA is compared by serial', async () => {
  const createResolver = fakeFactory({
    google: new FakeResolver(zone()),
    cloudflare: new FakeResolver(zone({ SOA: { ...SOA, serial: 2026121602 } })),
    quad9: new FakeResolver(zone({ SOA: { ...SOA, refresh: 9999 } })),
  });
  const result = await checkPropagation('example.com.pk', specs, { createResolver, types: ['SOA'] });
  assert.deepEqual(result.types.SOA.groups.map((g) => g.resolvers), [['google', 'quad9'], ['cloudflare']]);
});

// Formats -------------------------------------------------------------------

async function sample() {
  return checkDomain('example.com.pk', { createResolver: resolvers({ cloudflare: zone({ A: ['203.0.113.7'] }) }), propagation: specs });
}

test('table output', async () => {
  const text = formatTable(await sample(), { width: 100 });
  assert.match(text, /^example\.com\.pk {2}WARN {2}\(\d+ ok, \d+ info, 1 warning, 0 errors\)/);
  assert.match(text, /\nRECORDS\n {2}A {6}192\.0\.2\.10\n/);
  assert.match(text, / {2}TXT {4}google-site-verification=abc123\n {9}v=spf1 include:_spf\.google\.com -all/);
  assert.match(text, / {2}OK {5}DMARC {9}Policy is "reject"/);
  assert.match(text, /PROPAGATION \(Google, Cloudflare, Quad9\)\n {2}A {6}differs Google, Quad9: 192\.0\.2\.10 \| Cloudflare: 203\.0\.113\.7/);
  assert.match(text, / {2}MX {5}same 1 smtp\.google\.com/);
  assert.doesNotMatch(text, /\u001b\[/);
  assert.match(formatTable(await sample(), { color: true }), /\u001b\[33mWARN\u001b\[0m/);
});

test('wrap keeps a hanging indent', () => {
  assert.equal(wrap('aaa bbb ccc ddd eee', 30, 20), 'aaa bbb ccc ddd eee', 'narrow terminals are not wrapped');
  assert.equal(wrap('one two three four five six seven eight', 30, 4), 'one two three four five\n    six seven eight');
});

test('markdown output', async () => {
  const md = formatMarkdown(await sample());
  assert.match(md, /^## DNS report for example\.com\.pk\n\n\*\*Status: WARN\*\*/);
  assert.match(md, /\| TXT \| `google-site-verification=abc123`<br>`v=spf1 include:_spf\.google\.com -all` \|/);
  assert.match(md, /\| Type \| Google \| Cloudflare \| Quad9 \|\n\| --- \| --- \| --- \| --- \|/);
  assert.match(md, /\| A \(differs\) \| `192\.0\.2\.10` \| `203\.0\.113\.7` \| `192\.0\.2\.10` \|/);
});

test('json output: one object for one domain, an array for several', async () => {
  const report = await sample();
  assert.equal(JSON.parse(formatJson([report])).domain, 'example.com.pk');
  assert.equal(JSON.parse(formatJson([report, report])).length, 2);
});

// CLI -----------------------------------------------------------------------

function io() {
  const out = [];
  const err = [];
  return {
    streams: { stdout: { write: (s) => out.push(s), isTTY: false }, stderr: { write: (s) => err.push(s) } },
    get out() { return out.join(''); },
    get err() { return err.join(''); },
  };
}

test('cli: parses options', () => {
  const o = parseCli(['example.com', '--markdown', '--only', 'spf,dmarc', '--only', 'dkim', '--skip', 'dmarc', '--dkim-selector', 'google,s1', '--propagation', 'google,office=10.0.0.1', '--resolver', '1.1.1.1', '--timeout', '2000', '--strict'], {});
  assert.equal(o.format, 'markdown');
  assert.deepEqual(o.checks, ['spf', 'dkim']);
  assert.deepEqual(o.dkimSelectors, ['google', 's1']);
  assert.deepEqual(o.propagation.map((p) => p.id), ['google', 'office']);
  assert.deepEqual(o.resolver.servers, ['1.1.1.1']);
  assert.equal(o.timeout, 2000);
  assert.equal(o.strict, true);
  assert.deepEqual(parseCli(['example.com', '--no-propagation'], { NO_COLOR: '1' }).propagation, []);
  assert.equal(parseCli(['example.com'], { NO_COLOR: '1' }).color, false);
});

test('cli: usage errors exit with 2', async () => {
  for (const args of [[], ['example.com', '--only', 'nope'], ['example.com', '--format', 'xml'], ['example.com', '--timeout', '5'], ['not a domain'], ['example.com', '--resolver', 'nonsense'], ['example.com', '--bogus']]) {
    const s = io();
    assert.equal(await main(args, {}, { ...s.streams, createResolver: resolvers() }), 2, args.join(' '));
    assert.match(s.err, /^error: /);
  }
});

test('cli: table run exits 0 for a healthy domain', async () => {
  const s = io();
  const code = await main(['example.com.pk', '--propagation', 'google,cloudflare,quad9'], {}, { ...s.streams, createResolver: resolvers() });
  assert.equal(code, 0, s.out);
  assert.match(s.out, /^example\.com\.pk {2}OK/);
});

test('cli: warnings exit 0, or 1 with --strict; errors exit 1', async () => {
  const warn = resolvers({ cloudflare: zone({ A: ['203.0.113.7'] }) });
  let s = io();
  assert.equal(await main(['example.com.pk', '--propagation', 'google,cloudflare'], {}, { ...s.streams, createResolver: warn }), 0);
  s = io();
  assert.equal(await main(['example.com.pk', '--propagation', 'google,cloudflare', '--strict'], {}, { ...s.streams, createResolver: warn }), 1);
  s = io();
  assert.equal(await main(['missing.example', '--json'], {}, { ...s.streams, createResolver: resolvers() }), 1);
  assert.equal(JSON.parse(s.out).exists, false);
});

test('cli: help and version', async () => {
  let s = io();
  assert.equal(await main(['--help'], {}, s.streams), 0);
  assert.match(s.out, /Usage:\n {2}domain-dns-checker \[options\] <domain>/);
  s = io();
  assert.equal(await main(['-v'], {}, s.streams), 0);
  assert.equal(s.out, '1.0.1\n');
});
