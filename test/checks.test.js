import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { FakeResolver } from './fake-resolver.js';
import { normalizeDomain, parseResolverSpec, InputError } from '../src/resolvers.js';
import { query, normalize } from '../src/lookup.js';
import { parseSpf, checkSpf } from '../src/checks/spf.js';
import { checkDmarc, organizationalDomain, parseDmarc } from '../src/checks/dmarc.js';
import { checkDkim, rsaKeyBits } from '../src/checks/dkim.js';
import { checkMx, checkNs, checkSoa, checkCaa } from '../src/checks/zone.js';
import { checkWww } from '../src/checks/web.js';
import { worst } from '../src/checks/finding.js';

const statuses = (result) => result.findings.map((f) => f.status);
const messages = (result) => result.findings.map((f) => f.message).join('\n');
const rsa = (bits) => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

// Input -------------------------------------------------------------------

test('normalizeDomain cleans URLs, case, trailing dots and IDN', () => {
  assert.equal(normalizeDomain('https://WWW.Example.COM/path?q=1'), 'www.example.com');
  assert.equal(normalizeDomain('example.com.pk.'), 'example.com.pk');
  assert.equal(normalizeDomain('info@example.org'), 'example.org');
  assert.equal(normalizeDomain('example.com:8443'), 'example.com');
  assert.equal(normalizeDomain('münchen.de'), 'xn--mnchen-3ya.de');
  for (const bad of ['', 'localhost', '192.0.2.1', '-bad.com', 'a..com', `${'a'.repeat(64)}.com`]) {
    assert.throws(() => normalizeDomain(bad), InputError, bad);
  }
});

test('parseResolverSpec', () => {
  assert.deepEqual(parseResolverSpec('Cloudflare'), { id: 'cloudflare', name: 'Cloudflare', servers: ['1.1.1.1', '1.0.0.1'] });
  assert.deepEqual(parseResolverSpec('system'), { id: 'system', name: 'System', servers: [] });
  assert.deepEqual(parseResolverSpec('office=10.0.0.1+10.0.0.2:53'), { id: 'office', name: 'office', servers: ['10.0.0.1', '10.0.0.2:53'] });
  assert.deepEqual(parseResolverSpec('2001:db8::53').servers, ['2001:db8::53']);
  assert.throws(() => parseResolverSpec('nonsense'), /Unknown resolver "nonsense"/);
});

// Lookups -----------------------------------------------------------------

test('normalize gives stable, comparable values', () => {
  assert.deepEqual(normalize('A', ['192.0.2.2', '192.0.2.1']), ['192.0.2.1', '192.0.2.2']);
  assert.deepEqual(normalize('MX', [{ priority: 20, exchange: 'B.example.com.' }, { priority: 10, exchange: 'a.example.com' }]), ['10 a.example.com', '20 b.example.com']);
  assert.deepEqual(normalize('MX', [{ priority: 0, exchange: '' }]), ['0 .']);
  assert.deepEqual(normalize('TXT', [['v=spf1 include:a', ' -all']]), ['v=spf1 include:a -all']);
  assert.deepEqual(normalize('CAA', [{ critical: 0, issue: 'letsencrypt.org' }, { critical: 128, iodef: 'mailto:security@example.com' }]),
    ['0 issue "letsencrypt.org"', '128 iodef "mailto:security@example.com"']);
  assert.deepEqual(normalize('SOA', { nsname: 'NS1.example.com', hostmaster: 'hostmaster.example.com', serial: 2026121601, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 }),
    ['ns1.example.com hostmaster.example.com 2026121601 7200 3600 1209600 3600']);
});

test('query maps "no data" to an empty answer and real failures to readable errors', async () => {
  const r = new FakeResolver({ 'example.com': { A: ['192.0.2.1'] } }, { errors: { 'example.com': { AAAA: 'ESERVFAIL' }, 'slow.example': { A: 'ETIMEOUT' } } });
  assert.deepEqual((await query(r, 'example.com', 'A')).values, ['192.0.2.1']);
  assert.deepEqual(await query(r, 'example.com', 'MX'), { type: 'MX', values: [], raw: [], error: null, nxdomain: false });
  assert.equal((await query(r, 'missing.example', 'A')).nxdomain, true);
  assert.match((await query(r, 'example.com', 'AAAA')).error, /SERVFAIL/);
  assert.equal((await query(r, 'slow.example', 'A')).error, 'timed out');
});

// SPF ---------------------------------------------------------------------

test('parseSpf understands mechanisms, qualifiers and modifiers', () => {
  const terms = parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:mail.example.com/28 mx -include:_spf.example.net exists:%{i}.x.example redirect=_spf.example.com ~all');
  assert.deepEqual(terms.map((t) => `${t.qualifier ?? '='}${t.name}`), ['+ip4', '+ip6', '+a', '+mx', '-include', '+exists', '=redirect', '~all']);
  assert.throws(() => parseSpf('v=spf1 ip4:999.1.1.1 -all'), /not a valid IPv4/);
  assert.throws(() => parseSpf('v=spf1 include -all'), /needs a domain/);
  assert.throws(() => parseSpf('v=spf1 foo:bar -all'), /unknown term/);
});

test('SPF: a good record', async () => {
  const r = new FakeResolver({
    'example.com': { TXT: [['v=spf1 mx include:_spf.google.com -all'], ['google-site-verification=abc']] },
    '_spf.google.com': { TXT: [['v=spf1 include:_netblocks.google.com ~all']] },
    '_netblocks.google.com': { TXT: [['v=spf1 ip4:192.0.2.0/24 ~all']] },
  });
  const result = await checkSpf('example.com', r);
  assert.deepEqual(result.records, ['v=spf1 mx include:_spf.google.com -all']);
  assert.equal(result.lookups, 3);
  assert.equal(worst(result.findings), 'ok');
  assert.match(messages(result), /Ends with "-all"/);
});

test('SPF: missing, duplicated, +all, ?all, no all, ptr', async () => {
  const r = new FakeResolver({
    'two.example': { TXT: [['v=spf1 -all'], ['v=spf1 mx -all']] },
    'open.example': { TXT: [['v=spf1 +all']] },
    'neutral.example': { TXT: [['v=spf1 mx ?all']] },
    'noall.example': { TXT: [['v=spf1 mx']] },
    'ptr.example': { TXT: [['v=spf1 ptr -all mx']] },
    'mail.example': { A: ['192.0.2.1'] },
  });
  assert.deepEqual(statuses(await checkSpf('mail.example', r)), ['warn']);
  assert.deepEqual(statuses(await checkSpf('mail.example', r, { hasMx: false })), ['info']);
  assert.match(messages(await checkSpf('two.example', r)), /2 SPF records found/);
  assert.equal(worst((await checkSpf('open.example', r)).findings), 'error');
  assert.match(messages(await checkSpf('neutral.example', r)), /"\?all" is neutral/);
  assert.match(messages(await checkSpf('noall.example', r)), /No "all" at the end/);
  const ptr = messages(await checkSpf('ptr.example', r));
  assert.match(ptr, /ptr.*deprecated/);
  assert.match(ptr, /Terms after "all" are ignored: mx/);
});

test('SPF: redirect= is followed only when the record has no "all"', async () => {
  const r = new FakeResolver({
    'redirect.example': { TXT: [['v=spf1 redirect=_spf.example.net']] },
    'both.example': { TXT: [['v=spf1 mx redirect=_spf.example.net -all']] },
    '_spf.example.net': { TXT: [['v=spf1 a mx -all']] },
  });
  const followed = await checkSpf('redirect.example', r);
  assert.equal(followed.lookups, 3);
  assert.equal(worst(followed.findings), 'ok');

  const ignored = await checkSpf('both.example', r);
  assert.equal(ignored.lookups, 1);
  assert.match(messages(ignored), /"redirect=_spf\.example\.net" is ignored because the record also has "-all"/);
  assert.equal(worst(ignored.findings), 'warn');
});

test('SPF: more than 10 lookups, loops and broken includes are errors', async () => {
  const zone = { 'big.example': { TXT: [[`v=spf1 ${Array.from({ length: 6 }, (_, i) => `include:i${i}.example`).join(' ')} -all`]] } };
  for (let i = 0; i < 6; i++) zone[`i${i}.example`] = { TXT: [['v=spf1 a mx -all']] };
  zone['loop.example'] = { TXT: [['v=spf1 include:back.example -all']] };
  zone['back.example'] = { TXT: [['v=spf1 include:loop.example -all']] };
  zone['broken.example'] = { TXT: [['v=spf1 include:nothing.example -all']] };
  const r = new FakeResolver(zone);

  const big = await checkSpf('big.example', r);
  assert.equal(big.lookups, 18);
  assert.match(messages(big), /18 DNS lookups, more than the limit of 10/);
  assert.match(messages(await checkSpf('loop.example', r)), /loops back/);
  assert.match(messages(await checkSpf('broken.example', r)), /include:nothing\.example has no SPF record/);
});

test('SPF, DMARC and DKIM: a failed lookup is not reported as a missing record', async () => {
  const r = new FakeResolver({
    'include.example': { TXT: [['v=spf1 include:_spf.slow.example -all']] },
    'shop.example': { A: ['192.0.2.1'] },
    'one.example': { A: ['192.0.2.1'] },
  }, { errors: {
    'slow.example': { TXT: 'ETIMEOUT' },
    '_spf.slow.example': { TXT: 'ETIMEOUT' },
    '_dmarc.slow.example': { TXT: 'ESERVFAIL' },
    '_dmarc.shop.example': { TXT: 'EREFUSED' },
    'google._domainkey.slow.example': { TXT: 'ETIMEOUT' },
    'google._domainkey.one.example': { TXT: 'ETIMEOUT' },
  } });
  const spf = await checkSpf('slow.example', r);
  assert.match(messages(spf), /^SPF lookup failed: timed out/);
  assert.deepEqual(statuses(spf), ['error']);
  assert.match(messages(await checkSpf('include.example', r)), /include:_spf\.slow\.example could not be looked up: timed out/);
  assert.match(messages(await checkDmarc('slow.example', r)), /^DMARC lookup failed at _dmarc\.slow\.example: server failure/);
  // The parent's policy is what applies here, so its failure is reported too.
  assert.match(messages(await checkDmarc('www.shop.example', r)), /^DMARC lookup failed at _dmarc\.shop\.example: query refused/);
  assert.match(messages(await checkDkim('slow.example', r, { selectors: ['google'] })), /^DKIM lookup failed at google\._domainkey\.slow\.example: timed out/);
  const common = await checkDkim('one.example', r);
  assert.deepEqual(statuses(common), ['warn']);
  assert.match(messages(common), /1 of 27 selector lookups failed \(timed out\)/);
});

// DMARC -------------------------------------------------------------------

test('organizational domain, including two-level suffixes such as .com.pk', () => {
  assert.equal(organizationalDomain('mail.example.com'), 'example.com');
  assert.equal(organizationalDomain('shop.example.com.pk'), 'example.com.pk');
  assert.equal(organizationalDomain('www.example.co.uk'), 'example.co.uk');
  assert.equal(organizationalDomain('example.pk'), 'example.pk');
});

test('parseDmarc', () => {
  assert.deepEqual(parseDmarc('v=DMARC1; p=reject; rua=mailto:a@example.com;'), { v: 'DMARC1', p: 'reject', rua: 'mailto:a@example.com' });
  assert.throws(() => parseDmarc('v=DMARC1; nonsense'), /not a tag=value pair/);
});

test('DMARC: policies and tags', async () => {
  const r = new FakeResolver({
    '_dmarc.reject.example': { TXT: [['v=DMARC1; p=reject; rua=mailto:dmarc@reject.example']] },
    '_dmarc.none.example': { TXT: [['v=DMARC1; p=none; pct=25; rua=mailto:d@none.example,https://bad; foo=bar']] },
    '_dmarc.nop.example': { TXT: [['v=DMARC1; rua=mailto:d@nop.example']] },
    '_dmarc.two.example': { TXT: [['v=DMARC1; p=none'], ['v=DMARC1; p=reject']] },
    '_dmarc.example.com.pk': { TXT: [['v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com.pk']] },
  });
  assert.deepEqual(statuses(await checkDmarc('reject.example', r)), ['ok']);
  const none = await checkDmarc('none.example', r);
  assert.deepEqual(statuses(none), ['warn', 'info', 'error', 'warn']);
  assert.match(messages(none), /pct=25/);
  assert.match(messages(none), /got https:\/\/bad/);
  assert.match(messages(none), /Unknown tag\(s\): foo/);
  assert.match(messages(await checkDmarc('nop.example', r)), /required "p=" policy tag is missing/);
  assert.match(messages(await checkDmarc('two.example', r)), /2 DMARC records/);
  assert.match(messages(await checkDmarc('missing.example', r)), /No DMARC record at _dmarc\.missing\.example/);

  const inherited = await checkDmarc('shop.example.com.pk', r);
  assert.match(messages(inherited), /organizational domain example\.com\.pk applies/);
  assert.match(messages(inherited), /Policy is "quarantine"/, 'subdomains use sp=');
});

// DKIM --------------------------------------------------------------------

test('rsaKeyBits reads the modulus length', () => {
  assert.equal(rsaKeyBits(rsa(2048)), 2048);
  assert.equal(rsaKeyBits('not-a-key'), null);
});

test('DKIM: finds keys at common selectors, through CNAMEs, and grades key size', async () => {
  const k2048 = rsa(2048);
  const r = new FakeResolver({
    'google._domainkey.example.com': { TXT: [['v=DKIM1; k=rsa; p=', k2048.slice(0, 200), k2048.slice(200)]] },
    'selector1._domainkey.example.com': { CNAME: ['selector1-example-com._domainkey.example.onmicrosoft.com'] },
    'selector1-example-com._domainkey.example.onmicrosoft.com': { TXT: [[`v=DKIM1; k=rsa; p=${rsa(1024)}; t=y`]] },
  });
  const result = await checkDkim('example.com', r);
  assert.deepEqual(result.selectors.map((s) => [s.selector, s.bits]), [['google', 2048], ['selector1', 1024]]);
  assert.deepEqual(statuses(result), ['ok', 'warn', 'info']);
});

test('DKIM: explicit selectors, revoked and broken keys', async () => {
  const r = new FakeResolver({
    'old._domainkey.example.com': { TXT: [['v=DKIM1; p=']] },
    'bad._domainkey.example.com': { TXT: [['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA']] },
  });
  const result = await checkDkim('example.com', r, { selectors: ['old', 'bad', 'nope'] });
  assert.deepEqual(statuses(result), ['warn', 'error', 'error']);
  assert.match(messages(result), /revoked/);
  assert.match(messages(result), /not a valid RSA public key/);
  assert.match(messages(result), /No DKIM key at nope\._domainkey\.example\.com/);
});

test('DKIM: nothing found, and wildcard records', async () => {
  const none = await checkDkim('example.com', new FakeResolver({}));
  assert.match(messages(none), /No DKIM key found for \d+ common selectors/);
  assert.equal(none.findings[0].status, 'info');

  // The fake resolver has no wildcards, so answer every TXT query under _domainkey.
  const wild = new FakeResolver({});
  wild.resolveTxt = async (name) => {
    if (name.endsWith('._domainkey.example.com')) return [['v=DKIM1; p=']];
    throw Object.assign(new Error('nodata'), { code: 'ENODATA' });
  };
  const result = await checkDkim('example.com', wild);
  assert.equal(result.findings.length, 1);
  assert.match(messages(result), /answers every selector with an empty \(revoked\) key/);
});

// MX ----------------------------------------------------------------------

test('MX: good, null, missing, IP, unresolvable and CNAME targets', async () => {
  const r = new FakeResolver({
    'example.com': { MX: [{ priority: 10, exchange: 'mx1.example.com' }, { priority: 20, exchange: 'mx2.example.com' }] },
    'mx1.example.com': { A: ['192.0.2.10'] },
    'mx2.example.com': { AAAA: ['2001:db8::10'] },
    'null.example': { MX: [{ priority: 0, exchange: '' }] },
    'none.example': { A: ['192.0.2.1'] },
    'bad.example': { MX: [{ priority: 10, exchange: '192.0.2.5' }, { priority: 20, exchange: 'gone.bad.example' }, { priority: 30, exchange: 'alias.bad.example' }] },
    'alias.bad.example': { CNAME: ['mx1.example.com'] },
  });
  const mx = (name) => query(r, name, 'MX');
  assert.match(messages(await checkMx('example.com', r, await mx('example.com'))), /2 mail servers, all resolving: 10 mx1\.example\.com, 20 mx2\.example\.com/);
  assert.match(messages(await checkMx('null.example', r, await mx('null.example'))), /Null MX/);
  assert.equal(statuses(await checkMx('none.example', r, await mx('none.example')))[0], 'warn');
  const bad = await checkMx('bad.example', r, await mx('bad.example'));
  assert.deepEqual(statuses(bad), ['error', 'error', 'warn']);
  assert.match(messages(bad), /is an IP address/);
  assert.match(messages(bad), /gone\.bad\.example does not resolve/);
  assert.match(messages(bad), /alias\.bad\.example is a CNAME/);
});

// NS and SOA --------------------------------------------------------------

test('NS: counts, resolvable hosts and direct serial comparison', async () => {
  const soa = (serial) => ({ nsname: 'ns1.example.net', hostmaster: 'hostmaster.example.net', serial, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 });
  const r = new FakeResolver({
    'example.com': { NS: ['ns1.example.net', 'ns2.example.net', 'ns3.example.net'] },
    'ns1.example.net': { A: ['192.0.2.53'] },
    'ns2.example.net': { A: ['198.51.100.53'] },
    'single.example': { NS: ['ns1.example.net'] },
  });
  const direct = {
    '192.0.2.53': new FakeResolver({ 'example.com': { SOA: soa(2026121602) } }),
    '198.51.100.53': new FakeResolver({ 'example.com': { SOA: soa(2026121601) } }),
  };
  const createResolver = (spec) => direct[spec.servers[0]];
  const result = await checkNs('example.com', r, await query(r, 'example.com', 'NS'), { authoritative: true, createResolver });
  assert.match(messages(result), /Name server ns3\.example\.net does not resolve/);
  assert.match(messages(result), /disagree on the SOA serial \(ns1\.example\.net: 2026121602, ns2\.example\.net: 2026121601\)/);
  assert.deepEqual(result.servers.map((s) => s.host), ['ns1.example.net', 'ns2.example.net', 'ns3.example.net']);

  const single = await checkNs('single.example', r, await query(r, 'single.example', 'NS'));
  assert.deepEqual(statuses(single), ['warn', 'ok']);
  assert.equal(statuses(await checkNs('x.example', r, { values: [], error: null }))[0], 'error');
});

test('NS: a server that does not answer for the zone is a lame delegation', async () => {
  const r = new FakeResolver({ 'example.com': { NS: ['ns1.example.net', 'ns2.example.net'] }, 'ns1.example.net': { A: ['192.0.2.53'] }, 'ns2.example.net': { A: ['192.0.2.54'] } });
  const good = new FakeResolver({ 'example.com': { SOA: { nsname: 'ns1.example.net', hostmaster: 'h.example.net', serial: 5, refresh: 7200, retry: 3600, expire: 1209600, minttl: 300 } } });
  const lame = new FakeResolver({}, { errors: { 'example.com': { SOA: 'EREFUSED' } } });
  const result = await checkNs('example.com', r, await query(r, 'example.com', 'NS'), {
    authoritative: true,
    createResolver: (spec) => (spec.servers[0] === '192.0.2.53' ? good : lame),
  });
  assert.match(messages(result), /ns2\.example\.net did not answer for example\.com: query refused/);
});

test('SOA: sensible values pass, odd timers are flagged', () => {
  const ok = { raw: { nsname: 'ns1.example.net', hostmaster: 'h.example.net', serial: 1, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 } };
  assert.deepEqual(statuses(checkSoa('example.com', ok)), ['ok']);
  const odd = { raw: { ...ok.raw, refresh: 300, retry: 600, expire: 3600, minttl: 172800 } };
  assert.deepEqual(statuses(checkSoa('example.com', odd)), ['info', 'warn', 'warn', 'warn']);
  assert.equal(statuses(checkSoa('example.com', { raw: null }))[0], 'warn');
  assert.equal(statuses(checkSoa('sub.example.com', { raw: null }))[0], 'info');
});

// CAA ---------------------------------------------------------------------

test('CAA: none, issuers, deny all, unknown critical tags', () => {
  assert.equal(checkCaa('x', { values: [], raw: [] }).findings[0].status, 'info');
  const issuers = checkCaa('x', { values: ['x'], raw: [{ critical: 0, issue: 'letsencrypt.org' }, { critical: 0, issue: 'sectigo.com; account=1' }, { critical: 0, issuewild: ';' }, { critical: 0, iodef: 'mailto:s@example.com' }] });
  assert.deepEqual(issuers.issuers, ['letsencrypt.org', 'sectigo.com']);
  assert.match(messages(issuers), /Certificates may be issued by: letsencrypt\.org, sectigo\.com/);
  assert.match(messages(checkCaa('x', { values: ['x'], raw: [{ critical: 0, issue: ';' }] })), /forbids every certificate authority/);
  assert.equal(worst(checkCaa('x', { values: ['x'], raw: [{ critical: 128, tbs: 'x' }] }).findings), 'error');
});

// www vs apex -------------------------------------------------------------

test('www: CNAME to apex, same addresses, different addresses, missing www, CNAME at apex', async () => {
  const r = new FakeResolver({
    'cname.example': { A: ['192.0.2.1'] },
    'www.cname.example': { CNAME: ['cname.example'] },
    'same.example': { A: ['192.0.2.1'], AAAA: ['2001:db8::1'] },
    'www.same.example': { A: ['192.0.2.1'], AAAA: ['2001:db8::1'] },
    'diff.example': { A: ['192.0.2.1'], AAAA: ['2001:db8::1'] },
    'www.diff.example': { A: ['198.51.100.1'] },
    'nowww.example': { A: ['192.0.2.1'] },
    'apexcname.example': { CNAME: ['host.provider.example'] },
    'host.provider.example': { A: ['203.0.113.9'] },
    'www.apexcname.example': { A: ['203.0.113.9'] },
  });
  assert.match(messages(await checkWww('cname.example', r)), /www\.cname\.example is a CNAME to cname\.example/);
  assert.match(messages(await checkWww('www.same.example', r)), /point to the same addresses/);
  const diff = await checkWww('diff.example', r);
  assert.deepEqual(statuses(diff), ['info', 'info']);
  assert.match(messages(diff), /different addresses/);
  assert.match(messages(diff), /Only diff\.example has IPv6/);
  assert.match(messages(await checkWww('nowww.example', r)), /www\.nowww\.example does not resolve.*CNAME to nowww\.example/);
  assert.equal(worst((await checkWww('apexcname.example', r)).findings), 'error');
});

test('SPF: terms after "all" are not counted as DNS lookups', async () => {
  const r = new FakeResolver({
    'after.example': { TXT: [['v=spf1 mx -all include:_spf.example.net a mx ptr']] },
    '_spf.example.net': { TXT: [['v=spf1 a mx -all']] },
  });
  const result = await checkSpf('after.example', r);
  assert.equal(result.lookups, 1);
  assert.match(messages(result), /Terms after "all" are ignored/);
});
