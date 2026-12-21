// Name server, SOA, CAA and MX checks.

import net from 'node:net';
import { query } from '../lookup.js';
import { finding } from './finding.js';
import { isSubdomain, organizationalDomain } from './dmarc.js';

async function addresses(resolver, host) {
  const [a, aaaa, cname] = await Promise.all([
    query(resolver, host, 'A'),
    query(resolver, host, 'AAAA'),
    query(resolver, host, 'CNAME'),
  ]);
  return { v4: a.values, v6: aaaa.values, cname: cname.values[0] || null, error: a.error || aaaa.error };
}

// MX ----------------------------------------------------------------------

export async function checkMx(domain, resolver, mx) {
  const out = { id: 'mx', title: 'MX', findings: [] };
  const add = (...args) => out.findings.push(finding(...args));

  if (mx.error) {
    add('error', `MX lookup failed: ${mx.error}.`);
    return out;
  }
  if (mx.values.length === 0 && isSubdomain(domain)) {
    add('info', `No MX records, which is normal for a subdomain that takes no mail. Add MX records if ${domain} should receive mail.`);
    return out;
  }
  if (mx.values.length === 0) {
    add('warn', 'No MX records. Senders fall back to the A record, which usually means mail to this domain bounces. Add MX records, or a null MX ("0 .") if the domain takes no mail.');
    return out;
  }
  if (mx.values.length === 1 && mx.values[0].endsWith(' .')) {
    add('ok', 'Null MX ("0 ."): the domain says it does not accept mail (RFC 7505).');
    return out;
  }

  const hosts = mx.raw.map((r) => ({ priority: r.priority, host: String(r.exchange).toLowerCase().replace(/\.$/, '') }));
  const checked = await Promise.all(hosts.map(async (h) => ({ ...h, ...(net.isIP(h.host) ? { ip: true } : await addresses(resolver, h.host)) })));
  let problems = 0;
  for (const h of checked) {
    if (h.ip) {
      add('error', `MX ${h.host} is an IP address; MX records must point to a host name.`);
      problems += 1;
    } else if (h.host === '') {
      add('error', 'Null MX mixed with other MX records.');
      problems += 1;
    } else if (h.error) {
      add('warn', `MX ${h.host}: lookup failed (${h.error}).`);
      problems += 1;
    } else if (h.v4.length === 0 && h.v6.length === 0) {
      add('error', `MX ${h.host} does not resolve to an address; mail cannot be delivered to it.`);
      problems += 1;
    } else if (h.cname) {
      add('warn', `MX ${h.host} is a CNAME (to ${h.cname}). RFC 2181 forbids this and some senders refuse it.`);
      problems += 1;
    }
  }
  if (!problems) add('ok', `${checked.length} mail server${checked.length > 1 ? 's' : ''}, all resolving: ${checked.map((h) => `${h.priority} ${h.host}`).join(', ')}.`);
  return out;
}

// NS ----------------------------------------------------------------------

export async function checkNs(domain, resolver, ns, { authoritative = false, createResolver, cname = null } = {}) {
  const out = { id: 'ns', title: 'Name servers', findings: [], servers: [] };
  const add = (...args) => out.findings.push(finding(...args));

  // A name inside a parent zone has no NS records of its own, and a CNAME
  // answers with the records of its target.
  if (isSubdomain(domain) && (cname || (!ns.error && ns.values.length === 0))) {
    add('info', cname
      ? `${domain} is a CNAME to ${cname}, so it has no name servers of its own. Check ${organizationalDomain(domain)} for the zone.`
      : `${domain} is not a delegated zone: it is served by the name servers of its parent. Check ${organizationalDomain(domain)} for the zone.`);
    return out;
  }
  if (ns.error) {
    add('error', `NS lookup failed: ${ns.error}.`);
    return out;
  }
  if (ns.values.length === 0) {
    add('error', 'No NS records found. Is the domain registered and delegated?');
    return out;
  }
  if (ns.values.length < 2) add('warn', 'Only one name server. At least two (on different networks) are required for redundancy.');

  const servers = await Promise.all(ns.values.map(async (host) => ({ host, ...(await addresses(resolver, host)) })));
  out.servers = servers.map(({ host, v4, v6 }) => ({ host, v4, v6 }));
  const dead = servers.filter((s) => s.v4.length === 0 && s.v6.length === 0);
  for (const s of dead) add('error', `Name server ${s.host} does not resolve to an address.`);
  if (!dead.length) add('ok', `${servers.length} name servers: ${servers.map((s) => s.host).join(', ')}.`);

  // Ask every name server directly: all should answer and agree on the serial.
  if (authoritative && createResolver) {
    const answers = await Promise.all(servers.filter((s) => s.v4.length).map(async (s) => {
      const direct = createResolver({ id: s.host, name: s.host, servers: [s.v4[0]] });
      const soa = await query(direct, domain, 'SOA');
      return { host: s.host, serial: soa.raw?.serial ?? null, error: soa.error || (soa.raw ? null : 'no SOA (lame delegation?)') };
    }));
    out.authoritative = answers;
    for (const a of answers.filter((x) => x.error)) add('error', `${a.host} did not answer for ${domain}: ${a.error}.`);
    const serials = [...new Set(answers.filter((a) => a.serial !== null).map((a) => a.serial))];
    if (serials.length > 1) {
      add('warn', `Name servers disagree on the SOA serial (${answers.map((a) => `${a.host}: ${a.serial ?? '-'}`).join(', ')}). A zone transfer may be behind, or the zone is served by more than one DNS provider, each with its own serial.`);
    } else if (serials.length === 1 && !answers.some((a) => a.error)) {
      add('ok', `All ${answers.length} name servers answer with serial ${serials[0]}.`);
    }
  }
  return out;
}

// SOA ---------------------------------------------------------------------

export function checkSoa(domain, soa, { cname = null } = {}) {
  const out = { id: 'soa', title: 'SOA', findings: [] };
  const add = (...args) => out.findings.push(finding(...args));
  if (isSubdomain(domain) && (cname || (!soa.error && !soa.raw))) {
    add('info', `${domain} is a subdomain without a zone of its own, so it has no SOA record. Check ${organizationalDomain(domain)} for the zone.`);
    return out;
  }
  if (soa.error) {
    add('error', `SOA lookup failed: ${soa.error}.`);
    return out;
  }
  if (!soa.raw) {
    add('warn', `No SOA record for ${domain}: it is not the apex of a zone (or the lookup was answered for a parent zone).`);
    return out;
  }
  const s = soa.raw;
  out.soa = s;
  const before = out.findings.length;
  // Ranges follow RFC 1912 and RIPE-203 recommendations.
  if (s.refresh < 1200 || s.refresh > 86400) add('info', `SOA refresh ${s.refresh}s is outside the usual 1200-86400s.`);
  if (s.retry >= s.refresh) add('warn', `SOA retry (${s.retry}s) should be lower than refresh (${s.refresh}s).`);
  if (s.expire < 604800) add('warn', `SOA expire ${s.expire}s is under a week: secondaries stop answering quickly if the primary is down.`);
  if (s.minttl > 86400) add('warn', `SOA minimum (negative caching) ${s.minttl}s is over a day: a new record can stay "not found" that long.`);
  if (out.findings.length === before) {
    add('ok', `Primary ${s.nsname}, serial ${s.serial}, refresh ${s.refresh}s, retry ${s.retry}s, expire ${s.expire}s, negative TTL ${s.minttl}s.`);
  }
  return out;
}

// CAA ---------------------------------------------------------------------

export function checkCaa(domain, caa) {
  const out = { id: 'caa', title: 'CAA', findings: [], issuers: [] };
  const add = (...args) => out.findings.push(finding(...args));
  if (caa.error) {
    add('warn', `CAA lookup failed: ${caa.error}. Certificate authorities refuse to issue when CAA lookups fail.`);
    return out;
  }
  if (caa.values.length === 0) {
    add('info', 'No CAA records: any certificate authority may issue certificates. Add e.g. 0 issue "letsencrypt.org" to restrict it.');
    return out;
  }
  const issue = [];
  const wild = [];
  for (const record of caa.raw) {
    if ('issue' in record) issue.push(record.issue);
    else if ('issuewild' in record) wild.push(record.issuewild);
    else if (!('iodef' in record) && record.critical) {
      add('error', `Unknown critical CAA tag (${JSON.stringify(record)}): CAs must refuse to issue.`);
    }
  }
  const names = (list) => list.map((v) => v.split(';')[0].trim() || 'nobody');
  out.issuers = [...new Set(names(issue))];
  if (issue.length === 0 && wild.length) add('info', `Only issuewild is set; normal certificates follow no CAA restriction.`);
  if (issue.length) {
    add(out.issuers.includes('nobody') && out.issuers.length === 1 ? 'warn' : 'ok',
      out.issuers.includes('nobody') && out.issuers.length === 1
        ? 'CAA forbids every certificate authority (issue ";"). No certificate can be issued.'
        : `Certificates may be issued by: ${out.issuers.filter((i) => i !== 'nobody').join(', ')}.`);
  }
  if (wild.length) add('info', `Wildcard certificates: ${[...new Set(names(wild))].join(', ')}.`);
  if (!caa.raw.some((r) => 'iodef' in r)) add('info', 'No iodef: CAs have no address to report refused requests to.');
  return out;
}
