// www vs apex: both names should work and lead to the same site.

import { query } from '../lookup.js';
import { finding } from './finding.js';
import { isSubdomain } from './dmarc.js';

export function wwwPair(domain) {
  return domain.startsWith('www.') ? { apex: domain.slice(4), www: domain } : { apex: domain, www: `www.${domain}` };
}

async function resolveName(resolver, name) {
  const [a, aaaa, cname] = await Promise.all([
    query(resolver, name, 'A'),
    query(resolver, name, 'AAAA'),
    query(resolver, name, 'CNAME'),
  ]);
  return { name, v4: a.values, v6: aaaa.values, cname: cname.values[0] || null, error: a.error || aaaa.error || null };
}

const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export async function checkWww(domain, resolver) {
  const { apex, www } = wwwPair(domain);
  const [a, w] = await Promise.all([resolveName(resolver, apex), resolveName(resolver, www)]);
  const out = { id: 'www', title: 'www and apex', apex: a, www: w, findings: [] };
  const add = (...args) => out.findings.push(finding(...args));
  const resolves = (x) => x.v4.length > 0 || x.v6.length > 0;

  // shop.example.com may be a CNAME, and rarely needs a www.shop.example.com.
  const subdomain = isSubdomain(apex);
  if (a.cname && !subdomain) {
    add('error', `${apex} has a CNAME (to ${a.cname}). A CNAME is not allowed at the zone apex next to SOA, NS and MX records; use A/AAAA records or your DNS host's ALIAS/flattening.`);
  }
  for (const x of [a, w]) {
    if (x.error) add('warn', `${x.name}: lookup failed (${x.error}).`);
    else if (!resolves(x) && x === w && subdomain) add('info', `${www} does not resolve. That is usual for a subdomain; add it only if visitors are likely to type it.`);
    else if (!resolves(x)) add('warn', `${x.name} does not resolve, so visitors who type it get an error. Add an A record${x === w ? ` or a CNAME to ${apex}` : ''}.`);
  }
  if (!resolves(a) || !resolves(w)) return out;

  const target = (x) => (x.cname ? ` via CNAME ${x.cname}` : '');
  if (w.cname === apex) {
    add('ok', `${www} is a CNAME to ${apex}, so both always point to the same place.`);
  } else if (same(a.v4, w.v4) && same(a.v6, w.v6)) {
    add('ok', `${apex} and ${www}${target(w)} point to the same addresses (${[...a.v4, ...a.v6].join(', ')}).`);
  } else if (a.v4.some((ip) => w.v4.includes(ip)) || a.v6.some((ip) => w.v6.includes(ip))) {
    add('info', `${apex} and ${www}${target(w)} share some but not all addresses. That is normal for CDNs; check that both serve the site.`);
  } else {
    add('info', `${apex} (${[...a.v4, ...a.v6].join(', ')}) and ${www}${target(w)} (${[...w.v4, ...w.v6].join(', ')}) point to different addresses. Fine for a CDN or a redirect host; make sure one redirects to the other.`);
  }
  if ((a.v6.length > 0) !== (w.v6.length > 0)) {
    add('info', `Only ${a.v6.length ? apex : www} has IPv6 (AAAA). IPv6 visitors may see different results on the two names.`);
  }
  return out;
}
