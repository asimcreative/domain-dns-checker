// DMARC (RFC 7489) checks for _dmarc.<domain>.

import { txt } from '../lookup.js';
import { finding } from './finding.js';

const KNOWN_TAGS = new Set(['v', 'p', 'sp', 'np', 'pct', 'rua', 'ruf', 'adkim', 'aspf', 'fo', 'rf', 'ri', 't', 'psd']);

// Second level suffixes where the organizational domain has three labels.
// Enough for the common cases (including Pakistan's .pk) without a full
// public suffix list.
const TWO_LEVEL_SUFFIXES = new Set([
  'com.pk', 'net.pk', 'org.pk', 'edu.pk', 'gov.pk', 'gok.pk', 'gop.pk', 'gos.pk', 'web.pk', 'biz.pk', 'fam.pk',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.in', 'net.in', 'org.in',
  'co.nz', 'co.za', 'com.br', 'com.cn', 'com.sa', 'com.tr', 'co.jp', 'com.my', 'com.sg', 'com.bd', 'ae.org',
]);

/** example.com for mail.example.com, example.com.pk for shop.example.com.pk. */
export function organizationalDomain(domain) {
  const labels = domain.split('.');
  const size = TWO_LEVEL_SUFFIXES.has(labels.slice(-2).join('.')) ? 3 : 2;
  return labels.slice(-size).join('.');
}

/** True for shop.example.com and www.example.com, false for example.com. */
export const isSubdomain = (domain) => organizationalDomain(domain) !== domain;

export const isDmarc = (record) => /^v\s*=\s*DMARC1\s*(;|$)/i.test(record.trim());

/** Tags of a DMARC record as an object (keys lower case). */
export function parseDmarc(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) throw new Error(`"${trimmed}" is not a tag=value pair`);
    tags[trimmed.slice(0, eq).trim().toLowerCase()] = trimmed.slice(eq + 1).trim();
  }
  return tags;
}

async function findRecord(domain, resolver) {
  const own = await txt(resolver, `_dmarc.${domain}`, isDmarc);
  if (own.error || own.records.length) return { ...own, from: domain };
  const org = organizationalDomain(domain);
  if (org !== domain) {
    const inherited = await txt(resolver, `_dmarc.${org}`, isDmarc);
    if (inherited.error || inherited.records.length) return { ...inherited, from: org };
  }
  return { records: [], error: null, from: domain };
}

export async function checkDmarc(domain, resolver) {
  const { records, error, from } = await findRecord(domain, resolver);
  const out = { id: 'dmarc', title: 'DMARC', records, findings: [] };
  const add = (...args) => out.findings.push(finding(...args));

  if (error) {
    add('error', `DMARC lookup failed at _dmarc.${from}: ${error}. Whether there is a record is unknown.`);
    return out;
  }
  if (records.length === 0) {
    add('warn', `No DMARC record at _dmarc.${domain}. Gmail and Yahoo require one from bulk senders. Start with "v=DMARC1; p=none; rua=mailto:dmarc@${domain}" and tighten to quarantine or reject.`);
    return out;
  }
  if (records.length > 1) {
    add('error', `${records.length} DMARC records at _dmarc.${from}; receivers ignore all of them. Keep one.`, records);
    return out;
  }
  if (from !== domain) add('info', `No record for ${domain} itself; the policy of the organizational domain ${from} applies.`);

  let tags;
  try {
    tags = parseDmarc(records[0]);
  } catch (error) {
    add('error', `Invalid DMARC record: ${error.message}.`, records);
    return out;
  }
  out.tags = tags;

  const policyKey = from !== domain && tags.sp ? 'sp' : 'p';
  const policy = (tags[policyKey] || '').toLowerCase();
  if (!tags.p) {
    add('error', 'The required "p=" policy tag is missing; receivers ignore the record. Add p=none, p=quarantine or p=reject.');
  } else if (!['none', 'quarantine', 'reject'].includes(tags.p.toLowerCase())) {
    add('error', `"p=${tags.p}" is not a valid policy (none, quarantine or reject).`);
  } else if (policy === 'none') {
    add('warn', 'Policy is "none": reports only, spoofed mail is still delivered. Move to quarantine, then reject, once reports look clean.');
  } else {
    add('ok', `Policy is "${policy}": mail failing DMARC is ${policy === 'reject' ? 'rejected' : 'sent to spam'}.`);
  }

  if (tags.sp && !['none', 'quarantine', 'reject'].includes(tags.sp.toLowerCase())) add('error', `"sp=${tags.sp}" is not a valid subdomain policy.`);
  if (tags.pct !== undefined) {
    const pct = Number(tags.pct);
    if (!/^\d+$/.test(tags.pct) || pct > 100) add('error', `"pct=${tags.pct}" must be a number from 0 to 100.`);
    else if (pct < 100) add('info', `pct=${pct}: the policy applies to only ${pct}% of failing mail.`);
  }
  for (const key of ['adkim', 'aspf']) {
    if (tags[key] && !['r', 's'].includes(tags[key].toLowerCase())) add('error', `"${key}=${tags[key]}" must be r (relaxed) or s (strict).`);
  }

  for (const key of ['rua', 'ruf']) {
    if (!tags[key]) continue;
    const bad = tags[key].split(',').map((u) => u.trim()).filter((u) => !/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+?(!\d+[kmgt]?)?$/i.test(u));
    if (bad.length) add('error', `${key} must be mailto: addresses, got ${bad.join(', ')}.`);
  }
  if (!tags.rua) add('info', 'No rua= address, so you get no aggregate reports showing who sends mail as your domain.');

  const unknown = Object.keys(tags).filter((t) => !KNOWN_TAGS.has(t));
  if (unknown.length) add('warn', `Unknown tag(s): ${unknown.join(', ')}. Check for typos.`);
  return out;
}
