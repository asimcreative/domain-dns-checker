// SPF (RFC 7208) checks: one record, valid terms, a sensible "all", and no
// more than 10 DNS lookups including nested includes.

import net from 'node:net';
import { txt } from '../lookup.js';
import { finding } from './finding.js';

const MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const LOOKUP_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const MAX_LOOKUPS = 10;

export const isSpf = (record) => /^v=spf1(\s|$)/i.test(record.trim());

/** Split an SPF record into terms. Throws on syntax errors. */
export function parseSpf(record) {
  const parts = record.trim().split(/\s+/);
  if (!/^v=spf1$/i.test(parts[0])) throw new Error('does not start with v=spf1');
  const terms = [];
  for (const raw of parts.slice(1)) {
    const modifier = raw.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
    if (modifier) {
      terms.push({ type: 'modifier', name: modifier[1].toLowerCase(), value: modifier[2], raw });
      continue;
    }
    const m = raw.match(/^([+?~-]?)([a-z0-9]+)(?::([^/]+))?(\/\/?\d+(?:\/\/\d+)?)?$/i);
    if (!m || !MECHANISMS.has(m[2].toLowerCase())) throw new Error(`unknown term "${raw}"`);
    const term = { type: 'mechanism', qualifier: m[1] || '+', name: m[2].toLowerCase(), value: m[3] ?? null, cidr: m[4] ?? null, raw };
    if (term.name === 'ip4' && (!term.value || !net.isIPv4(term.value))) throw new Error(`"${raw}" is not a valid IPv4 address`);
    if (term.name === 'ip6' && (!term.value || !net.isIPv6(term.value))) throw new Error(`"${raw}" is not a valid IPv6 address`);
    if (['include', 'exists'].includes(term.name) && !term.value) throw new Error(`"${raw}" needs a domain, e.g. include:_spf.google.com`);
    if (term.name === 'all' && (term.value || term.cidr)) throw new Error(`"${raw}" takes no value`);
    terms.push(term);
  }
  return terms;
}

/**
 * Count DNS lookups the way receivers do, following include: and redirect=.
 * Returns { count, problems: [] }.
 */
export async function countLookups(resolver, domain, record, seen = new Set([domain])) {
  let count = 0;
  const problems = [];
  let terms;
  try {
    terms = parseSpf(record);
  } catch (error) {
    return { count, problems: [`${domain}: ${error.message}`] };
  }
  const follow = async (target, how) => {
    const name = target.toLowerCase().replace(/\.$/, '');
    if (seen.has(name)) {
      problems.push(`${how}:${name} loops back to a record already included`);
      return;
    }
    if (/%\{/.test(name)) return; // macros cannot be followed without a sender
    const { records, error } = await txt(resolver, name, isSpf);
    if (error) {
      problems.push(`${how}:${name} could not be looked up: ${error}`);
      return;
    }
    if (records.length !== 1) {
      problems.push(`${how}:${name} has ${records.length ? 'more than one' : 'no'} SPF record (receivers treat this as a permanent error)`);
      return;
    }
    const nested = await countLookups(resolver, name, records[0], new Set([...seen, name]));
    count += nested.count;
    problems.push(...nested.problems);
  };

  // RFC 7208 6.1: a redirect= in a record that has an "all" is ignored, so
  // it is neither followed nor counted.
  const allAt = terms.findIndex((t) => t.type === 'mechanism' && t.name === 'all');
  const hasAll = allAt !== -1;
  // Mechanisms after "all" are never evaluated, so they cost no lookups either.
  for (const term of hasAll ? terms.slice(0, allAt + 1) : terms) {
    if (term.type === 'mechanism' && LOOKUP_MECHANISMS.has(term.name)) {
      count += 1;
      if (term.name === 'include') await follow(term.value, 'include');
    } else if (term.type === 'modifier' && term.name === 'redirect' && !hasAll) {
      count += 1;
      await follow(term.value, 'redirect');
    }
  }
  return { count, problems };
}

export async function checkSpf(domain, resolver, { hasMx = true } = {}) {
  const { records, error } = await txt(resolver, domain, isSpf);
  const out = { id: 'spf', title: 'SPF', records, findings: [] };
  const add = (...args) => out.findings.push(finding(...args));

  if (error) {
    add('error', `SPF lookup failed: ${error}. Whether ${domain} has a record is unknown.`);
    return out;
  }
  if (records.length === 0) {
    add(hasMx ? 'warn' : 'info', hasMx
      ? 'No SPF record. Receivers cannot tell which servers may send mail for this domain. Start with e.g. "v=spf1 mx -all" plus include: for your mail provider.'
      : 'No SPF record. If this domain never sends mail, publish "v=spf1 -all" so nobody can send as it.');
    return out;
  }
  if (records.length > 1) {
    add('error', `${records.length} SPF records found. Only one is allowed; with more, SPF fails for every message. Merge them into one.`, records);
    return out;
  }

  const record = records[0];
  let terms;
  try {
    terms = parseSpf(record);
  } catch (error) {
    add('error', `Invalid SPF record: ${error.message}.`, [record]);
    return out;
  }

  const all = terms.find((t) => t.name === 'all');
  const redirect = terms.find((t) => t.name === 'redirect');
  if (all) {
    const text = {
      '+': ['error', '"+all" lets any server on the internet send mail as this domain. Use "-all" or "~all".'],
      '?': ['warn', '"?all" is neutral: mail from other servers is not marked as failing. Use "~all" or "-all".'],
      '~': ['ok', 'Ends with "~all" (soft fail). "-all" is stricter once you are sure every sender is listed.'],
      '-': ['ok', 'Ends with "-all": mail from unlisted servers fails SPF.'],
    }[all.qualifier];
    add(text[0], text[1]);
    const after = terms.slice(terms.indexOf(all) + 1).filter((t) => t.type === 'mechanism');
    if (after.length) add('warn', `Terms after "all" are ignored: ${after.map((t) => t.raw).join(' ')}.`);
    if (redirect) add('warn', `"${redirect.raw}" is ignored because the record also has "${all.raw}" (RFC 7208 6.1). Remove one of them.`);
  } else if (!redirect) {
    add('warn', 'No "all" at the end, so unlisted servers get a neutral result. End the record with "~all" or "-all".');
  }

  if (terms.some((t) => t.name === 'ptr')) add('warn', 'The "ptr" mechanism is slow and deprecated (RFC 7208 5.5); list the addresses instead.');

  const { count, problems } = await countLookups(resolver, domain, record);
  out.lookups = count;
  for (const p of problems) add('error', p);
  if (count > MAX_LOOKUPS) {
    add('error', `${count} DNS lookups, more than the limit of ${MAX_LOOKUPS}: receivers return a permanent error and SPF fails. Remove unused include: or replace them with ip4:/ip6:.`);
  } else {
    add(count >= 8 ? 'warn' : 'ok', `${count} of ${MAX_LOOKUPS} allowed DNS lookups used.`);
  }
  return out;
}
