// DKIM (RFC 6376) key checks at <selector>._domainkey.<domain>.
//
// DNS cannot list selectors, so we try the ones you give and a list of
// selectors used by common mail providers.

import { createPublicKey, randomBytes } from 'node:crypto';
import { txt } from '../lookup.js';
import { finding } from './finding.js';

export const COMMON_SELECTORS = [
  'default', 'dkim', 'mail', 'google', 'selector1', 'selector2', 'k1', 'k2', 'k3',
  's1', 's2', 'smtp', 'mandrill', 'mxvault', 'zoho', 'zmail', 'protonmail', 'protonmail2',
  'protonmail3', 'fm1', 'fm2', 'fm3', 'mailjet', 'everlytickey1', 'cm', 'sig1', 'hostinger',
];

/** Tags of a DKIM key record. */
export function parseDkim(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    tags[trimmed.slice(0, eq).trim().toLowerCase()] = trimmed.slice(eq + 1).replace(/\s+/g, '');
  }
  return tags;
}

/** RSA modulus length in bits from the base64 p= value, or null. */
export function rsaKeyBits(base64) {
  try {
    const key = createPublicKey({ key: Buffer.from(base64, 'base64'), format: 'der', type: 'spki' });
    return key.asymmetricKeyDetails?.modulusLength ?? null;
  } catch {
    return null;
  }
}

function inspect(selector, record) {
  const tags = parseDkim(record);
  const name = `${selector}._domainkey`;
  const keyType = (tags.k || 'rsa').toLowerCase();
  const result = { selector, record, keyType, bits: null, findings: [] };
  const add = (...args) => result.findings.push(finding(...args));

  if (tags.v && tags.v !== 'DKIM1') add('error', `${name}: v=${tags.v} must be DKIM1.`);
  if (!('p' in tags)) {
    add('error', `${name}: no p= public key.`);
  } else if (tags.p === '') {
    add('warn', `${name}: the key is revoked (empty p=). Mail signed with this selector fails DKIM.`);
  } else if (keyType === 'rsa') {
    result.bits = rsaKeyBits(tags.p);
    if (result.bits === null) add('error', `${name}: p= is not a valid RSA public key (a line break or a missing part when it was pasted?).`);
    else if (result.bits < 1024) add('error', `${name}: ${result.bits}-bit RSA key is too weak and ignored by receivers. Use 2048 bits.`);
    else if (result.bits < 2048) add('warn', `${name}: ${result.bits}-bit RSA key. 2048 bits is recommended.`);
    else add('ok', `${name}: ${result.bits}-bit RSA key.`);
  } else if (keyType === 'ed25519') {
    const valid = Buffer.from(tags.p, 'base64').length === 32;
    add(valid ? 'ok' : 'error', valid ? `${name}: Ed25519 key.` : `${name}: Ed25519 key with the wrong length.`);
  } else {
    add('error', `${name}: unknown key type k=${tags.k}.`);
  }
  if ((tags.t || '').split(':').includes('y')) add('info', `${name}: test mode (t=y); receivers may treat failures as unsigned.`);
  return result;
}

export async function checkDkim(domain, resolver, { selectors = [] } = {}) {
  const explicit = selectors.length > 0;
  const list = explicit ? selectors : COMMON_SELECTORS;
  const out = { id: 'dkim', title: 'DKIM', selectors: [], findings: [] };
  const isKey = (r) => /(^|;)\s*(v=DKIM1|p=)/i.test(r);

  // A record for a made-up selector means *._domainkey is a wildcard, and
  // every selector we try would "exist". Report it once instead.
  if (!explicit) {
    const probe = `x${randomBytes(6).toString('hex')}`;
    const { records: wildcard } = await txt(resolver, `${probe}._domainkey.${domain}`, isKey);
    if (wildcard.length) {
      const tags = parseDkim(wildcard[0]);
      out.wildcard = wildcard[0];
      out.findings.push(tags.p === ''
        ? finding('info', `*._domainkey.${domain} answers every selector with an empty (revoked) key: the domain says it does not sign mail with DKIM.`)
        : finding('warn', `*._domainkey.${domain} is a wildcard that answers every selector with the same key. Pass --dkim-selector to check your real selector.`));
      return out;
    }
  }

  const answers = await Promise.all(list.map(async (selector) => {
    return { selector, ...(await txt(resolver, `${selector}._domainkey.${domain}`, isKey)) };
  }));

  const failed = answers.filter((a) => a.error);
  if (!explicit && failed.length) {
    out.findings.push(finding('warn', `${failed.length} of ${answers.length} selector lookups failed (${failed[0].error}), so a DKIM key may have been missed.`));
  }

  for (const { selector, records, error } of answers) {
    if (error) {
      if (explicit) out.findings.push(finding('error', `DKIM lookup failed at ${selector}._domainkey.${domain}: ${error}.`));
      continue;
    }
    if (records.length === 0) {
      if (explicit) out.findings.push(finding('error', `No DKIM key at ${selector}._domainkey.${domain}.`));
      continue;
    }
    if (records.length > 1) {
      out.findings.push(finding('error', `${selector}._domainkey has ${records.length} key records; keep one.`));
    }
    const result = inspect(selector, records[0]);
    out.selectors.push({ selector, keyType: result.keyType, bits: result.bits, record: result.record });
    out.findings.push(...result.findings);
  }

  if (!explicit && out.selectors.length === 0 && !failed.length) {
    out.findings.push(finding('info', `No DKIM key found for ${COMMON_SELECTORS.length} common selectors. DNS cannot list selectors: find yours in a received email's DKIM-Signature header (s=) and pass --dkim-selector.`));
  }
  return out;
}
