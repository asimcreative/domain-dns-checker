// Run every lookup and check for one domain and build the report.

import { queryTypes, RECORD_TYPES } from './lookup.js';
import { normalizeDomain, createResolver as defaultCreateResolver, parseResolverSpec, DEFAULT_PROPAGATION } from './resolvers.js';
import { checkSpf } from './checks/spf.js';
import { checkDmarc } from './checks/dmarc.js';
import { checkDkim } from './checks/dkim.js';
import { checkMx, checkNs, checkSoa, checkCaa } from './checks/zone.js';
import { checkWww } from './checks/web.js';
import { checkPropagation } from './propagation.js';
import { worst, finding, LEVELS } from './checks/finding.js';

export const ALL_CHECKS = ['ns', 'soa', 'mx', 'spf', 'dmarc', 'dkim', 'caa', 'www'];

/**
 * Options:
 *   resolver        spec for the main lookups (default: system resolver)
 *   propagation     resolver specs to compare (default: Google, Cloudflare, Quad9, OpenDNS); [] to skip
 *   checks          which checks to run (default ALL_CHECKS)
 *   dkimSelectors   DKIM selectors to look up (default: common ones)
 *   authoritative   also query each name server directly (default true)
 *   createResolver  (spec) => resolver, for custom or fake resolvers
 *   timeout         per query, ms
 */
export async function checkDomain(input, options = {}) {
  const domain = normalizeDomain(input);
  const timeout = options.timeout ?? 5000;
  const createResolver = options.createResolver ?? ((spec) => defaultCreateResolver(spec, { timeout }));
  const mainSpec = options.resolver ?? parseResolverSpec('system');
  const propagationSpecs = options.propagation ?? DEFAULT_PROPAGATION.map(parseResolverSpec);
  const checks = new Set(options.checks ?? ALL_CHECKS);
  const resolver = createResolver(mainSpec);
  const started = Date.now();

  const records = await queryTypes(resolver, domain, RECORD_TYPES);
  const exists = !Object.values(records).every((r) => r.values.length === 0 && !r.error && r.nxdomain);
  const base = {
    domain,
    checkedAt: new Date(started).toISOString(),
    resolver: { id: mainSpec.id, name: mainSpec.name },
    exists,
    records: Object.fromEntries(Object.entries(records).map(([type, r]) => [type, { values: r.values, error: r.error }])),
  };
  if (!exists) {
    const missing = { id: 'domain', title: 'Domain', status: 'error', findings: [finding('error', `${domain} does not exist (NXDOMAIN). Check the spelling, the registration and the name servers at your registrar.`)] };
    return { ...base, durationMs: Date.now() - started, checks: [missing], propagation: null, summary: { ok: 0, info: 0, warn: 0, error: 1 }, status: 'error' };
  }
  const hasMx = records.MX.values.length > 0 && !records.MX.values[0].endsWith(' .');

  const cname = records.CNAME.values[0] ?? null;

  const tasks = {
    ns: () => checkNs(domain, resolver, records.NS, { authoritative: options.authoritative ?? true, createResolver, cname }),
    soa: () => checkSoa(domain, records.SOA, { cname }),
    mx: () => checkMx(domain, resolver, records.MX),
    spf: () => checkSpf(domain, resolver, { hasMx }),
    dmarc: () => checkDmarc(domain, resolver),
    dkim: () => checkDkim(domain, resolver, { selectors: options.dkimSelectors ?? [] }),
    caa: () => checkCaa(domain, records.CAA),
    www: () => checkWww(domain, resolver),
  };
  const results = await Promise.all(ALL_CHECKS.filter((id) => checks.has(id)).map((id) => tasks[id]()));
  const propagation = propagationSpecs.length
    ? await checkPropagation(domain, propagationSpecs, { createResolver })
    : null;

  for (const result of [...results, propagation].filter(Boolean)) result.status = worst(result.findings);

  const all = [...results, propagation].filter(Boolean).flatMap((r) => r.findings);
  const summary = Object.fromEntries(LEVELS.map((level) => [level, all.filter((f) => f.status === level).length]));
  // Notes (info) do not make the domain look less healthy than "ok".
  const status = worst(all) === 'info' ? 'ok' : worst(all);
  return { ...base, durationMs: Date.now() - started, checks: results, propagation, summary, status };
}
