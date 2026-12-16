// Ask several public resolvers the same questions and compare the answers.

import { queryTypes } from './lookup.js';
import { finding } from './checks/finding.js';

export const PROPAGATION_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA'];

// For SOA only the serial matters when comparing; the rest rarely differs.
function comparable(type, values) {
  if (type === 'SOA') return values.map((v) => v.split(' ')[2]);
  return values;
}

/**
 * Returns { resolvers: [{ id, name }], types: { A: { consistent, answers:
 * { id: { values, error } }, groups: [{ values, resolvers }] } }, findings }.
 */
export async function checkPropagation(domain, specs, { createResolver, types = PROPAGATION_TYPES } = {}) {
  const answers = await Promise.all(specs.map(async (spec) => {
    try {
      return { spec, result: await queryTypes(createResolver(spec), domain, types) };
    } catch (error) {
      return { spec, failure: error.message };
    }
  }));

  const out = { id: 'propagation', title: 'Propagation', resolvers: specs.map(({ id, name }) => ({ id, name })), types: {}, findings: [] };
  const add = (...args) => out.findings.push(finding(...args));
  const differing = [];

  for (const type of types) {
    const perResolver = {};
    const groups = new Map();
    for (const { spec, result, failure } of answers) {
      const r = failure ? { values: [], error: failure } : result[type];
      perResolver[spec.id] = { values: r.values, error: r.error };
      if (r.error) continue;
      const key = JSON.stringify(comparable(type, r.values));
      if (!groups.has(key)) groups.set(key, { values: r.values, resolvers: [] });
      groups.get(key).resolvers.push(spec.id);
    }
    const list = [...groups.values()].sort((a, b) => b.resolvers.length - a.resolvers.length);
    out.types[type] = { consistent: list.length <= 1, answers: perResolver, groups: list };
    if (list.length > 1) differing.push(type);
  }

  const failed = answers.filter((a) => a.failure || Object.values(a.result).some((r) => r.error));
  for (const a of failed) {
    const reason = a.failure || [...new Set(Object.values(a.result).filter((r) => r.error).map((r) => `${r.type}: ${r.error}`))].join(', ');
    add('warn', `${a.spec.name} did not answer every query (${reason}).`);
  }
  if (differing.length) {
    add('warn', `Resolvers disagree on ${differing.join(', ')}. A recent change is still propagating (wait for the old TTL), or the provider answers differently by location.`);
  } else if (!failed.length) {
    add('ok', `All ${specs.length} resolvers (${specs.map((s) => s.name).join(', ')}) return the same ${types.join(', ')} records.`);
  }
  return out;
}
