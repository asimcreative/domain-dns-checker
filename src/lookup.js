// Query record types through a resolver and normalize the answers into
// plain, comparable strings.
//
// A resolver is anything with the node:dns/promises Resolver methods
// (resolve4, resolve6, resolveCname, resolveMx, resolveTxt, resolveNs,
// resolveCaa, resolveSoa), which is what makes a fake resolver possible in
// the tests.

export const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA', 'SOA'];

const METHODS = {
  A: 'resolve4',
  AAAA: 'resolve6',
  CNAME: 'resolveCname',
  MX: 'resolveMx',
  TXT: 'resolveTxt',
  NS: 'resolveNs',
  CAA: 'resolveCaa',
  SOA: 'resolveSoa',
};

// Answers that mean "nothing here" rather than "something broke".
const NO_DATA = new Set(['ENODATA', 'ENOTFOUND', 'NXDOMAIN', 'ENONAME']);

const ERROR_TEXT = {
  ETIMEOUT: 'timed out',
  ESERVFAIL: 'server failure (SERVFAIL), often broken DNSSEC or a dead name server',
  EREFUSED: 'query refused',
  ECONNREFUSED: 'could not connect to the resolver',
  EBADRESP: 'bad response',
  ECANCELLED: 'cancelled',
};

const lower = (name) => String(name).toLowerCase().replace(/\.$/, '');

function quote(value) {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Records in a stable, comparable text form. */
export function normalize(type, answer) {
  switch (type) {
    case 'A':
    case 'AAAA':
      return answer.map((r) => (typeof r === 'string' ? r : r.address)).sort();
    case 'CNAME':
    case 'NS':
      return answer.map(lower).sort();
    case 'MX':
      return answer
        .slice()
        .sort((a, b) => a.priority - b.priority || lower(a.exchange).localeCompare(lower(b.exchange)))
        .map((r) => `${r.priority} ${lower(r.exchange) || '.'}`);
    case 'TXT':
      // A long TXT record arrives in 255 byte chunks; join them back.
      return answer.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks))).sort();
    case 'CAA':
      return answer.map((r) => {
        const tag = ['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'].find((t) => t in r) || r.tag || 'unknown';
        const value = r[tag] ?? r.value ?? '';
        return `${r.critical ? 128 : 0} ${tag} ${quote(value)}`;
      }).sort();
    case 'SOA':
      return [`${lower(answer.nsname)} ${lower(answer.hostmaster)} ${answer.serial} ${answer.refresh} ${answer.retry} ${answer.expire} ${answer.minttl}`];
    default:
      throw new Error(`Unsupported record type ${type}`);
  }
}

/**
 * Query one name for one type. Resolves { type, values, raw, error } and
 * never rejects: "no records" is an empty list, real failures have `error`.
 */
export async function query(resolver, name, type) {
  const method = METHODS[type];
  if (!method) throw new Error(`Unsupported record type ${type}`);
  try {
    const raw = await resolver[method](name);
    return { type, values: normalize(type, raw), raw, error: null };
  } catch (error) {
    if (NO_DATA.has(error.code)) {
      return { type, values: [], raw: type === 'SOA' ? null : [], error: null, nxdomain: error.code === 'ENOTFOUND' || error.code === 'NXDOMAIN' };
    }
    return { type, values: [], raw: null, error: ERROR_TEXT[error.code] || error.code || error.message };
  }
}

/** Query several types at once: { A: {...}, MX: {...}, ... }. */
export async function queryTypes(resolver, name, types = RECORD_TYPES) {
  const results = await Promise.all(types.map((type) => query(resolver, name, type)));
  return Object.fromEntries(results.map((r) => [r.type, r]));
}

/**
 * TXT records of a name that pass `filter`, as { records, error }. `error` is
 * set when the lookup failed, which is not the same as having no record.
 */
export async function txt(resolver, name, filter = () => true) {
  const { values, error } = await query(resolver, name, 'TXT');
  return { records: values.filter(filter), error };
}
