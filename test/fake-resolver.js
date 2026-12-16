// An in-memory stand-in for node:dns/promises Resolver.
//
//   new FakeResolver({
//     'example.com': { A: ['192.0.2.10'], MX: [{ priority: 10, exchange: 'mail.example.com' }], TXT: [['v=spf1 -all']] },
//     'www.example.com': { CNAME: ['example.com'] },
//   }, { errors: { 'example.com': { AAAA: 'ETIMEOUT' } } })
//
// Names missing from the zone give ENOTFOUND, missing types ENODATA, and
// CNAMEs are followed for every other type, like a real recursive resolver.

const METHOD_TYPES = {
  resolve4: 'A',
  resolve6: 'AAAA',
  resolveCname: 'CNAME',
  resolveMx: 'MX',
  resolveTxt: 'TXT',
  resolveNs: 'NS',
  resolveCaa: 'CAA',
  resolveSoa: 'SOA',
};

function dnsError(code, name) {
  const error = new Error(`query ${code} ${name}`);
  error.code = code;
  return error;
}

export class FakeResolver {
  constructor(zone = {}, { errors = {}, label = 'fake' } = {}) {
    this.zone = Object.fromEntries(Object.entries(zone).map(([k, v]) => [k.toLowerCase(), v]));
    this.errors = errors;
    this.label = label;
    this.calls = [];
    for (const [method, type] of Object.entries(METHOD_TYPES)) {
      this[method] = (name) => this.lookup(name, type);
    }
  }

  async lookup(name, type, depth = 0) {
    const key = name.toLowerCase().replace(/\.$/, '');
    this.calls.push(`${type} ${key}`);
    const forced = this.errors[key]?.[type] ?? this.errors['*']?.[type] ?? this.errors[key]?.['*'];
    if (forced) throw dnsError(forced, key);
    const node = this.zone[key];
    if (!node) throw dnsError('ENOTFOUND', key);
    if (type !== 'CNAME' && node.CNAME && depth < 8) return this.lookup(node.CNAME[0], type, depth + 1);
    const records = node[type];
    if (records === undefined || (Array.isArray(records) && records.length === 0)) throw dnsError('ENODATA', key);
    return structuredClone(records);
  }
}

/** A factory for createResolver(spec) that hands out fake resolvers by id or server IP. */
export function fakeFactory(byId) {
  return (spec) => {
    const resolver = byId[spec.id] ?? byId[spec.servers?.[0]];
    if (!resolver) throw new Error(`no fake resolver for ${spec.id}`);
    return resolver;
  };
}
