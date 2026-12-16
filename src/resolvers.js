// Domain name clean-up and the DNS resolvers to ask.

import { Resolver } from 'node:dns/promises';
import { domainToASCII } from 'node:url';
import net from 'node:net';

/** Well known public resolvers used for the propagation check. */
export const PUBLIC_RESOLVERS = {
  google: { name: 'Google', servers: ['8.8.8.8', '8.8.4.4'] },
  cloudflare: { name: 'Cloudflare', servers: ['1.1.1.1', '1.0.0.1'] },
  quad9: { name: 'Quad9', servers: ['9.9.9.9', '149.112.112.112'] },
  opendns: { name: 'OpenDNS', servers: ['208.67.222.222', '208.67.220.220'] },
  adguard: { name: 'AdGuard', servers: ['94.140.14.140', '94.140.14.141'] },
};

export const DEFAULT_PROPAGATION = ['google', 'cloudflare', 'quad9', 'opendns'];

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InputError';
  }
}

/**
 * "https://WWW.Example.com/path" -> "www.example.com". Unicode names are
 * converted to punycode (xn--...).
 */
export function normalizeDomain(input) {
  let value = String(input ?? '').trim();
  if (!value) throw new InputError('Give a domain name, for example example.com');
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  value = value.replace(/^[^@/]*@/, '');
  value = value.split(/[/?#]/)[0];
  value = value.replace(/:\d+$/, '').replace(/\.$/, '');
  if (net.isIP(value)) throw new InputError(`${value} is an IP address, not a domain name`);
  const ascii = domainToASCII(value.toLowerCase());
  if (!ascii || ascii.length > 253 || !ascii.includes('.')) throw new InputError(`"${input}" is not a valid domain name`);
  for (const label of ascii.split('.')) {
    if (!/^(?!-)[a-z0-9_-]{1,63}(?<!-)$/.test(label)) throw new InputError(`"${input}" is not a valid domain name`);
  }
  return ascii;
}

// "1.2.3.4:53" -> "1.2.3.4", "[2001:db8::1]:53" -> "2001:db8::1"
function serverHost(server) {
  const bracketed = server.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) return bracketed[1];
  return /^[\d.]+:\d+$/.test(server) ? server.replace(/:\d+$/, '') : server;
}

/**
 * Parse a resolver spec: a key of PUBLIC_RESOLVERS, "system", or one or
 * more IP addresses joined with "+", optionally named "label=1.2.3.4".
 */
export function parseResolverSpec(spec) {
  const text = String(spec).trim();
  const key = text.toLowerCase();
  if (key === 'system') return { id: 'system', name: 'System', servers: [] };
  if (Object.hasOwn(PUBLIC_RESOLVERS, key)) return { id: key, ...PUBLIC_RESOLVERS[key] };
  const [label, list] = text.includes('=') ? text.split('=', 2) : [null, text];
  const servers = list.split('+').map((s) => s.trim()).filter(Boolean);
  if (servers.length === 0 || !servers.every((s) => net.isIP(serverHost(s)))) {
    throw new InputError(`Unknown resolver "${spec}". Use ${Object.keys(PUBLIC_RESOLVERS).join(', ')}, system, or an IP address`);
  }
  return { id: label || servers[0], name: label || servers[0], servers };
}

/** A node:dns Resolver for a spec. */
export function createResolver(spec, { timeout = 5000, tries = 2 } = {}) {
  const resolver = new Resolver({ timeout, tries });
  if (spec.servers.length) resolver.setServers(spec.servers);
  return resolver;
}
