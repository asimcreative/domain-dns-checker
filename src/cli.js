// Command line front end.

import { parseArgs } from 'node:util';
import { checkDomain, ALL_CHECKS } from './check.js';
import { parseResolverSpec, DEFAULT_PROPAGATION, PUBLIC_RESOLVERS, InputError } from './resolvers.js';
import { formatTable, formatJson, formatMarkdown } from './format.js';

export const VERSION = '1.0.0';

export const HELP = `domain-dns-checker ${VERSION}
Check a domain's DNS records, email authentication and propagation.

Usage:
  domain-dns-checker [options] <domain> [domain ...]

Output:
  --format <table|json|markdown>  Output format (default table)
  --json, --markdown              Shortcuts for --format
  --no-color                      Plain text (also when NO_COLOR is set or output is not a terminal)

Checks:
  --only <list>                   Run only these checks: ${ALL_CHECKS.join(',')}
  --skip <list>                   Skip these checks
  --dkim-selector <name>          DKIM selector to check (repeatable). Default: common selectors
  --no-authoritative              Do not query each name server directly
  --strict                        Exit with 1 on warnings too

Resolvers:
  --resolver <r>                  Resolver for the main lookups (default system)
  --propagation <list>            Resolvers to compare (default ${DEFAULT_PROPAGATION.join(',')})
  --no-propagation                Skip the propagation check
  --timeout <ms>                  Per query timeout (default 5000)

  A resolver is one of ${Object.keys(PUBLIC_RESOLVERS).join(', ')}, system, an IP address
  (1.2.3.4 or 1.2.3.4+5.6.7.8), or a named address (office=10.0.0.1).

  -h, --help                      Show this help
  -v, --version                   Show the version

Exit codes: 0 no errors, 1 errors found (or warnings with --strict), 2 usage error.

Examples:
  domain-dns-checker example.com
  domain-dns-checker example.com.pk --dkim-selector google --markdown > dns-report.md
  domain-dns-checker shop.example.com --only mx,spf,dmarc,dkim --no-propagation
  domain-dns-checker example.com --propagation google,cloudflare,quad9,adguard,office=10.0.0.1 --json
`;

function list(values) {
  return values.flatMap((v) => v.split(',')).map((v) => v.trim()).filter(Boolean);
}

export function parseCli(argv, env = {}) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'table' },
        json: { type: 'boolean', default: false },
        markdown: { type: 'boolean', default: false },
        'no-color': { type: 'boolean', default: false },
        only: { type: 'string', multiple: true, default: [] },
        skip: { type: 'string', multiple: true, default: [] },
        'dkim-selector': { type: 'string', multiple: true, default: [] },
        'no-authoritative': { type: 'boolean', default: false },
        strict: { type: 'boolean', default: false },
        resolver: { type: 'string', default: 'system' },
        propagation: { type: 'string', multiple: true, default: [] },
        'no-propagation': { type: 'boolean', default: false },
        timeout: { type: 'string', default: '5000' },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (error) {
    throw new InputError(error.message.replace(/\. To specify a positional argument.*$/s, ''));
  }
  const v = parsed.values;
  if (v.help || v.version) return { help: v.help, version: v.version && !v.help };

  let format = v.format;
  if (v.json) format = 'json';
  if (v.markdown) format = 'markdown';
  if (!['table', 'json', 'markdown'].includes(format)) throw new InputError('--format must be table, json or markdown');

  const only = list(v.only);
  const skip = list(v.skip);
  for (const id of [...only, ...skip]) {
    if (!ALL_CHECKS.includes(id)) throw new InputError(`Unknown check "${id}". Checks: ${ALL_CHECKS.join(', ')}`);
  }
  const checks = (only.length ? only : ALL_CHECKS).filter((id) => !skip.includes(id));

  const selectors = list(v['dkim-selector']);
  for (const s of selectors) {
    if (!/^[a-z0-9._-]+$/i.test(s)) throw new InputError(`"${s}" is not a valid DKIM selector`);
  }

  if (!/^\d+$/.test(v.timeout) || Number(v.timeout) < 100) throw new InputError('--timeout must be a number of milliseconds (100 or more)');
  const propagationList = list(v.propagation);
  const propagation = v['no-propagation'] ? [] : (propagationList.length ? propagationList : DEFAULT_PROPAGATION).map(parseResolverSpec);

  if (parsed.positionals.length === 0) throw new InputError('Give at least one domain name, for example: domain-dns-checker example.com');

  return {
    domains: parsed.positionals,
    format,
    color: !v['no-color'] && !env.NO_COLOR,
    checks,
    dkimSelectors: selectors,
    authoritative: !v['no-authoritative'],
    strict: v.strict,
    resolver: parseResolverSpec(v.resolver),
    propagation,
    timeout: Number(v.timeout),
  };
}

export async function main(argv, env, { stdout = process.stdout, stderr = process.stderr, createResolver } = {}) {
  let opts;
  try {
    opts = parseCli(argv, env);
  } catch (error) {
    if (!(error instanceof InputError)) throw error;
    stderr.write(`error: ${error.message}\nRun domain-dns-checker --help for usage.\n`);
    return 2;
  }
  if (opts.help) {
    stdout.write(HELP);
    return 0;
  }
  if (opts.version) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }

  const reports = [];
  for (const domain of opts.domains) {
    try {
      reports.push(await checkDomain(domain, { ...opts, createResolver }));
    } catch (error) {
      if (!(error instanceof InputError)) throw error;
      stderr.write(`error: ${error.message}\n`);
      return 2;
    }
  }

  if (opts.format === 'json') {
    stdout.write(`${formatJson(reports)}\n`);
  } else if (opts.format === 'markdown') {
    stdout.write(`${reports.map(formatMarkdown).join('\n\n')}\n`);
  } else {
    const color = opts.color && Boolean(stdout.isTTY);
    const width = stdout.columns || 100;
    stdout.write(`${reports.map((r) => formatTable(r, { color, width })).join('\n\n')}\n`);
  }

  const bad = reports.some((r) => r.status === 'error' || (opts.strict && r.status === 'warn'));
  return bad ? 1 : 0;
}
