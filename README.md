# domain-dns-checker: DNS lookup, SPF/DMARC/DKIM checker and propagation test in one CLI

**Check a domain's DNS in one command: A, AAAA, CNAME, MX, TXT, NS, CAA and SOA records, SPF, DMARC and DKIM sanity checks, www vs apex consistency, and DNS propagation across Google, Cloudflare, Quad9 and OpenDNS. Output as a table, JSON or Markdown. Node.js, zero dependencies, uses `node:dns`.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![CI](https://github.com/asimcreative/domain-dns-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/asimcreative/domain-dns-checker/actions/workflows/ci.yml)

```text
$ domain-dns-checker example.com.pk
example.com.pk  WARN  (8 ok, 1 info, 2 warnings, 0 errors)
Checked 2026-12-16 09:31:23 UTC via System resolver in 412 ms

RECORDS
  A      203.0.113.7
  AAAA   -
  CNAME  -
  MX     1 smtp.google.com
  TXT    v=spf1 include:_spf.google.com ~all
  NS     ns1.dns.example
         ns2.dns.example
  CAA    -
  SOA    ns1.dns.example hostmaster.dns.example 2026121601 7200 3600 1209600 3600

CHECKS
  OK     Name servers  2 name servers: ns1.dns.example, ns2.dns.example.
  OK     Name servers  All 2 name servers answer with serial 2026121601.
  OK     SOA           Primary ns1.dns.example, serial 2026121601, refresh 7200s, retry 3600s,
                       expire 1209600s, negative TTL 3600s.
  OK     MX            1 mail server, all resolving: 1 smtp.google.com.
  OK     SPF           Ends with "~all" (soft fail). "-all" is stricter once you are sure every
                       sender is listed.
  OK     SPF           1 of 10 allowed DNS lookups used.
  WARN   DMARC         Policy is "none": reports only, spoofed mail is still delivered. Move to
                       quarantine, then reject, once reports look clean.
  OK     DKIM          google._domainkey: 2048-bit RSA key.
  INFO   CAA           No CAA records: any certificate authority may issue certificates. Add
                       e.g. 0 issue "letsencrypt.org" to restrict it.
  OK     www and apex  www.example.com.pk is a CNAME to example.com.pk, so both always point to
                       the same place.
  WARN   Propagation   Resolvers disagree on A. A recent change is still propagating (wait for
                       the old TTL), or the provider answers differently by location.

PROPAGATION (Google, Cloudflare, Quad9, OpenDNS)
  A      differs Google, Quad9, OpenDNS: 203.0.113.7 | Cloudflare: 192.0.2.10
  AAAA   same -
  MX     same 1 smtp.google.com
  NS     same ns1.dns.example, ns2.dns.example
  TXT    same v=spf1 include:_spf.google.com ~all
  SOA    same ns1.dns.example hostmaster.dns.example 2026121601 7200 3600 1209600 3600
```

## Why

"Is the DNS right?" comes up on every site launch, every hosting move and every "our emails go to spam" ticket. The answer is spread over half a dozen web tools: one for records, one for SPF, one for DMARC, one for propagation, each with ads and rate limits. This CLI asks the questions directly with Node's built-in DNS client and tells you what is wrong in plain words, in your terminal, in CI, or in a Markdown report for a client.

## What it checks

| Check | What it looks at |
| --- | --- |
| **Records** | A, AAAA, CNAME, MX, TXT (long records re-joined), NS, CAA, SOA |
| **Name servers** | At least two, all resolve, and (unless `--no-authoritative`) each one is asked directly: lame delegations and SOA serials that differ between servers are reported |
| **SOA** | Refresh, retry, expire and negative caching TTL against RFC 1912 ranges |
| **MX** | Null MX (RFC 7505), MX pointing to an IP or a CNAME, MX hosts that do not resolve, missing MX |
| **SPF** | Exactly one record, valid syntax, `+all`/`?all`/missing `all`, terms after `all`, deprecated `ptr`, and the **10 DNS lookup limit** counted through nested `include:` and `redirect=`, with loop detection |
| **DMARC** | One valid record, policy (`none` is flagged), `sp`, `pct`, `adkim`/`aspf`, `rua`/`ruf` syntax, unknown tags, and the organizational domain fallback for subdomains (knows `.com.pk`, `.co.uk` and friends) |
| **DKIM** | Your selectors (`--dkim-selector`) or 27 common ones (Google, Microsoft 365, Zoho, Mailchimp/Mandrill, Proton, Fastmail, Hostinger, ...): RSA key size read from the key itself, revoked keys, Ed25519, test mode, wildcard records |
| **CAA** | Which CAs may issue, wildcard rules, `issue ";"` that blocks everyone, `iodef`, unknown critical tags |
| **www vs apex** | Both resolve, `www` CNAME to the apex or the same addresses, CNAME at the apex (not allowed), IPv6 on only one name |
| **Propagation** | A, AAAA, MX, NS, TXT and SOA serial from Google, Cloudflare, Quad9 and OpenDNS (or your own list), with differences grouped by answer |

Every finding is `OK`, `INFO`, `WARN` or `ERROR`, with a message that says what to change.

## Install

Needs Node.js 20 or newer. No dependencies.

```bash
git clone https://github.com/asimcreative/domain-dns-checker.git
cd domain-dns-checker
node bin/domain-dns-checker.js example.com

npm link                     # optional: then run domain-dns-checker anywhere
```

## Usage

```bash
domain-dns-checker example.com

# Several domains at once
domain-dns-checker example.com example.org example.com.pk

# Only the email checks, with your DKIM selector, no propagation
domain-dns-checker example.com --only mx,spf,dmarc,dkim --dkim-selector google --no-propagation

# A Markdown report to send to a client
domain-dns-checker example.com --markdown > dns-report.md

# JSON for scripts and monitoring
domain-dns-checker example.com --json | jq '.checks[] | select(.status != "ok")'

# Compare more resolvers, including your office or ISP resolver
domain-dns-checker example.com --propagation google,cloudflare,quad9,opendns,adguard,office=192.168.1.1

# Use a specific resolver for the main lookups
domain-dns-checker example.com --resolver cloudflare

# Fail a CI job on warnings too
domain-dns-checker example.com --strict
```

### Options

| Option | Description |
| --- | --- |
| `--format table\|json\|markdown` | Output format (default `table`); `--json` and `--markdown` are shortcuts |
| `--only <list>` / `--skip <list>` | Checks to run: `ns,soa,mx,spf,dmarc,dkim,caa,www` |
| `--dkim-selector <name>` | DKIM selector, repeatable or comma separated. Without it, common selectors are tried |
| `--no-authoritative` | Do not query each name server directly |
| `--resolver <r>` | Resolver for the main lookups (default `system`) |
| `--propagation <list>` | Resolvers to compare (default `google,cloudflare,quad9,opendns`) |
| `--no-propagation` | Skip the propagation check |
| `--timeout <ms>` | Per query timeout (default 5000) |
| `--strict` | Exit 1 on warnings as well as errors |
| `--no-color` | No ANSI colours (also off when `NO_COLOR` is set or output is piped) |

A resolver is `google`, `cloudflare`, `quad9`, `opendns`, `adguard`, `system`, an address (`1.2.3.4`, `1.2.3.4+5.6.7.8`, `[2001:db8::53]:53`), or a named address (`office=192.168.1.1`).

Exit codes: `0` no errors (warnings allowed), `1` errors found (or warnings with `--strict`), `2` usage error.

## Use it from code

```js
import fs from 'node:fs/promises';
import { checkDomain, formatMarkdown } from './src/index.js';

const report = await checkDomain('example.com', { dkimSelectors: ['google'] });
console.log(report.status);                       // 'ok' | 'warn' | 'error'
console.log(report.records.MX.values);            // ['1 smtp.google.com']
console.log(report.checks.find((c) => c.id === 'spf').lookups);
await fs.writeFile('report.md', formatMarkdown(report));
```

Pass `createResolver: (spec) => resolver` to use your own resolver object: anything with the `node:dns/promises` `Resolver` methods works. The tests use this with an in-memory [fake resolver](test/fake-resolver.js).

## FAQ

**Why can it not list all my DKIM selectors?** DNS has no way to list them. Open a received email, find the `DKIM-Signature` header and its `s=` value, and pass it with `--dkim-selector`. Common provider selectors are tried automatically.

**The propagation check says resolvers disagree. Is something broken?** Right after a change, resolvers keep the old answer until its TTL runs out, so a disagreement is expected for a while. Big sites (CDNs, GitHub, Google) also answer differently by location all the time. Look at the SOA serial row: if it differs, the zone itself changed recently.

**Why does it say my SPF has too many lookups?** Receivers stop after 10 DNS lookups and treat SPF as failed. Every `include:`, `a`, `mx`, `ptr`, `exists` and `redirect=` counts, including those inside the records you include. Remove providers you no longer use, or replace includes with `ip4:`/`ip6:` ranges.

**My domain has no MX. Is that a problem?** If it should receive mail, yes. If it should not, publish a null MX (`0 .`) and `v=spf1 -all` so nobody can use it for spoofing.

**Does it work with `.pk` domains?** Yes. `.com.pk`, `.net.pk`, `.org.pk`, `.edu.pk`, `.gov.pk` and other two-level suffixes are handled when finding the organizational domain for DMARC, and internationalized names are converted to punycode.

## Development

```bash
npm test
```

All tests run against the in-memory fake resolver in [`test/fake-resolver.js`](test/fake-resolver.js): no network access, deterministic answers, and failure modes (timeouts, SERVFAIL, refused, lame name servers) on demand.

## License

[MIT](LICENSE) © 2026 Muhammad Asim Saleem.

Built by [Asim Saleem](https://www.asimsaleem.dev), Laravel and PHP developer in Karachi.
