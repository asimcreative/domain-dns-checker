# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 1.0.0 - 2026-12-16

First public release.

### Added

- `domain-dns-checker` CLI for one or more domains, with table, JSON and
  Markdown output and exit codes for CI.
- Lookups of A, AAAA, CNAME, MX, TXT, NS, CAA and SOA through `node:dns`,
  normalized for comparison, with readable resolver errors.
- Checks: name servers (including direct queries to each server for lame
  delegation and SOA serial differences), SOA timers, MX, SPF (syntax,
  `all` qualifier, nested 10 lookup limit), DMARC (policy, tags,
  organizational domain fallback with two-level suffixes such as `.com.pk`),
  DKIM (given or common selectors, RSA key size, revoked keys, wildcards),
  CAA, and www vs apex consistency.
- Propagation check across Google, Cloudflare, Quad9, OpenDNS, AdGuard,
  the system resolver or any resolver address.
- Programmatic API and an injectable resolver factory; tests use an
  in-memory fake resolver.
