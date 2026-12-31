# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## 1.0.3 - 2026-12-31

Published from GitHub Actions with npm provenance, so npm shows where and how this version was built.

## 1.0.2 - 2026-12-31

Published to npm as `@asimcreative/domain-dns-checker`.

### Fixed

- SPF: mechanisms after `all` are no longer counted towards the 10 lookup limit (and `include:` targets after it are no longer followed), since receivers never evaluate them. A record could be reported as over the limit because of terms that have no effect.

## 1.0.1 - 2026-12-21

### Fixed

- SPF: a `redirect=` in a record that also has an `all` mechanism is no longer counted or followed, since receivers ignore it (RFC 7208 6.1). The check now warns about the ignored `redirect=` instead of adding its lookups to the 10 lookup limit.
- A TXT lookup that fails (timeout, SERVFAIL, refused) is no longer reported as a missing SPF, DMARC or DKIM record with advice to add one. The checks now say that the lookup failed and why, and the same goes for a failing `include:` or `redirect=` target.
- Checking a subdomain no longer reports normal things as problems: missing NS or SOA records (the subdomain lives in its parent's zone), a CNAME, no MX and no `www.` name were errors or warnings that made the exit code 1. They are now notes that point to the main domain.

## 1.0.0 - 2026-12-16

First public release.

### Added

- `domain-dns-checker` CLI for one or more domains, with table, JSON and Markdown output and exit codes for CI.
- Lookups of A, AAAA, CNAME, MX, TXT, NS, CAA and SOA through `node:dns`, normalized for comparison, with readable resolver errors.
- Checks: name servers (including direct queries to each server for lame delegation and SOA serial differences), SOA timers, MX, SPF (syntax, `all` qualifier, nested 10 lookup limit), DMARC (policy, tags, organizational domain fallback with two-level suffixes such as `.com.pk`), DKIM (given or common selectors, RSA key size, revoked keys, wildcards), CAA, and www vs apex consistency.
- Propagation check across Google, Cloudflare, Quad9, OpenDNS, AdGuard, the system resolver or any resolver address.
- Programmatic API and an injectable resolver factory; tests use an in-memory fake resolver.
