# robotslint

[![CI](https://github.com/rfc1180/robotslint/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/robotslint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Python CLI to audit `robots.txt` files (RFC 9309), inspect AI crawler access (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, etc.), test exact URL rules, and validate XML sitemaps.

```text
$ robotslint https://example.com
robotslint 0.1.0 — https://example.com/robots.txt (HTTP 200)
Groups: 3  |  Sitemaps: 1  |  Errors: 0  |  Warnings: 0

AI & Search Crawler Matrix (path: /)
  Crawler           Category      Status    Matched Rule
  ----------------- ------------- --------- ----------------------------
  Googlebot         Search        ALLOWED   default allow (*)
  Bingbot           Search        ALLOWED   default allow (*)
  GPTBot            AI Training   BLOCKED   Disallow: / (GPTBot, L8)
  OAI-SearchBot     AI Search     ALLOWED   default allow (*)
  ClaudeBot         AI            ALLOWED   default allow (ClaudeBot)
  PerplexityBot     AI Search     ALLOWED   default allow (*)
  Google-Extended   AI Training   ALLOWED   default allow (*)
  CCBot             AI Dataset    BLOCKED   Disallow: / (CCBot, L8)
  Bytespider        AI            BLOCKED   Disallow: / (Bytespider, L8)
```

## Install

Requires Python 3.10+. Zero external dependencies (standard library only).

```bash
# Run immediately with uvx
uvx --from git+https://github.com/rfc1180/robotslint robotslint https://example.com

# Or install with pip
pip install git+https://github.com/rfc1180/robotslint
```

## Usage

```bash
# Audit a live site's robots.txt
robotslint https://example.com

# Audit a local robots.txt file (or '-' for stdin)
robotslint ./robots.txt

# Test a specific path and User-Agent (RFC 9309 longest-match with * and $)
robotslint ./robots.txt --test /admin/panel --agent GPTBot

# Also fetch and validate every Sitemap declared in robots.txt
robotslint https://example.com --check-sitemaps

# Audit a specific local or remote sitemap.xml
robotslint ./robots.txt --sitemap ./sitemap.xml

# CI mode: JSON output and strict warning exit code
robotslint ./robots.txt --strict --json
```

## What It Checks

- **RFC 9309 syntax & structure**: malformed lines, empty `User-agent`, orphan `Allow`/`Disallow`/`Crawl-delay` rules before a `User-agent`, unknown directives, duplicate `User-agent` groups.
- **Common footguns**: accidental `User-agent: *` + `Disallow: /` full-site blocks, missing `Sitemap` declarations, relative sitemap URLs, invalid/high `Crawl-delay`, invalid paths, redundant `**` wildcards, misplaced `$` anchors.
- **AI & Search Crawler Matrix**: automatically evaluates `Googlebot`, `Bingbot`, `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, and `Bytespider` against `/` or `--test <path>`.
- **URL Rule Evaluator**: exact RFC 9309 longest-match semantics, `Allow` tie-breaker on equal length, `*` wildcards, and `$` end-of-URL anchors.
- **Sitemap Validator**: verifies `<urlset>` and `<sitemapindex>` XML structure and entry counts.

## Options

| Flag | Description |
| --- | --- |
| `--test PATH` | Path or full URL to evaluate against rules (default: `/`) |
| `--agent NAME` | Evaluate a single User-Agent against `--test PATH` |
| `--sitemap SOURCE` | Audit a specific `sitemap.xml` URL or local file |
| `--check-sitemaps` | Fetch and validate all `Sitemap:` URLs declared in `robots.txt` |
| `--json` | Emit machine-readable JSON output |
| `--strict` | Treat warnings as failures (exit code `2`) |
| `--timeout SEC` | HTTP request timeout in seconds (default: `10`) |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `--version` | Print version and exit |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean (no errors; and no warnings when `--strict` is set) |
| `1` | One or more errors found (syntax, orphan rule, fetch/XML failure) |
| `2` | Warnings found in `--strict` mode (no errors) |

## Related

- [linkrot](https://github.com/rfc1180/linkrot) — Zero-dependency CLI to find broken links in Markdown, HTML, and websites.
- [headerscan](https://github.com/rfc1180/headerscan) — Zero-dependency CLI to audit HTTP security headers and TLS configuration.

## License

[MIT](LICENSE)
