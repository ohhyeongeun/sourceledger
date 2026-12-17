# sourceledger

`sourceledger` is a Rust CLI for creating traceable, reproducible OSINT evidence records from public web pages.

## Features

- Collects HTTP/HTTPS HTML pages with configurable request timeouts (`--timeout`, default `15s`)
- Hardened SSRF protection: blocks loopback, RFC 1918 private, link-local (including `169.254.169.254`), and unspecified IPs on initial URLs, DNS resolutions, and redirects unless `--allow-private` is passed
- RFC 9309-aware `robots.txt` enforcement (multi-`User-agent` blocks, specific `sourceledger` matching before `*`, `Allow:` longest-prefix precedence, bounded response reads, and post-redirect re-checks)
- Streams responses with a strict 10 MiB cap, rejects HTTP `>= 400` by default (`--allow-error-status` to override), and performs case-insensitive `text/html` checks
- Preserves exact raw response bytes on disk (lazily creating `snapshots/` only on `collect`) while extracting clean DOM text via recursive traversal (skipping `script`, `style`, `noscript`, `nav`, `header`, `footer`, `svg`, and `template`)
- Stores original/final URL, HTTP status, collection timestamp, byte length, content type, case label, and SHA-256 digest in SQLite with automatic schema migration
- Chain-of-custody verification (`verify`), record inspection (`show`), full-text search (`search`), filtered listings (`list`), and Markdown-escaped or JSON single/case reports (`report`)

## Build

```powershell
cargo build --release
```

## Usage

### Collect evidence

```powershell
sourceledger collect "https://example.com/" --case "Example investigation"
sourceledger collect "https://example.com/archive" --case "Example investigation" --timeout 30
sourceledger collect "http://127.0.0.1:8080/page" --allow-private --allow-error-status
```

### List, inspect, and search

```powershell
sourceledger list
sourceledger list --case "Example investigation" --format json
sourceledger show 1
sourceledger show 1 --format json
sourceledger search "keyword"
sourceledger search "keyword" --format json
```

### Verify chain-of-custody integrity

Recomputes the SHA-256 hash of stored snapshots on disk and exits with a non-zero status on mismatch or missing files:

```powershell
sourceledger verify
sourceledger verify 1
```

### Generate reports

Parent directories for `--output` are created automatically:

```powershell
sourceledger report 1 --output reports/evidence-1.md
sourceledger report --case "Example investigation" --output reports/case.md
sourceledger report --case "Example investigation" --format json --output reports/case.json
```

### Global options

- `--db <PATH>` (`-d`): SQLite evidence database path (default: `sourceledger.db`)
- `--snapshots <PATH>` (`-s`): Directory for preserved response snapshots (default: `snapshots`)
- `--version` (`-V`): Print CLI version

Use only with sources and scopes you are authorized to collect. A `robots.txt` check is not a substitute for applicable law or system owner policy.

## License

MIT
