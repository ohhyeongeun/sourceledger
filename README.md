# sourceledger

`sourceledger` is a Rust CLI for creating traceable, reproducible OSINT evidence records from public web pages.

## MVP features

- Collects public HTTP/HTTPS HTML pages (blocks loopback, private, link-local, and metadata IPs across redirects)
- Honors `robots.txt` `Disallow` rules for the `*` user-agent (fail-closed on server/network errors)
- Streams and caps responses at 10 MiB with connect/request timeouts
- Preserves the original HTML snapshot atomically
- Stores URL, collection time, size, content type, and SHA-256 hash in SQLite
- Extracts visible page text and title while excluding `script`, `style`, `nav`, `header`, `footer`, and `noscript` subtrees
- Generates escaped Markdown evidence reports

## Build

```powershell
cargo build --release
```

## Usage

```powershell
sourceledger collect "https://example.com/" --case "Example investigation"
sourceledger list --limit 50
sourceledger report 1 --output report.md
```

The default database is `sourceledger.db` and snapshots are stored in `snapshots/`.

Use only with sources and scopes you are authorized to collect. A robots.txt check is not a substitute for applicable law or system owner policy.

## License

MIT
