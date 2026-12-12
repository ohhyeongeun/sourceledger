# sourceledger

`sourceledger` is a Rust CLI for creating traceable, reproducible OSINT evidence records from public web pages.

## MVP features

- Collects HTTP/HTTPS HTML pages
- Honors `robots.txt` `Disallow` rules for the `*` user-agent
- Limits responses to 10 MiB
- Preserves the original HTML snapshot
- Stores URL, collection time, size, content type, and SHA-256 hash in SQLite
- Extracts page text and title
- Generates Markdown evidence reports

## Build

```powers
cargo build --release
```

## Usage

```powers
sourceledger collect "https://example.com/" --case "Example investigation"
sourceledger list
sourceledger report 1 --output report.md
```

The default database is `sourceledger.db` and snapshots are stored in `snapshots/`.

Use only with sources and scopes you are authorized to collect. A robots.txt check is not a substitute for applicable law or system owner policy.

## License

MIT
