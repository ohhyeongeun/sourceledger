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
- Generates South Korea and North Korea country profiles from the World Bank API with source links and observation years

## Build

```powers
cargo build --release
```

## Usage

```powers
sourceledger collect "https://example.com/" --case "Example investigation"
sourceledger list
sourceledger report 1 --output report.md
sourceledger profile --country both --output profiles.md
```

The default database is `sourceledger.db` and snapshots are stored in `snapshots/`.

`profile` accepts `kor`, `prk`, or `both` (default). It retrieves country metadata and the
latest available non-null observations for population, surface area, GDP, and GDP growth from
the World Bank Indicators API v2. Each indicator is linked to its API source and displays the
observation year; the report's UTC generation time is separate from those years. Missing
indicators are labeled unavailable. Government-system information is not supplied by that API
and is not inferred; the report links official public references and explains their limitations.
Generating profiles requires network access to the World Bank API.
Transient connection timeouts and HTTP 429/500/502/503/504 responses are retried up to three
times with a short bounded delay. Other HTTP errors and malformed API responses stop generation
with an error instead of producing an incomplete report.

Use only with sources and scopes you are authorized to collect. A robots.txt check is not a substitute for applicable law or system owner policy.

## License

MIT
