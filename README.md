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
- Audits user-provided CSV files locally for schedule and optional coordinate/boundary consistency
- Writes a JSON audit report with file hashes, rule version, run time, and user-declared provenance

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

## Local CSV audit

`audit-csv` reads the CSV and optional boundary file from local disk only. It does not download datasets, contact source URLs, or upload input data. Provide one or both audit types:

```powers
sourceledger audit-csv events.csv `
  --schedule-column "공연기간" `
  --source-url "https://data.example.org/events.csv" `
  --usage-terms "Example terms; recorded as supplied" `
  --output audit-report.json
```

Schedule cells use one or more semicolon-separated blocks in this format:

```text
YYYY.MM.DD~YYYY.MM.DD (월~금)
```

ISO dates (`YYYY-MM-DD`), Korean weekday ranges (`월~금`, including ranges that wrap over Sunday), and comma-separated weekdays (`화,목,토`) are supported. Each declared weekday must occur at least once within that block's inclusive date range. The validator checks this syntax and date consistency; it does not establish when an event actually occurs. For example, `"2024.05.01~2024.05.31 (월~금); 2024.06.01~2024.06.30 (토,일)"` contains two blocks.

Coordinate checks require all three columns and a user-provided GeoJSON `FeatureCollection` containing `Polygon` or `MultiPolygon` features. The administrative name must exactly match the configured feature property (default `name`), and coordinates use GeoJSON order (longitude, latitude):

```powers
sourceledger audit-csv events.csv `
  --latitude-column latitude --longitude-column longitude `
  --admin-column district --boundaries boundaries.geojson `
  --boundary-name-property district `
  --source-url "https://data.example.org/events.csv" `
  --usage-terms "CSV terms supplied by operator" `
  --boundary-source-url "https://data.example.org/boundaries.geojson" `
  --boundary-usage-terms "Boundary terms supplied by operator" `
  --output audit-report.json
```

The boundary file must contain polygon rings with valid longitude/latitude coordinates. Polygon holes are excluded from area membership. No boundary data is bundled or presumed authoritative: a result is only as reliable as the user-supplied geometry and names. The command performs no geocoding, address resolution, remote lookup, or boundary download. User-declared URLs and terms are recorded as metadata, not verified. The JSON report records SHA-256 hashes of the exact input files, the UTC run time, tool and rule versions, selected checks, record count, findings, and supplied provenance fields. When findings exist, the report is still written and the command exits with an error status.

Example CSV:

```csv
공연기간,latitude,longitude,district
"2024.05.01~2024.05.31 (월~금)",37.5665,126.9780,Seoul
```

Matching `boundaries.geojson` example (a simple rectangular polygon for illustration only; not authoritative geographic data):

```json
{
  "type": "FeatureCollection",
  "features": [{
    "type": "Feature",
    "properties": {"district": "Seoul"},
    "geometry": {
      "type": "Polygon",
      "coordinates": [[[126,37],[128,37],[128,38],[126,38],[126,37]]]
    }
  }]
}
```

Point-in-polygon checks use planar longitude/latitude coordinates and are not geodesic; they are not suitable for interpreting boundary geometry across the antimeridian.

See [SOURCE-NOTICE.md](SOURCE-NOTICE.md) for implementation provenance and inspiration.

Use only with sources and scopes you are authorized to collect. A robots.txt check is not a substitute for applicable law or system owner policy.

## License

MIT
