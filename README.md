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
- Renders local analyst-authored ACH case files as non-probabilistic hypothesis-matrix reports

## Build

```powershell
cargo build --release
```

## Usage

```powershell
sourceledger collect "https://example.com/" --case "Example investigation"
sourceledger list
sourceledger report 1 --output report.md
```

The default database is `sourceledger.db` and snapshots are stored in `snapshots/`.

## Local CSV audit

`audit-csv` reads the CSV and optional boundary file from local disk only. It does not download datasets, contact source URLs, or upload input data. Provide one or both audit types:

```powershell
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

```powershell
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

## Local ACH worksheet

`ach` renders an analyst-authored JSON case file as a Markdown Analysis of Competing Hypotheses worksheet. It only reads local input and writes a local report; it does not collect evidence or contact source URLs.

```powershell
sourceledger ach case.json --output ach-report.md
```

The case file uses schema version 1. Each evidence item records its description, source identifier, analyst-entered source credibility/quality assessment, optional user-supplied URL, and optional original excerpt. For every evidence/hypothesis pair, enter `consistent`, `inconsistent`, `neutral`, or `unassessed`, plus the analyst's rationale. Omitted pairs appear as unassessed. Assumptions, uncertainties, and information gaps are listed separately.

```json
{
  "schema_version": 1,
  "title": "Example case",
  "analyst": "Analyst name",
  "assumptions": ["The supplied record is authentic; this has not been independently verified."],
  "uncertainties": ["The publication date is based on the source's own metadata."],
  "information_gaps": ["No independent confirmation of the reported timing."],
  "hypotheses": [
    {"id": "H1", "statement": "The reported event occurred as described."},
    {"id": "H2", "statement": "The report reflects a misunderstanding."}
  ],
  "evidence": [
    {
      "id": "E1",
      "description": "A contemporaneous public statement",
      "source": "Organization statement, 2026-01-15",
      "source_credibility": "Origin not independently verified; treat cautiously.",
      "source_url": "https://example.org/statement",
      "excerpt": "Relevant passage entered by the analyst."
    }
  ],
  "assessments": [
    {
      "evidence_id": "E1",
      "hypothesis_id": "H1",
      "assessment": "consistent",
      "rationale": "The timing aligns, but the statement does not independently establish the event."
    },
    {
      "evidence_id": "E1",
      "hypothesis_id": "H2",
      "assessment": "neutral",
      "rationale": "This item does not distinguish between the hypotheses."
    }
  ]
}
```

The matrix preserves analyst judgments and source references; it does not rank hypotheses, select an answer, calculate confidence, or turn counts of consistent/inconsistent evidence into a probability. Source credibility/quality assessments are free-text analyst judgments, not verified or scored by the tool. Use the worksheet to examine contradictions, source quality, assumptions, alternative explanations, uncertainty, and gaps. URLs and excerpts are recorded as supplied, not verified. This is an independent, general-purpose worksheet, not an official intelligence product or a claim of compliance with any government standard. See [SOURCE-NOTICE.md](SOURCE-NOTICE.md) for the public references and attribution details.

Use only with sources and scopes you are authorized to collect. A robots.txt check is not a substitute for applicable law or system owner policy.

## License

MIT
