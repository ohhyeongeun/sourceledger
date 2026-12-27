use chrono::{Datelike, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

const RULES_VERSION: &str = "1";

pub struct AuditOptions {
    pub input: PathBuf,
    pub output: PathBuf,
    pub schedule_column: Option<String>,
    pub latitude_column: Option<String>,
    pub longitude_column: Option<String>,
    pub admin_column: Option<String>,
    pub boundaries: Option<PathBuf>,
    pub boundary_name_property: String,
    pub source_url: Option<String>,
    pub usage_terms: Option<String>,
    pub boundary_source_url: Option<String>,
    pub boundary_usage_terms: Option<String>,
}

#[derive(Serialize)]
struct FileProvenance {
    path: String,
    sha256: String,
    source_url: Option<String>,
    usage_terms: Option<String>,
}

#[derive(Serialize)]
struct AuditReport {
    schema_version: u8,
    tool: String,
    tool_version: String,
    rules_version: &'static str,
    run_at: String,
    input: FileProvenance,
    boundaries: Option<FileProvenance>,
    checks: Vec<String>,
    records_audited: usize,
    status: &'static str,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
struct Finding {
    record: usize,
    field: String,
    code: &'static str,
    message: String,
}

#[derive(Clone, Copy)]
struct Point {
    longitude: f64,
    latitude: f64,
}

struct Boundary {
    name: String,
    polygons: Vec<Polygon>,
}

struct Polygon {
    rings: Vec<Vec<Point>>,
}

pub fn run(options: AuditOptions) -> Result<(), Box<dyn Error>> {
    validate_options(&options)?;
    if paths_refer_to_same_file(&options.input, &options.output)
        || options
            .boundaries
            .as_ref()
            .is_some_and(|path| paths_refer_to_same_file(path, &options.output))
    {
        return Err("The report output must not overwrite an input file".into());
    }

    let input_bytes = fs::read(&options.input)?;
    let input_hash = sha256(&input_bytes);

    let boundary_data = if let Some(path) = &options.boundaries {
        let bytes = fs::read(path)?;
        let boundaries = parse_boundaries(&bytes, &options.boundary_name_property)?;
        Some((
            boundaries,
            FileProvenance {
                path: path.display().to_string(),
                sha256: sha256(&bytes),
                source_url: options.boundary_source_url.clone(),
                usage_terms: options.boundary_usage_terms.clone(),
            },
        ))
    } else {
        None
    };

    let mut reader = csv::ReaderBuilder::new().from_reader(input_bytes.as_slice());
    let headers = reader.headers()?.clone();
    let schedule_index = options
        .schedule_column
        .as_deref()
        .map(|column| column_index(&headers, column))
        .transpose()?;
    let coordinate_indexes = options
        .latitude_column
        .as_deref()
        .zip(options.longitude_column.as_deref())
        .zip(options.admin_column.as_deref())
        .map(|((latitude, longitude), admin)| {
            Ok::<_, Box<dyn Error>>((
                column_index(&headers, latitude)?,
                column_index(&headers, longitude)?,
                column_index(&headers, admin)?,
            ))
        })
        .transpose()?;

    let mut findings = Vec::new();
    let mut records_audited = 0;
    for record_result in reader.records() {
        let record = record_result?;
        records_audited += 1;

        if let (Some(index), Some(column)) = (schedule_index, &options.schedule_column) {
            let value = record.get(index).unwrap_or("").trim();
            if value.is_empty() {
                findings.push(Finding {
                    record: records_audited,
                    field: column.clone(),
                    code: "schedule_empty",
                    message: "Schedule value is empty".to_string(),
                });
            } else if let Err(message) = validate_schedule(value) {
                findings.push(Finding {
                    record: records_audited,
                    field: column.clone(),
                    code: "schedule_invalid",
                    message,
                });
            }
        }

        if let (Some((latitude_index, longitude_index, admin_index)), Some((boundaries, _))) =
            (coordinate_indexes, &boundary_data)
        {
            let latitude_value = record.get(latitude_index).unwrap_or("").trim();
            let longitude_value = record.get(longitude_index).unwrap_or("").trim();
            let admin = record.get(admin_index).unwrap_or("").trim();
            let coordinate = parse_coordinate(latitude_value, longitude_value);
            match coordinate {
                Err(message) => findings.push(Finding {
                    record: records_audited,
                    field: format!(
                        "{},{}",
                        options.latitude_column.as_deref().unwrap_or(""),
                        options.longitude_column.as_deref().unwrap_or("")
                    ),
                    code: "coordinate_invalid",
                    message,
                }),
                Ok(_) if admin.is_empty() => findings.push(Finding {
                    record: records_audited,
                    field: options.admin_column.clone().unwrap_or_default(),
                    code: "administrative_area_empty",
                    message: "Administrative-area value is empty".to_string(),
                }),
                Ok(point) => {
                    let named_boundaries: Vec<_> = boundaries
                        .iter()
                        .filter(|boundary| boundary.name == admin)
                        .collect();
                    if named_boundaries.is_empty() {
                        findings.push(Finding {
                            record: records_audited,
                            field: options.admin_column.clone().unwrap_or_default(),
                            code: "boundary_name_not_found",
                            message: format!("No supplied boundary is named {admin:?}"),
                        });
                    } else if !named_boundaries.iter().any(|boundary| {
                        boundary
                            .polygons
                            .iter()
                            .any(|polygon| polygon_contains(polygon, point))
                    }) {
                        findings.push(Finding {
                            record: records_audited,
                            field: options.admin_column.clone().unwrap_or_default(),
                            code: "coordinate_area_mismatch",
                            message: format!(
                                "Coordinate is outside the supplied boundary named {admin:?}"
                            ),
                        });
                    }
                }
            }
        }
    }

    let mut checks = Vec::new();
    if let Some(column) = &options.schedule_column {
        checks.push(format!("schedule:{column}"));
    }
    if coordinate_indexes.is_some() {
        if let (Some(latitude), Some(longitude), Some(admin)) = (
            &options.latitude_column,
            &options.longitude_column,
            &options.admin_column,
        ) {
            checks.push(format!(
                "coordinate-boundary:{latitude},{longitude},{admin}"
            ));
        }
    }
    let report = AuditReport {
        schema_version: 1,
        tool: "sourceledger audit-csv".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        rules_version: RULES_VERSION,
        run_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        input: FileProvenance {
            path: options.input.display().to_string(),
            sha256: input_hash,
            source_url: options.source_url,
            usage_terms: options.usage_terms,
        },
        boundaries: boundary_data.map(|(_, provenance)| provenance),
        checks,
        records_audited,
        status: if findings.is_empty() {
            "passed"
        } else {
            "findings"
        },
        findings,
    };

    let mut report_bytes = serde_json::to_vec_pretty(&report)?;
    report_bytes.push(b'\n');
    fs::write(&options.output, report_bytes)?;
    println!(
        "Audited {records_audited} record(s); {} finding(s). Wrote {}",
        report.findings.len(),
        options.output.display()
    );
    if !report.findings.is_empty() {
        return Err(format!(
            "Audit found {} issue(s); see {}",
            report.findings.len(),
            options.output.display()
        )
        .into());
    }
    Ok(())
}

fn validate_options(options: &AuditOptions) -> Result<(), Box<dyn Error>> {
    let any_coordinate_option = options.latitude_column.is_some()
        || options.longitude_column.is_some()
        || options.admin_column.is_some()
        || options.boundaries.is_some();
    if options.schedule_column.is_none() && !any_coordinate_option {
        return Err("Specify --schedule-column, or all coordinate columns and --boundaries".into());
    }

    let coordinate_options_present = options.latitude_column.is_some()
        && options.longitude_column.is_some()
        && options.admin_column.is_some()
        && options.boundaries.is_some();
    if any_coordinate_option && !coordinate_options_present {
        return Err(
            "Coordinate validation requires --latitude-column, --longitude-column, --admin-column, and --boundaries"
                .into(),
        );
    }

    if options.boundary_name_property.trim().is_empty() {
        return Err("--boundary-name-property must not be empty".into());
    }
    if options.boundaries.is_none()
        && (options.boundary_source_url.is_some() || options.boundary_usage_terms.is_some())
    {
        return Err(
            "Boundary source metadata can only be supplied when --boundaries is used".into(),
        );
    }
    Ok(())
}

fn column_index(headers: &csv::StringRecord, name: &str) -> Result<usize, Box<dyn Error>> {
    let mut indexes = headers
        .iter()
        .enumerate()
        .filter_map(|(index, header)| (header == name).then_some(index));
    let index = indexes
        .next()
        .ok_or_else(|| format!("CSV has no column named {name:?}"))?;
    if indexes.next().is_some() {
        return Err(format!("CSV has more than one column named {name:?}").into());
    }
    Ok(index)
}

fn validate_schedule(value: &str) -> Result<(), String> {
    let blocks: Vec<_> = value.split(';').map(str::trim).collect();
    if blocks.iter().any(|block| block.is_empty()) {
        return Err("Schedule contains an empty block".to_string());
    }
    for (block_index, block) in blocks.iter().enumerate() {
        validate_schedule_block(block)
            .map_err(|message| format!("Block {}: {message}", block_index + 1))?;
    }
    Ok(())
}

fn validate_schedule_block(block: &str) -> Result<(), String> {
    let block = block.trim();
    let Some(without_weekdays) = block.strip_suffix(')') else {
        return Err("Expected a weekday expression in parentheses".to_string());
    };
    let Some((date_range, weekday_expression)) = without_weekdays.rsplit_once('(') else {
        return Err("Expected a weekday expression in parentheses".to_string());
    };
    let Some((start_text, end_text)) = date_range.trim().split_once('~') else {
        return Err("Expected a start~end date range".to_string());
    };
    let start = parse_date(start_text.trim())
        .ok_or_else(|| "Start date must use YYYY.MM.DD or YYYY-MM-DD".to_string())?;
    let end = parse_date(end_text.trim())
        .ok_or_else(|| "End date must use YYYY.MM.DD or YYYY-MM-DD".to_string())?;
    if end < start {
        return Err("End date is before start date".to_string());
    }

    let declared_weekdays = parse_weekdays(weekday_expression.trim())?;
    let days_in_range = weekdays_in_range(start, end);
    if let Some(missing_day) = declared_weekdays
        .iter()
        .find(|weekday| !days_in_range.contains(weekday))
    {
        return Err(format!(
            "Declared weekday {} does not occur within the date range",
            weekday_name(*missing_day)
        ));
    }
    Ok(())
}

fn parse_date(value: &str) -> Option<chrono::NaiveDate> {
    chrono::NaiveDate::parse_from_str(value, "%Y.%m.%d")
        .or_else(|_| chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d"))
        .ok()
}

fn parse_weekdays(value: &str) -> Result<Vec<u32>, String> {
    if value.is_empty() {
        return Err("Weekday expression must not be empty".to_string());
    }
    let mut weekdays = Vec::new();
    let mut seen = HashSet::new();
    for part in value.split(',').map(str::trim) {
        if part.is_empty() {
            return Err("Weekday expression contains an empty item".to_string());
        }
        let expanded = if let Some((start, end)) = part.split_once('~') {
            if end.contains('~') {
                return Err(format!("Invalid weekday range {part:?}"));
            }
            let start = parse_weekday(start.trim())
                .ok_or_else(|| format!("Unknown weekday in {part:?}"))?;
            let end =
                parse_weekday(end.trim()).ok_or_else(|| format!("Unknown weekday in {part:?}"))?;
            let mut range = vec![start];
            let mut current = start;
            while current != end {
                current = (current + 1) % 7;
                range.push(current);
            }
            range
        } else {
            vec![parse_weekday(part).ok_or_else(|| format!("Unknown weekday {part:?}"))?]
        };
        for weekday in expanded {
            if !seen.insert(weekday) {
                return Err(format!(
                    "Weekday {} is listed more than once",
                    weekday_name(weekday)
                ));
            }
            weekdays.push(weekday);
        }
    }
    Ok(weekdays)
}

fn parse_weekday(value: &str) -> Option<u32> {
    match value {
        "월" => Some(0),
        "화" => Some(1),
        "수" => Some(2),
        "목" => Some(3),
        "금" => Some(4),
        "토" => Some(5),
        "일" => Some(6),
        _ => None,
    }
}

fn weekday_name(weekday: u32) -> &'static str {
    match weekday {
        0 => "월",
        1 => "화",
        2 => "수",
        3 => "목",
        4 => "금",
        5 => "토",
        _ => "일",
    }
}

fn weekdays_in_range(start: chrono::NaiveDate, end: chrono::NaiveDate) -> HashSet<u32> {
    if (end - start).num_days() >= 6 {
        return (0..7).collect();
    }
    let mut weekdays = HashSet::new();
    let mut date = start;
    while date <= end {
        weekdays.insert(date.weekday().num_days_from_monday());
        date += chrono::Duration::days(1);
    }
    weekdays
}

fn parse_coordinate(latitude: &str, longitude: &str) -> Result<Point, String> {
    let latitude = latitude
        .parse::<f64>()
        .map_err(|_| "Latitude is not a number".to_string())?;
    let longitude = longitude
        .parse::<f64>()
        .map_err(|_| "Longitude is not a number".to_string())?;
    if !latitude.is_finite() || !(-90.0..=90.0).contains(&latitude) {
        return Err("Latitude must be between -90 and 90".to_string());
    }
    if !longitude.is_finite() || !(-180.0..=180.0).contains(&longitude) {
        return Err("Longitude must be between -180 and 180".to_string());
    }
    Ok(Point {
        longitude,
        latitude,
    })
}

fn parse_boundaries(bytes: &[u8], name_property: &str) -> Result<Vec<Boundary>, Box<dyn Error>> {
    let document: Value = serde_json::from_slice(bytes)?;
    if document.get("type").and_then(Value::as_str) != Some("FeatureCollection") {
        return Err("Boundary file must be a GeoJSON FeatureCollection".into());
    }
    let features = document
        .get("features")
        .and_then(Value::as_array)
        .ok_or("GeoJSON FeatureCollection must contain a features array")?;
    if features.is_empty() {
        return Err("GeoJSON FeatureCollection must contain at least one feature".into());
    }
    let mut boundaries = Vec::new();
    for (feature_index, feature) in features.iter().enumerate() {
        let properties = feature
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("Feature {} has no properties object", feature_index + 1))?;
        let name = properties
            .get(name_property)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                format!(
                    "Feature {} has no non-empty string property {name_property:?}",
                    feature_index + 1
                )
            })?;
        let geometry = feature
            .get("geometry")
            .filter(|geometry| !geometry.is_null())
            .ok_or_else(|| format!("Feature {} has no geometry", feature_index + 1))?;
        let geometry_type = geometry
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Feature {} has no geometry type", feature_index + 1))?;
        let coordinates = geometry
            .get("coordinates")
            .ok_or_else(|| format!("Feature {} has no coordinates", feature_index + 1))?;
        let polygons = match geometry_type {
            "Polygon" => vec![parse_polygon(coordinates, feature_index + 1)?],
            "MultiPolygon" => {
                let raw_polygons = coordinates.as_array().ok_or_else(|| {
                    format!(
                        "Feature {} MultiPolygon coordinates must be an array",
                        feature_index + 1
                    )
                })?;
                if raw_polygons.is_empty() {
                    return Err(format!(
                        "Feature {} MultiPolygon coordinates must contain at least one polygon",
                        feature_index + 1
                    )
                    .into());
                }
                raw_polygons
                    .iter()
                    .map(|polygon| parse_polygon(polygon, feature_index + 1))
                    .collect::<Result<_, _>>()?
            }
            _ => {
                return Err(format!(
                    "Feature {} uses unsupported geometry {geometry_type:?}; use Polygon or MultiPolygon",
                    feature_index + 1
                )
                .into());
            }
        };
        boundaries.push(Boundary {
            name: name.to_string(),
            polygons,
        });
    }
    Ok(boundaries)
}

fn parse_polygon(coordinates: &Value, feature_index: usize) -> Result<Polygon, Box<dyn Error>> {
    let raw_rings = coordinates.as_array().ok_or_else(|| {
        format!("Feature {feature_index} polygon coordinates must be an array of rings")
    })?;
    if raw_rings.is_empty() {
        return Err(format!("Feature {feature_index} polygon has no rings").into());
    }
    let mut rings = Vec::new();
    for (ring_index, raw_ring) in raw_rings.iter().enumerate() {
        let raw_points = raw_ring.as_array().ok_or_else(|| {
            format!(
                "Feature {feature_index} ring {} must be an array",
                ring_index + 1
            )
        })?;
        if raw_points.len() < 4 {
            return Err(format!(
                "Feature {feature_index} ring {} needs at least four positions",
                ring_index + 1
            )
            .into());
        }
        let mut points = Vec::new();
        for raw_point in raw_points {
            let coordinates = raw_point.as_array().ok_or_else(|| {
                format!("Feature {feature_index} ring positions must be coordinate arrays")
            })?;
            if coordinates.len() < 2 {
                return Err(format!(
                    "Feature {feature_index} ring position needs longitude and latitude"
                )
                .into());
            }
            let longitude = coordinates[0]
                .as_f64()
                .ok_or_else(|| format!("Feature {feature_index} longitude must be numeric"))?;
            let latitude = coordinates[1]
                .as_f64()
                .ok_or_else(|| format!("Feature {feature_index} latitude must be numeric"))?;
            if !longitude.is_finite()
                || !(-180.0..=180.0).contains(&longitude)
                || !latitude.is_finite()
                || !(-90.0..=90.0).contains(&latitude)
            {
                return Err(
                    format!("Feature {feature_index} contains out-of-range coordinates").into(),
                );
            }
            points.push(Point {
                longitude,
                latitude,
            });
        }
        let first = points.first().expect("ring has at least four points");
        let last = points.last().expect("ring has at least four points");
        if first.longitude != last.longitude || first.latitude != last.latitude {
            return Err(format!(
                "Feature {feature_index} ring {} is not closed",
                ring_index + 1
            )
            .into());
        }
        rings.push(points);
    }
    Ok(Polygon { rings })
}

fn polygon_contains(polygon: &Polygon, point: Point) -> bool {
    let Some(exterior) = polygon.rings.first() else {
        return false;
    };
    point_in_ring(exterior, point)
        && !polygon.rings[1..]
            .iter()
            .any(|hole| point_in_ring(hole, point))
}

fn point_in_ring(ring: &[Point], point: Point) -> bool {
    let mut inside = false;
    for index in 0..ring.len() - 1 {
        let first = ring[index];
        let second = ring[index + 1];
        if point_on_segment(point, first, second) {
            return true;
        }
        let crosses_latitude =
            (first.latitude > point.latitude) != (second.latitude > point.latitude);
        if crosses_latitude {
            let crossing_longitude = (second.longitude - first.longitude)
                * (point.latitude - first.latitude)
                / (second.latitude - first.latitude)
                + first.longitude;
            if point.longitude < crossing_longitude {
                inside = !inside;
            }
        }
    }
    inside
}

fn point_on_segment(point: Point, start: Point, end: Point) -> bool {
    const EPSILON: f64 = 1e-10;
    let cross = (point.latitude - start.latitude) * (end.longitude - start.longitude)
        - (point.longitude - start.longitude) * (end.latitude - start.latitude);
    if cross.abs() > EPSILON {
        return false;
    }
    point.longitude >= start.longitude.min(end.longitude) - EPSILON
        && point.longitude <= start.longitude.max(end.longitude) + EPSILON
        && point.latitude >= start.latitude.min(end.latitude) - EPSILON
        && point.latitude <= start.latitude.max(end.latitude) + EPSILON
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn paths_refer_to_same_file(first: &Path, second: &Path) -> bool {
    first
        .canonicalize()
        .ok()
        .zip(second.canonicalize().ok())
        .is_some_and(|(first, second)| first == second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_accepts_weekday_ranges_lists_and_multiple_blocks() {
        assert!(
            validate_schedule("2024.05.01~2024.05.31 (월~금); 2024-06-01~2024-06-30 (토,일)")
                .is_ok()
        );
    }

    #[test]
    fn schedule_rejects_weekday_not_present_in_its_date_range() {
        let error = validate_schedule("2024.05.06~2024.05.07 (일)").unwrap_err();
        assert!(error.contains("Block 1"));
        assert!(error.contains("일"));
    }

    #[test]
    fn schedule_rejects_bad_or_empty_blocks() {
        assert!(validate_schedule("2024.05.01~2024.05.02 (월);").is_err());
        assert!(validate_schedule("2024.05.01~2024.05.02 (월~월)").is_err());
    }

    #[test]
    fn polygon_validation_includes_shell_excludes_holes_and_rejects_outside() {
        let polygon: Polygon = serde_json::from_str(
            r#"[[[0,0],[10,0],[10,10],[0,10],[0,0]],[[4,4],[6,4],[6,6],[4,6],[4,4]]]"#,
        )
        .ok()
        .and_then(|value: Value| parse_polygon(&value, 1).ok())
        .unwrap();
        assert!(polygon_contains(
            &polygon,
            Point {
                longitude: 2.0,
                latitude: 2.0
            }
        ));
        assert!(!polygon_contains(
            &polygon,
            Point {
                longitude: 5.0,
                latitude: 5.0
            }
        ));
        assert!(!polygon_contains(
            &polygon,
            Point {
                longitude: 12.0,
                latitude: 5.0
            }
        ));
    }

    #[test]
    fn boundaries_require_geojson_feature_collection() {
        assert!(parse_boundaries(br#"{"type":"Polygon"}"#, "name").is_err());
    }

    #[test]
    fn boundaries_reject_empty_multipolygon_coordinates() {
        let Err(error) = parse_boundaries(
            br#"{"type":"FeatureCollection","features":[{"type":"Feature","properties":{"name":"Example"},"geometry":{"type":"MultiPolygon","coordinates":[]}}]}"#,
            "name",
        ) else {
            panic!("empty MultiPolygon coordinates must be rejected");
        };
        let error = error.to_string();
        assert!(error.contains("at least one polygon"), "{error}");
    }

    #[test]
    fn coordinates_must_be_finite_and_within_geographic_ranges() {
        assert!(parse_coordinate("37.5", "127.0").is_ok());
        assert!(parse_coordinate("91", "127").is_err());
        assert!(parse_coordinate("NaN", "127").is_err());
    }

    #[test]
    fn audit_writes_report_with_provenance_for_user_supplied_csv() {
        let directory = temporary_directory();
        fs::create_dir(&directory).unwrap();
        let input = directory.join("input.csv");
        let output = directory.join("report.json");
        fs::write(&input, "schedule\n2024.05.01~2024.05.31 (월~금)\n").unwrap();

        run(AuditOptions {
            input: input.clone(),
            output: output.clone(),
            schedule_column: Some("schedule".to_string()),
            latitude_column: None,
            longitude_column: None,
            admin_column: None,
            boundaries: None,
            boundary_name_property: "name".to_string(),
            source_url: Some("https://example.org/source.csv".to_string()),
            usage_terms: Some("terms as supplied".to_string()),
            boundary_source_url: None,
            boundary_usage_terms: None,
        })
        .unwrap();

        let report: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
        assert_eq!(report["status"], "passed");
        assert_eq!(report["records_audited"], 1);
        assert_eq!(
            report["input"]["sha256"],
            sha256(&fs::read(&input).unwrap())
        );
        assert_eq!(
            report["input"]["source_url"],
            "https://example.org/source.csv"
        );
        assert_eq!(report["input"]["usage_terms"], "terms as supplied");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn audit_writes_findings_for_a_coordinate_outside_named_boundary() {
        let directory = temporary_directory();
        fs::create_dir(&directory).unwrap();
        let input = directory.join("input.csv");
        let boundaries = directory.join("boundaries.geojson");
        let output = directory.join("report.json");
        fs::write(&input, "lat,lon,district\n15,15,Example\n").unwrap();
        fs::write(
            &boundaries,
            r#"{"type":"FeatureCollection","features":[{"type":"Feature","properties":{"name":"Example"},"geometry":{"type":"Polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]}}]}"#,
        )
        .unwrap();

        let result = run(AuditOptions {
            input,
            output: output.clone(),
            schedule_column: None,
            latitude_column: Some("lat".to_string()),
            longitude_column: Some("lon".to_string()),
            admin_column: Some("district".to_string()),
            boundaries: Some(boundaries),
            boundary_name_property: "name".to_string(),
            source_url: None,
            usage_terms: None,
            boundary_source_url: None,
            boundary_usage_terms: None,
        });
        assert!(result.is_err());

        let report: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
        assert_eq!(report["status"], "findings");
        assert_eq!(report["findings"][0]["code"], "coordinate_area_mismatch");
        assert_eq!(
            report["checks"][0],
            "coordinate-boundary:lat,lon,district"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    fn temporary_directory() -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "sourceledger-audit-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }
}
