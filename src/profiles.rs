use chrono::{SecondsFormat, Utc};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::Value;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

const API_BASE: &str = "https://api.worldbank.org/v2";
const MAX_REQUEST_ATTEMPTS: u32 = 3;
const INDICATORS: &[IndicatorSpec] = &[
    IndicatorSpec {
        id: "SP.POP.TOTL",
        label: "Total population",
        unit: "people",
        section: "Population",
    },
    IndicatorSpec {
        id: "AG.SRF.TOTL.K2",
        label: "Surface area",
        unit: "sq. km",
        section: "Geography",
    },
    IndicatorSpec {
        id: "NY.GDP.MKTP.CD",
        label: "GDP",
        unit: "current US$",
        section: "Economy",
    },
    IndicatorSpec {
        id: "NY.GDP.MKTP.KD.ZG",
        label: "GDP growth",
        unit: "%",
        section: "Economy",
    },
];

#[derive(Clone, Copy)]
struct IndicatorSpec {
    id: &'static str,
    label: &'static str,
    unit: &'static str,
    section: &'static str,
}

#[derive(Debug, Deserialize)]
struct CountryMetadata {
    id: String,
    name: String,
    #[serde(default, rename = "capitalCity")]
    capital_city: String,
    #[serde(default)]
    region: Option<NamedValue>,
    #[serde(default)]
    longitude: String,
    #[serde(default)]
    latitude: String,
}

#[derive(Debug, Deserialize)]
struct NamedValue {
    value: String,
}

#[derive(Debug, Deserialize)]
struct IndicatorObservation {
    date: String,
    value: Option<f64>,
}

#[derive(Debug)]
struct SourcedObservation {
    year: i32,
    value: f64,
}

struct CountryProfile {
    metadata: CountryMetadata,
    indicators: Vec<Option<SourcedObservation>>,
}

pub fn write_profiles(country_codes: &[&str], output: &Path) -> Result<(), Box<dyn Error>> {
    let client = Client::builder()
        .user_agent("sourceledger/0.1 (country-profiles)")
        .timeout(Duration::from_secs(30))
        .build()?;

    let mut profiles = Vec::with_capacity(country_codes.len());
    for code in country_codes {
        let metadata_url = format!("{API_BASE}/country/{code}?format=json");
        let metadata_response = fetch_text(&client, &metadata_url)?;
        let metadata = parse_country_response(&metadata_response)?
            .into_iter()
            .find(|country| country.id.eq_ignore_ascii_case(code))
            .ok_or_else(|| format!("World Bank returned no country metadata for {code}"))?;

        let mut indicators = Vec::with_capacity(INDICATORS.len());
        for spec in INDICATORS {
            let indicator_url = format!(
                "{API_BASE}/country/{code}/indicator/{}?format=json&per_page=100",
                spec.id
            );
            let response = fetch_text(&client, &indicator_url)?;
            indicators.push(latest_observation(&parse_indicator_response(&response)?));
        }
        profiles.push(CountryProfile {
            metadata,
            indicators,
        });
    }

    let generated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    fs::write(output, render_profiles(&profiles, &generated_at))?;
    Ok(())
}

fn fetch_text(client: &Client, url: &str) -> Result<String, Box<dyn Error>> {
    for attempt in 1..=MAX_REQUEST_ATTEMPTS {
        match client.get(url).send() {
            Ok(response) if is_retryable_status(response.status()) => {
                let status = response.status();
                if attempt == MAX_REQUEST_ATTEMPTS {
                    return Err(ProfileRequestError::Http {
                        url: url.to_string(),
                        message: format!("HTTP {status} after {MAX_REQUEST_ATTEMPTS} attempts"),
                    }
                    .into());
                }
            }
            Ok(response) => {
                let response = response.error_for_status().map_err(|error| {
                    ProfileRequestError::Http {
                        url: url.to_string(),
                        message: error.to_string(),
                    }
                })?;
                return response.text().map_err(|error| {
                    ProfileRequestError::Http {
                        url: url.to_string(),
                        message: error.to_string(),
                    }
                    .into()
                });
            }
            Err(error) if is_retryable_request_error(&error) => {
                if attempt == MAX_REQUEST_ATTEMPTS {
                    return Err(ProfileRequestError::Http {
                        url: url.to_string(),
                        message: format!("{error} after {MAX_REQUEST_ATTEMPTS} attempts"),
                    }
                    .into());
                }
            }
            Err(error) => {
                return Err(ProfileRequestError::Http {
                    url: url.to_string(),
                    message: error.to_string(),
                }
                .into());
            }
        }

        thread::sleep(Duration::from_millis(250 * u64::from(attempt)));
    }

    unreachable!("request attempts are bounded to at least one")
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || matches!(status.as_u16(), 500 | 502 | 503 | 504)
}

fn is_retryable_request_error(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect()
}

#[derive(Debug)]
enum ProfileRequestError {
    Http { url: String, message: String },
}

impl fmt::Display for ProfileRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http { url, message } => {
                write!(formatter, "World Bank request failed for {url}: {message}")
            }
        }
    }
}

impl Error for ProfileRequestError {}

fn parse_response_data<T: for<'de> Deserialize<'de>>(
    body: &str,
) -> Result<Vec<T>, Box<dyn Error>> {
    let envelope: Value = serde_json::from_str(body)?;
    let items = envelope
        .as_array()
        .ok_or("World Bank API response was not a JSON envelope array")?;
    let metadata = items
        .first()
        .and_then(Value::as_object)
        .ok_or("World Bank API response did not contain envelope metadata")?;
    if let Some(message) = metadata.get("message") {
        return Err(format!("World Bank API returned an error: {message}").into());
    }
    let data = items
        .get(1)
        .ok_or("World Bank API response did not contain a data array")?;
    if data.is_null() {
        return Ok(Vec::new());
    }
    if !data.is_array() {
        return Err("World Bank API response data was not an array".into());
    }
    Ok(serde_json::from_value(data.clone())?)
}

fn parse_country_response(body: &str) -> Result<Vec<CountryMetadata>, Box<dyn Error>> {
    parse_response_data(body)
}

fn parse_indicator_response(body: &str) -> Result<Vec<IndicatorObservation>, Box<dyn Error>> {
    parse_response_data(body)
}

fn latest_observation(observations: &[IndicatorObservation]) -> Option<SourcedObservation> {
    observations
        .iter()
        .filter_map(|observation| {
            Some(SourcedObservation {
                year: observation.date.parse().ok()?,
                value: observation.value?,
            })
        })
        .max_by_key(|observation| observation.year)
}

fn render_profiles(profiles: &[CountryProfile], generated_at: &str) -> String {
    let mut report = String::new();
    report.push_str("# Korean Peninsula country profiles\n\n");
    report.push_str(&format!("Generated at (UTC): `{generated_at}`\n\n"));
    report.push_str(
        "> Indicator values are the latest non-null observations returned by the World Bank API; \
each value includes its observation year. Country metadata is as retrieved at the generation \
time. Missing values are reported as unavailable. The World Bank API does not provide a \
government-system field, so no government classification is inferred.\n\n",
    );

    for profile in profiles {
        let code = profile.metadata.id.to_ascii_uppercase();
        let metadata_url = country_source_url(&code);
        report.push_str(&format!(
            "## {} ({code})\n\n",
            escape_cell(&profile.metadata.name)
        ));
        report.push_str("### Geography\n\n");
        report.push_str("| Field | Value | As of / observation year | Source |\n|---|---|---|---|\n");
        push_metadata_row(
            &mut report,
            "Capital",
            &profile.metadata.capital_city,
            generated_at,
            &metadata_url,
        );
        let region = profile
            .metadata
            .region
            .as_ref()
            .map(|value| value.value.as_str())
            .unwrap_or("");
        push_metadata_row(
            &mut report,
            "World Bank region",
            region,
            generated_at,
            &metadata_url,
        );
        let coordinates = if profile.metadata.latitude.is_empty()
            || profile.metadata.longitude.is_empty()
        {
            String::new()
        } else {
            format!("{}, {}", profile.metadata.latitude, profile.metadata.longitude)
        };
        push_metadata_row(
            &mut report,
            "Capital coordinates",
            &coordinates,
            generated_at,
            &metadata_url,
        );
        push_indicator_rows(&mut report, profile, "Geography", &code);

        report.push_str("\n### Population\n\n");
        report.push_str("| Indicator | Value | Observation year | Source |\n|---|---|---|---|\n");
        push_indicator_rows(&mut report, profile, "Population", &code);

        report.push_str("\n### Government\n\n");
        report.push_str(
            "The selected World Bank API does not provide government-system data; this profile \
does not infer a classification. Consult these official public references:\n\n",
        );
        if code == "KOR" {
            report.push_str("- [Republic of Korea: Executive, Legislature, and Judiciary](https://www.korea.net/Government/Constitution-and-Government/Executive-Legislature-and-Judiciary)\n");
        } else {
            report.push_str("- [Republic of Korea Ministry of Unification: Understanding North Korea publications](https://unikorea.go.kr/web/eng_unikorea/contents/Publications_understandingNK) — South Korean government analysis; the page includes a 2017 edition and is not a DPRK primary source.\n");
        }

        report.push_str("\n### Economy\n\n");
        report.push_str("| Indicator | Value | Observation year | Source |\n|---|---|---|---|\n");
        push_indicator_rows(&mut report, profile, "Economy", &code);
        report.push('\n');
    }

    report.push_str(
        "## Method and limitations\n\n\
- Data is requested from the World Bank Indicators API v2 at generation time; an API/network failure stops generation and is reported to the caller.\n\
- Each indicator is labeled with its World Bank observation year, which may differ across indicators and countries. `Generated at` records retrieval time, not the observation date.\n\
- Country metadata has no observation year in this API response and is labeled with the report retrieval date.\n\
- The World Bank API does not return a government-system field. Government reference links are provided for further reading and are not represented as extracted facts.\n\
- North Korea-related reference material from the Republic of Korea Ministry of Unification is a South Korean governmental assessment, not a primary DPRK government source.\n\
- Values reflect the cited source and may be estimates or revised later by the source publisher.\n",
    );
    report
}

fn push_metadata_row(
    report: &mut String,
    label: &str,
    value: &str,
    generated_at: &str,
    source_url: &str,
) {
    let value = if value.trim().is_empty() {
        "Unavailable in this API response"
    } else {
        value
    };
    let retrieved_date = generated_at.get(..10).unwrap_or(generated_at);
    report.push_str(&format!(
        "| {} | {} | Retrieved {retrieved_date} | [World Bank country metadata]({source_url}) |\n",
        escape_cell(label),
        escape_cell(value)
    ));
}

fn push_indicator_rows(report: &mut String, profile: &CountryProfile, section: &str, code: &str) {
    for (spec, observation) in INDICATORS.iter().zip(&profile.indicators) {
        if spec.section != section {
            continue;
        }
        let source_url = indicator_source_url(code, spec.id);
        match observation {
            Some(observation) => report.push_str(&format!(
                "| {} | {} {} | {} | [World Bank indicator `{}`]({source_url}) |\n",
                escape_cell(spec.label),
                format_number(observation.value),
                escape_cell(spec.unit),
                observation.year,
                spec.id
            )),
            None => report.push_str(&format!(
                "| {} | No non-null observation returned | — | [World Bank indicator `{}`]({source_url}) |\n",
                escape_cell(spec.label),
                spec.id
            )),
        }
    }
}

fn format_number(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{value:.0}")
    } else {
        value.to_string()
    }
}

fn escape_cell(value: &str) -> String {
    value.replace('|', "&#124;").replace(['\r', '\n'], " ")
}

fn country_source_url(code: &str) -> String {
    format!("{API_BASE}/country/{code}?format=json")
}

fn indicator_source_url(code: &str, indicator: &str) -> String {
    format!("{API_BASE}/country/{code}/indicator/{indicator}?format=json&per_page=100")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_country_metadata_and_preserves_region() {
        let body = r#"[{"page":1},[{"id":"KOR","name":"Korea, Rep.","capitalCity":"Seoul","region":{"value":"East Asia & Pacific"},"latitude":"37.5665","longitude":"126.9780"}]]"#;
        let countries = parse_country_response(body).unwrap();
        assert_eq!(countries[0].id, "KOR");
        assert_eq!(countries[0].region.as_ref().unwrap().value, "East Asia & Pacific");
    }

    #[test]
    fn selects_latest_non_null_indicator_observation() {
        let body = r#"[{"page":1},[{"date":"2025","value":null},{"date":"2024","value":51.5},{"date":"2023","value":50.0}]]"#;
        let observations = parse_indicator_response(body).unwrap();
        let latest = latest_observation(&observations).unwrap();
        assert_eq!(latest.year, 2024);
        assert_eq!(latest.value, 51.5);
    }

    #[test]
    fn reports_missing_indicators_and_source_years_without_inference() {
        let body = r#"[{"page":1},null]"#;
        let observations = parse_indicator_response(body).unwrap();
        assert!(latest_observation(&observations).is_none());
        let profile = CountryProfile {
            metadata: CountryMetadata {
                id: "PRK".into(),
                name: "Korea, Dem. People's Rep.".into(),
                capital_city: "Pyongyang".into(),
                region: None,
                longitude: String::new(),
                latitude: String::new(),
            },
            indicators: vec![
                None,
                Some(SourcedObservation {
                    year: 2020,
                    value: 120_000.0,
                }),
                None,
                None,
            ],
        };
        let report = render_profiles(&[profile], "2026-12-22T06:00:00Z");
        assert!(report.contains("No non-null observation returned"));
        assert!(report.contains("| Surface area | 120000 sq. km | 2020 |"));
        assert!(report.contains("does not provide government-system data"));
        assert!(report.contains("not a DPRK primary source"));
        assert!(report.contains("https://api.worldbank.org/v2/country/PRK/indicator/AG.SRF.TOTL.K2"));
    }

    #[test]
    fn malformed_api_payload_is_an_error() {
        assert!(parse_indicator_response(r#"{"message":"invalid"}"#).is_err());
    }

    #[test]
    fn world_bank_error_envelope_is_reported() {
        let error =
            parse_indicator_response(r#"[{"message":[{"id":"120","value":"Invalid value"}]}]"#)
                .unwrap_err();
        assert!(error.to_string().contains("Invalid value"));
    }

    #[test]
    fn retries_only_transient_http_statuses() {
        assert!(is_retryable_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert!(is_retryable_status(reqwest::StatusCode::SERVICE_UNAVAILABLE));
        assert!(!is_retryable_status(reqwest::StatusCode::BAD_REQUEST));
    }
}
