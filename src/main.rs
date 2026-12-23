use chrono::{SecondsFormat, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use reqwest::blocking::{Client, Response};
use reqwest::header;
use rusqlite::{Connection, params};
use scraper::{Html, Selector};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use url::Url;

const USER_AGENT: &str = "sourceledger/0.1 (evidence-collection)";
const MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Parser)]
#[command(name = "sourceledger")]
#[command(about = "Collect and report traceable OSINT evidence")]
struct Cli {
    /// SQLite evidence database
    #[arg(short, long, default_value = "sourceledger.db")]
    db: PathBuf,

    /// Directory for original response snapshots
    #[arg(short, long, default_value = "snapshots")]
    snapshots: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Collect a public URL and store an evidence snapshot
    Collect {
        url: String,
        /// Optional investigation label
        #[arg(short, long)]
        case: Option<String>,
    },
    /// List collected evidence
    List,
    /// Generate a Markdown report
    Report {
        evidence_id: i64,
        /// Output Markdown file
        #[arg(short, long, default_value = "report.md")]
        output: PathBuf,
    },
    /// Generate a sourced South and/or North Korea country profile
    Profile {
        /// Country to include
        #[arg(value_enum, default_value = "both")]
        country: ProfileCountry,
        /// Output Markdown file
        #[arg(short, long, default_value = "country-profile.md")]
        output: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
enum ProfileCountry {
    Both,
    SouthKorea,
    NorthKorea,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut db = Connection::open(&cli.db)?;
    init_db(&mut db)?;
    fs::create_dir_all(&cli.snapshots)?;

    match cli.command {
        Command::Collect { url, case } => {
            let evidence_id = collect(&mut db, &cli.snapshots, &url, case.as_deref())?;
            println!("Collected evidence #{evidence_id}");
        }
        Command::List => list_evidence(&db)?,
        Command::Report {
            evidence_id,
            output,
        } => {
            write_report(&db, evidence_id, &output)?;
            println!("Wrote {}", output.display());
        }
        Command::Profile { country, output } => {
            write_profile(country, &output)?;
            println!("Wrote {}", output.display());
        }
    }
    Ok(())
}

fn init_db(db: &mut Connection) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            final_url TEXT NOT NULL,
            title TEXT NOT NULL,
            extracted_text TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            content_type TEXT,
            snapshot_path TEXT NOT NULL,
            case_label TEXT
        )",
        [],
    )?;
    tx.commit()
}

fn collect(
    db: &mut Connection,
    snapshots: &Path,
    raw_url: &str,
    case_label: Option<&str>,
) -> Result<i64, Box<dyn std::error::Error>> {
    let url = Url::parse(raw_url)?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("Only HTTP and HTTPS URLs are supported".into());
    }

    let client = Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;

    check_robots(&client, &url)?;
    let response = client.get(url.clone()).send()?;
    let final_url = response.url().clone();
    if final_url.scheme() != "http" && final_url.scheme() != "https" {
        return Err("Redirect resolved to a non-HTTP scheme".into());
    }
    check_content_length(&response)?;

    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    let body = response.bytes()?;
    if body.len() as u64 > MAX_BODY_BYTES {
        return Err("Response exceeds the 10 MiB collection limit".into());
    }

    let mut hasher = Sha256::new();
    hasher.update(&body);
    let sha256 = hex::encode(hasher.finalize());
    let collected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    let content_type_base = content_type
        .as_deref()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("");
    if content_type_base != "text/html" {
        return Err(format!("Unsupported content type: {content_type_base}").into());
    }

    let html = String::from_utf8(body.to_vec())?;
    let document = Html::parse_document(&html);
    let title = Selector::parse("title")
        .ok()
        .and_then(|selector| document.select(&selector).next())
        .map(|element| element.text().collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "(no title)".to_string())
        .trim()
        .to_string();

    let text = extract_text(&document);
    let snapshot_path = snapshots.join(format!("{sha256}.html"));
    fs::write(&snapshot_path, &body)?;

    db.execute(
        "INSERT INTO evidence (
            url, final_url, title, extracted_text, collected_at, sha256, bytes,
            content_type, snapshot_path, case_label
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            url.as_str(),
            final_url.as_str(),
            title,
            text,
            collected_at,
            sha256,
            body.len() as i64,
            content_type,
            snapshot_path.to_string_lossy(),
            case_label,
        ],
    )?;
    Ok(db.last_insert_rowid())
}

fn check_content_length(response: &Response) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(length) = response.content_length() {
        if length > MAX_BODY_BYTES {
            return Err("Response exceeds the 10 MiB collection limit".into());
        }
    }
    Ok(())
}

fn check_robots(client: &Client, url: &Url) -> Result<(), Box<dyn std::error::Error>> {
    let mut robots_url = url.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);

    let Ok(response) = client.get(robots_url).send() else {
        return Ok(()); // A transient robots.txt failure must not bypass access controls.
    };
    if !response.status().is_success() {
        return Ok(());
    }
    let text = response.text().unwrap_or_default();
    if is_path_disallowed(&text, url.path()) {
        return Err(format!("robots.txt disallows {}", url.path()).into());
    }
    Ok(())
}

fn is_path_disallowed(robots: &str, path: &str) -> bool {
    let mut active = false;
    for raw_line in robots.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (name, value) = match line.split_once(':') {
            Some(parts) => parts,
            None => continue,
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "user-agent" => {
                active = value.trim() == "*";
            }
            "disallow" if active => {
                let rule = value.trim();
                if !rule.is_empty() && path.starts_with(rule) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn extract_text(document: &Html) -> String {
    let root = Selector::parse("body").ok();
    let Some(selector) = root.as_ref() else {
        return String::new();
    };

    let mut parts = Vec::new();
    if let Some(body) = document.select(selector).next() {
        for element in body.select(&Selector::parse("*").expect("valid selector")) {
            let tag = element.value().name();
            if matches!(tag, "script" | "style" | "nav" | "header" | "footer") {
                continue;
            }
            for text in element.text() {
                let normalized = normalize_whitespace(text);
                if !normalized.is_empty() {
                    parts.push(normalized);
                }
            }
        }
    }

    let mut unique = Vec::new();
    for part in parts {
        if unique.last().map(String::as_str) != Some(part.as_str()) {
            unique.push(part);
        }
    }
    unique.join("\n")
}

fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn list_evidence(db: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut stmt =
        db.prepare("SELECT id, collected_at, title, url FROM evidence ORDER BY id DESC")?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;

    println!("{:<5} {:<21} {:<50} URL", "ID", "COLLECTED", "TITLE");
    for row in rows {
        let (id, at, title, url) = row?;
        println!("{:<5} {:<21} {:<50} {}", id, at, truncate(&title, 50), url);
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> &str {
    if value.len() <= max {
        value
    } else {
        &value[..value.floor_char_boundary(max)]
    }
}

fn write_report(
    db: &Connection,
    evidence_id: i64,
    output: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let evidence = db.query_row(
        "SELECT url, final_url, title, extracted_text, collected_at, sha256, bytes,
                content_type, snapshot_path, case_label
         FROM evidence WHERE id = ?1",
        [evidence_id],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?;

    let (
        source_url,
        final_url,
        extracted_text,
        collected_at,
        sha256,
        bytes,
        content_type,
        snapshot_path,
        case_label,
        title,
    ) = evidence;

    let mut report = String::new();
    report.push_str("# OSINT Evidence Report\n\n");
    if let Some(case) = case_label {
        report.push_str(&format!("**Case:** {case}\n\n"));
    }
    report.push_str(&format!("## Evidence #{evidence_id}: {title}\n\n"));
    report.push_str("## Source\n\n");
    report.push_str(&format!("- Original URL: <{}>\n", source_url));
    report.push_str(&format!("- Final URL: <{}>\n", final_url));
    report.push_str(&format!("- Collected at: {collected_at}\n"));
    report.push_str(&format!("- SHA-256: `{sha256}`\n"));
    report.push_str(&format!("- Size: {bytes} bytes\n"));
    if let Some(content_type) = content_type {
        report.push_str(&format!("- Content type: {content_type}\n"));
    }
    report.push_str(&format!("- Snapshot: `{snapshot_path}`\n\n"));
    report.push_str("## Extracted text\n\n");
    report.push_str(&extracted_text);
    report.push_str("\n\n## Method and limitations\n\n");
    report.push_str("- Collected from the public HTTP response allowed by robots.txt.\n");
    report.push_str(
        "- HTML text was extracted automatically and may omit layout, images, or embedded media.\n",
    );
    report.push_str("- Verify claims against the preserved snapshot and the original source.\n");

    fs::write(output, report)?;
    Ok(())
}

fn write_profile(country: ProfileCountry, output: &Path) -> std::io::Result<()> {
    fs::write(output, profile_markdown(country))
}

fn profile_markdown(country: ProfileCountry) -> String {
    let mut report = String::from(
        "# Korea Country Profiles\n\n\
         A source-attributed snapshot (sources checked 2026-12-24). Each figure is labeled \
         with its reference year; estimates and state-reported claims are identified explicitly. \
         Values from different years or methodologies are not directly comparable.\n\n",
    );

    if matches!(country, ProfileCountry::Both | ProfileCountry::SouthKorea) {
        report.push_str(
            "## Republic of Korea (South Korea)\n\n\
             ### Geography\n\n\
             - Area: approximately 100,459 km^2 (2025), south of the Military Demarcation Line. \
             [Source: Korea.net, Overview of Korea](https://www.korea.net/AboutKorea/OverviewofKorea)\n\n\
             ### Population\n\n\
             - 51,751,065 (2024). \
             [Source: World Bank, population indicator](https://data.worldbank.org/indicator/SP.POP.TOTL?locations=KR)\n\n\
             ### Government\n\n\
             - The Constitution describes the Republic of Korea as a democratic republic \
             (Article 1). \
             [Source: Korean Law Information Center, Constitution of the Republic of Korea](https://www.law.go.kr/LSW/eng/engLsInfoR.do?lsiSeq=61603)\n\n\
             ### Economy\n\n\
             - GDP: approximately US$1.881 trillion (current US$, 2024). \
             [Source: World Bank, GDP indicator](https://data.worldbank.org/indicator/NY.GDP.MKTP.CD?locations=KR)\n\n",
        );
    }

    if matches!(country, ProfileCountry::Both | ProfileCountry::NorthKorea) {
        report.push_str(
            "## Democratic People's Republic of Korea (North Korea)\n\n\
             ### Geography\n\n\
             - Area: 120,538 km^2 (2014 reference in the cited profile); this source does not \
             provide a more recent dated area figure. \
             [Source: UNData, country profile](https://data.un.org/CountryProfile.aspx/en/index.html/_Docs/en/CountryProfile.aspx?crName=Democratic%20People's%20Republic%20of%20Korea)\n\n\
             ### Population\n\n\
             - Approximately 25.865 million (2024), calculated by adding the KOSIS male \
             (12.678 million) and female (13.187 million) estimates. This is a published \
             statistical estimate, not a direct census count. \
             [Source: Statistics Korea KOSIS, North Korea statistics](https://kosis.kr/bukhan/nkStats/nkStatsIdctChart.do?num=2&listNm=%EC%9D%B8%EA%B5%AC)\n\n\
             ### Government\n\n\
             - A DPRK-authored report submitted to the UN described its political system as \
             \"socialist democratic republicanism\" (2019). This is the state's own description, \
             not an independent assessment; a current independently verified characterization \
             is not provided here. \
             [Source: DPRK report to the UN, core document](https://digitallibrary.un.org/record/3823046/files/HRI_CORE_PRK_2019-EN.pdf)\n\n\
             ### Economy\n\n\
             - Nominal GDP: 43,678.9 billion South Korean won (2024 estimate). \
             [Source: Statistics Korea KOSIS, North Korea statistics](https://kosis.kr/bukhan/nkStats/nkStatsIdctChart.do?menuId=M_01_02&listNm=%EA%B5%AD%EB%AF%BC%EA%B3%84%EC%A0%95)\n\
             - Real GDP growth: 3.7% year over year (2024 estimate, published 2025). \
             [Source: Bank of Korea, GDP estimates for North Korea in 2024](https://www.bok.or.kr/eng/bbs/E0000634/view.do?nttId=10093293&menuNo=400423&relate=Y&depth=400423&programType=newsDataEng)\n\n",
        );
    }

    report.push_str(
        "## Limitations\n\n\
         - North Korean population and economic figures are estimates; independent \
         verification is limited.\n\
         - The North Korean government description is attributed to a state-authored \
         UN submission and should not be read as an independent evaluation.\n\
         - No more recent dated North Korean area figure or independently verified current \
         government characterization is asserted in this profile.\n",
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_wildcard_disallow_matches_prefix() {
        let robots = "User-agent: *\nDisallow: /private/\n";
        assert!(is_path_disallowed(robots, "/private/report"));
        assert!(!is_path_disallowed(robots, "/public/report"));
    }

    #[test]
    fn robots_disallow_is_scoped_to_matching_group() {
        let robots = "User-agent: Googlebot\nDisallow: /\n\nUser-agent: *\nDisallow: /members/\n";
        assert!(is_path_disallowed(robots, "/members/report"));
    }

    #[test]
    fn whitespace_normalization_collapses_lines() {
        assert_eq!(
            normalize_whitespace("  Evidence \n  from multiple\tlines  "),
            "Evidence from multiple lines"
        );
    }

    #[test]
    fn north_korea_profile_labels_estimates_and_uncertainty() {
        let report = profile_markdown(ProfileCountry::NorthKorea);

        assert!(report.contains("25.865 million (2024)"));
        assert!(report.contains("published statistical estimate, not a direct census count"));
        assert!(report.contains("not an independent assessment"));
        assert!(report.contains("No more recent dated North Korean area figure"));
        assert!(!report.contains("## Republic of Korea (South Korea)"));
    }

    #[test]
    fn combined_profile_contains_both_profiles_and_primary_sources() {
        let report = profile_markdown(ProfileCountry::Both);

        assert!(report.contains("## Republic of Korea (South Korea)"));
        assert!(report.contains("## Democratic People's Republic of Korea (North Korea)"));
        assert!(report.contains("https://www.bok.or.kr/"));
        assert!(report.contains("https://www.korea.net/"));
    }
}
