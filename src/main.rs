use chrono::{SecondsFormat, Utc};
use clap::{Parser, Subcommand};
use reqwest::blocking::{Client, Response};
use reqwest::header;
use rusqlite::{params, Connection};
use scraper::{ElementRef, Html, Node, Selector};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

const USER_AGENT: &str = "sourceledger/0.1 (evidence-collection)";
const MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ROBOTS_BYTES: u64 = 512 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    List {
        /// Maximum number of records to display
        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },
    /// Generate a Markdown report
    Report {
        evidence_id: i64,
        /// Output Markdown file
        #[arg(short, long, default_value = "report.md")]
        output: PathBuf,
    },
}

struct EvidenceRecord {
    source_url: String,
    final_url: String,
    title: String,
    extracted_text: String,
    collected_at: String,
    sha256: String,
    bytes: i64,
    content_type: Option<String>,
    snapshot_path: String,
    case_label: Option<String>,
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
        Command::List { limit } => list_evidence(&db, limit)?,
        Command::Report {
            evidence_id,
            output,
        } => {
            write_report(&db, evidence_id, &output)?;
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

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let first = ip.segments()[0];
    let is_unique_local = (first & 0xfe00) == 0xfc00;
    let is_link_local = (first & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn validate_target_url(url: &Url) -> Result<(), String> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("Only HTTP and HTTPS URLs are supported".to_string());
    }
    let addrs = url
        .socket_addrs(|| None)
        .map_err(|err| format!("Failed to resolve target host: {err}"))?;
    if addrs.is_empty() {
        return Err("Target host resolved to no addresses".to_string());
    }
    for addr in addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "Refusing to access private, loopback, or link-local address: {}",
                addr.ip()
            ));
        }
    }
    Ok(())
}

fn read_bounded<R: Read>(reader: R, limit: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    reader.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(format!("Response exceeds the {limit} byte collection limit").into());
    }
    Ok(buf)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "snapshot".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    fs::write(&tmp_path, bytes)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn collect(
    db: &mut Connection,
    snapshots: &Path,
    raw_url: &str,
    case_label: Option<&str>,
) -> Result<i64, Box<dyn std::error::Error>> {
    let url = Url::parse(raw_url)?;
    validate_target_url(&url)?;

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("Too many redirects")
        } else if let Err(err) = validate_target_url(attempt.url()) {
            attempt.error(err)
        } else {
            attempt.follow()
        }
    });

    let client = Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(redirect_policy)
        .build()?;

    check_robots(&client, &url)?;
    let response = client.get(url.clone()).send()?;
    let final_url = response.url().clone();
    validate_target_url(&final_url)?;
    check_content_length(&response)?;

    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    let body = read_bounded(response, MAX_BODY_BYTES)?;

    let mut hasher = Sha256::new();
    hasher.update(&body);
    let sha256 = hex::encode(hasher.finalize());
    let collected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    let content_type_base = content_type
        .as_deref()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if content_type_base != "text/html" {
        return Err(format!("Unsupported content type: {content_type_base}").into());
    }

    let html = std::str::from_utf8(&body)?;
    let document = Html::parse_document(html);
    let title = Selector::parse("title")
        .ok()
        .and_then(|selector| document.select(&selector).next())
        .map(|element| normalize_whitespace(&element.text().collect::<Vec<_>>().join(" ")))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "(no title)".to_string());

    let text = extract_text(&document);
    let snapshot_path = snapshots.join(format!("{sha256}.html"));
    atomic_write(&snapshot_path, &body)?;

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

    let response = client
        .get(robots_url)
        .send()
        .map_err(|err| format!("Failed to fetch robots.txt: {err}"))?;
    let status = response.status();
    if status.is_client_error() {
        // Per RFC 9309, 4xx on robots.txt indicates no crawl restrictions.
        return Ok(());
    }
    if !status.is_success() {
        return Err(format!("robots.txt returned unexpected status {status}").into());
    }

    let bytes = read_bounded(response, MAX_ROBOTS_BYTES)?;
    let text = String::from_utf8_lossy(&bytes);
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

fn collect_visible_text(element: ElementRef<'_>, parts: &mut Vec<String>) {
    if matches!(
        element.value().name(),
        "script" | "style" | "nav" | "header" | "footer" | "noscript"
    ) {
        return;
    }
    for child in element.children() {
        match child.value() {
            Node::Text(text) => {
                let normalized = normalize_whitespace(text);
                if !normalized.is_empty() {
                    parts.push(normalized);
                }
            }
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    collect_visible_text(child_el, parts);
                }
            }
            _ => {}
        }
    }
}

fn extract_text(document: &Html) -> String {
    let Ok(selector) = Selector::parse("body") else {
        return String::new();
    };

    let mut parts = Vec::new();
    if let Some(body) = document.select(&selector).next() {
        collect_visible_text(body, &mut parts);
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

fn escape_markdown_inline(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\n' | '\r' => out.push(' '),
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn list_evidence(db: &Connection, limit: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut stmt = db.prepare(
        "SELECT id, collected_at, title, url FROM evidence ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |row| {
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
            Ok(EvidenceRecord {
                source_url: row.get(0)?,
                final_url: row.get(1)?,
                title: row.get(2)?,
                extracted_text: row.get(3)?,
                collected_at: row.get(4)?,
                sha256: row.get(5)?,
                bytes: row.get(6)?,
                content_type: row.get(7)?,
                snapshot_path: row.get(8)?,
                case_label: row.get(9)?,
            })
        },
    )?;

    let mut report = String::new();
    report.push_str("# OSINT Evidence Report\n\n");
    if let Some(case) = evidence.case_label.as_deref() {
        report.push_str(&format!("**Case:** {}\n\n", escape_markdown_inline(case)));
    }
    report.push_str(&format!(
        "## Evidence #{evidence_id}: {}\n\n",
        escape_markdown_inline(&evidence.title)
    ));
    report.push_str("## Source\n\n");
    report.push_str(&format!(
        "- Original URL: `{}`\n",
        escape_markdown_inline(&evidence.source_url)
    ));
    report.push_str(&format!(
        "- Final URL: `{}`\n",
        escape_markdown_inline(&evidence.final_url)
    ));
    report.push_str(&format!("- Collected at: {}\n", evidence.collected_at));
    report.push_str(&format!("- SHA-256: `{}`\n", evidence.sha256));
    report.push_str(&format!("- Size: {} bytes\n", evidence.bytes));
    if let Some(content_type) = evidence.content_type.as_deref() {
        report.push_str(&format!(
            "- Content type: `{}`\n",
            escape_markdown_inline(content_type)
        ));
    }
    report.push_str(&format!(
        "- Snapshot: `{}`\n\n",
        escape_markdown_inline(&evidence.snapshot_path)
    ));
    report.push_str("## Extracted text\n\n");
    report.push_str("~~~~text\n");
    report.push_str(&evidence.extracted_text.replace("~~~~", "~ ~ ~ ~"));
    report.push_str("\n~~~~\n\n## Method and limitations\n\n");
    report.push_str("- Collected from the public HTTP response allowed by robots.txt.\n");
    report.push_str("- HTML text was extracted automatically and may omit layout, images, or embedded media.\n");
    report.push_str("- Verify claims against the preserved snapshot and the original source.\n");

    atomic_write(output, report.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
    fn extract_text_skips_excluded_subtrees_without_duplication() {
        let html = r#"
            <html><body>
                <header><p>Site Header</p></header>
                <nav><a href="/">Home</a></nav>
                <main><div><p>Primary <strong>finding</strong></p></div></main>
                <script>alert("secret")</script>
                <style>.hidden { display: none; }</style>
                <footer>Copyright</footer>
            </body></html>
        "#;
        let doc = Html::parse_document(html);
        let extracted = extract_text(&doc);
        assert_eq!(extracted, "Primary\nfinding");
    }

    #[test]
    fn forbidden_ip_blocks_internal_and_metadata_ranges() {
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn read_bounded_enforces_limit() {
        let ok = read_bounded(Cursor::new(b"hello".as_slice()), 5).unwrap();
        assert_eq!(ok, b"hello");
        assert!(read_bounded(Cursor::new(b"hello!".as_slice()), 5).is_err());
    }

    #[test]
    fn escape_markdown_inline_neutralizes_injection() {
        assert_eq!(
            escape_markdown_inline("Title [x](https://evil)\n<script>"),
            "Title \\[x\\](https://evil) \\<script\\>"
        );
    }
}
