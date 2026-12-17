pub mod db;
pub mod extract;
pub mod fetch;
pub mod report;
pub mod robots;

use chrono::{SecondsFormat, Utc};
use db::{Evidence, NewEvidence};
use fetch::FetchOptions;
use rusqlite::Connection;
use scraper::Html;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

pub const USER_AGENT: &str = "sourceledger/0.1 (evidence-collection)";
pub const USER_AGENT_TOKEN: &str = "sourceledger";
pub const MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_ROBOTS_BYTES: u64 = 512 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

pub type AppResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Options for collecting a URL into SQLite and the snapshot store.
#[derive(Debug, Clone, Default)]
pub struct CollectOptions<'a> {
    pub case_label: Option<&'a str>,
    pub fetch: FetchOptions,
}

/// Outcome of verifying a single stored snapshot against its recorded SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    Ok,
    Mismatch { actual_sha256: String },
    Missing,
    Error(String),
}

/// Chain-of-custody verification result for an evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    pub id: i64,
    pub snapshot_path: String,
    pub expected_sha256: String,
    pub status: VerifyStatus,
}

impl VerifyResult {
    pub fn is_ok(&self) -> bool {
        matches!(self.status, VerifyStatus::Ok)
    }
}

/// Collect a URL, save its raw bytes to `snapshots`, extract text/title, and record it in SQLite.
pub fn collect(
    db: &mut Connection,
    snapshots: &Path,
    raw_url: &str,
    options: &CollectOptions<'_>,
) -> AppResult<i64> {
    let page = fetch::fetch_page(raw_url, &options.fetch)?;

    let mut hasher = Sha256::new();
    hasher.update(&page.body);
    let sha256 = hex::encode(hasher.finalize());
    let collected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    // Decode lossily for HTML parsing while preserving exact raw bytes on disk.
    let html = String::from_utf8_lossy(&page.body);
    let document = Html::parse_document(&html);
    let title = extract::extract_title(&document);
    let text = extract::extract_text(&document);

    // Lazily create the snapshots directory only when storing a snapshot.
    fs::create_dir_all(snapshots)?;
    let snapshot_path = snapshots.join(format!("{sha256}.html"));
    fs::write(&snapshot_path, &page.body)?;
    let snapshot_path_str = snapshot_path.to_string_lossy();

    let record = NewEvidence {
        url: page.url.as_str(),
        final_url: page.final_url.as_str(),
        title: &title,
        extracted_text: &text,
        collected_at: &collected_at,
        sha256: &sha256,
        bytes: page.body.len() as i64,
        content_type: page.content_type.as_deref(),
        snapshot_path: &snapshot_path_str,
        case_label: options.case_label,
        http_status: page.http_status,
    };

    let id = db::insert_evidence(db, &record)?;
    Ok(id)
}

/// Verify snapshot SHA-256 integrity for a single evidence ID, or for all records when omitted.
pub fn verify_evidence(db: &Connection, id: Option<i64>) -> AppResult<Vec<VerifyResult>> {
    let records = match id {
        Some(target_id) => match db::get_evidence(db, target_id)? {
            Some(ev) => vec![ev],
            None => return Err(format!("Evidence #{target_id} not found").into()),
        },
        None => db::list_all_evidence_asc(db)?,
    };

    Ok(records.iter().map(verify_single_record).collect())
}

/// Recompute the SHA-256 hash of a single evidence snapshot file on disk.
pub fn verify_single_record(ev: &Evidence) -> VerifyResult {
    let path = Path::new(&ev.snapshot_path);
    let status = match compute_file_sha256(path) {
        Ok(actual) => {
            if actual.eq_ignore_ascii_case(&ev.sha256) {
                VerifyStatus::Ok
            } else {
                VerifyStatus::Mismatch {
                    actual_sha256: actual,
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => VerifyStatus::Missing,
        Err(err) => VerifyStatus::Error(err.to_string()),
    };

    VerifyResult {
        id: ev.id,
        snapshot_path: ev.snapshot_path.clone(),
        expected_sha256: ev.sha256.clone(),
        status,
    }
}

fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sourceledger_{name}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn verify_detects_ok_tampered_and_missing_snapshots() {
        let dir = unique_temp_dir("verify_unit");
        let mut db = Connection::open_in_memory().expect("db");
        db::init_db(&mut db).expect("init");

        let ok_bytes = b"<html><body>intact</body></html>";
        let ok_hash = hex::encode(Sha256::digest(ok_bytes));
        let ok_path = dir.join("ok.html");
        fs::write(&ok_path, ok_bytes).expect("write ok snapshot");

        let tamper_bytes = b"<html><body>original</body></html>";
        let tamper_hash = hex::encode(Sha256::digest(tamper_bytes));
        let tamper_path = dir.join("tampered.html");
        fs::write(&tamper_path, b"<html><body>tampered</body></html>").expect("write tampered");

        let missing_path = dir.join("missing.html");

        let id_ok = db::insert_evidence(
            &db,
            &NewEvidence {
                url: "https://example.com/ok",
                final_url: "https://example.com/ok",
                title: "OK",
                extracted_text: "intact",
                collected_at: "2026-01-01T00:00:00Z",
                sha256: &ok_hash,
                bytes: ok_bytes.len() as i64,
                content_type: Some("text/html"),
                snapshot_path: &ok_path.to_string_lossy(),
                case_label: None,
                http_status: 200,
            },
        )
        .expect("insert ok");

        let id_tamper = db::insert_evidence(
            &db,
            &NewEvidence {
                url: "https://example.com/tamper",
                final_url: "https://example.com/tamper",
                title: "Tampered",
                extracted_text: "original",
                collected_at: "2026-01-01T00:00:00Z",
                sha256: &tamper_hash,
                bytes: tamper_bytes.len() as i64,
                content_type: Some("text/html"),
                snapshot_path: &tamper_path.to_string_lossy(),
                case_label: None,
                http_status: 200,
            },
        )
        .expect("insert tamper");

        let id_missing = db::insert_evidence(
            &db,
            &NewEvidence {
                url: "https://example.com/missing",
                final_url: "https://example.com/missing",
                title: "Missing",
                extracted_text: "gone",
                collected_at: "2026-01-01T00:00:00Z",
                sha256: &ok_hash,
                bytes: 10,
                content_type: Some("text/html"),
                snapshot_path: &missing_path.to_string_lossy(),
                case_label: None,
                http_status: 200,
            },
        )
        .expect("insert missing");

        let results = verify_evidence(&db, None).expect("verify all");
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].id, id_ok);
        assert_eq!(results[0].status, VerifyStatus::Ok);
        assert!(results[0].is_ok());

        assert_eq!(results[1].id, id_tamper);
        assert!(matches!(results[1].status, VerifyStatus::Mismatch { .. }));
        assert!(!results[1].is_ok());

        assert_eq!(results[2].id, id_missing);
        assert_eq!(results[2].status, VerifyStatus::Missing);
        assert!(!results[2].is_ok());

        assert!(verify_evidence(&db, Some(9999)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
