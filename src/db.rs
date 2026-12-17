use rusqlite::{Connection, OptionalExtension, Row, params};

const SELECT_COLUMNS: &str = "id, url, final_url, title, extracted_text, collected_at, sha256, \
     bytes, content_type, snapshot_path, case_label, http_status";

/// Metadata-only columns for tabular listings. Deliberately excludes
/// `extracted_text` so listing a large database does not load every
/// collected body into memory.
const SELECT_SUMMARY_COLUMNS: &str = "id, url, title, collected_at, http_status";

const SEARCH_WHERE: &str = "title LIKE ?1 ESCAPE '\\'
            OR url LIKE ?1 ESCAPE '\\'
            OR final_url LIKE ?1 ESCAPE '\\'
            OR COALESCE(case_label, '') LIKE ?1 ESCAPE '\\'
            OR extracted_text LIKE ?1 ESCAPE '\\'";

/// A stored OSINT evidence record in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub id: i64,
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub extracted_text: String,
    pub collected_at: String,
    pub sha256: String,
    pub bytes: i64,
    pub content_type: Option<String>,
    pub snapshot_path: String,
    pub case_label: Option<String>,
    pub http_status: Option<u16>,
}

/// Listing metadata for an evidence record, without the extracted body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSummary {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub collected_at: String,
    pub http_status: Option<u16>,
}

/// Parameters for inserting a newly collected evidence record.
#[derive(Debug, Clone)]
pub struct NewEvidence<'a> {
    pub url: &'a str,
    pub final_url: &'a str,
    pub title: &'a str,
    pub extracted_text: &'a str,
    pub collected_at: &'a str,
    pub sha256: &'a str,
    pub bytes: i64,
    pub content_type: Option<&'a str>,
    pub snapshot_path: &'a str,
    pub case_label: Option<&'a str>,
    pub http_status: u16,
}

/// Initialize the SQLite schema and apply safe forward migrations for existing databases.
pub fn init_db(db: &mut Connection) -> rusqlite::Result<()> {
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
            case_label TEXT,
            http_status INTEGER
        )",
        [],
    )?;

    if !has_column(&tx, "evidence", "http_status")? {
        tx.execute("ALTER TABLE evidence ADD COLUMN http_status INTEGER", [])?;
    }

    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_evidence_case_label ON evidence(case_label)",
        [],
    )?;

    tx.commit()
}

fn has_column(conn: &Connection, table: &str, column_name: &str) -> rusqlite::Result<bool> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Insert a new evidence record and return its row ID.
pub fn insert_evidence(db: &Connection, item: &NewEvidence<'_>) -> rusqlite::Result<i64> {
    db.execute(
        "INSERT INTO evidence (
            url, final_url, title, extracted_text, collected_at, sha256, bytes,
            content_type, snapshot_path, case_label, http_status
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            item.url,
            item.final_url,
            item.title,
            item.extracted_text,
            item.collected_at,
            item.sha256,
            item.bytes,
            item.content_type,
            item.snapshot_path,
            item.case_label,
            i64::from(item.http_status),
        ],
    )?;
    Ok(db.last_insert_rowid())
}

/// Fetch a single evidence record by ID.
pub fn get_evidence(db: &Connection, id: i64) -> rusqlite::Result<Option<Evidence>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM evidence WHERE id = ?1");
    db.query_row(&sql, [id], row_to_evidence).optional()
}

/// List evidence records ordered newest-first, optionally filtered by exact case label.
pub fn list_evidence(
    db: &Connection,
    case_filter: Option<&str>,
) -> rusqlite::Result<Vec<Evidence>> {
    match case_filter {
        Some(case_label) => {
            let sql = format!(
                "SELECT {SELECT_COLUMNS} FROM evidence WHERE case_label = ?1 ORDER BY id DESC"
            );
            let mut stmt = db.prepare(&sql)?;
            let rows = stmt.query_map([case_label], row_to_evidence)?;
            rows.collect()
        }
        None => {
            let sql = format!("SELECT {SELECT_COLUMNS} FROM evidence ORDER BY id DESC");
            let mut stmt = db.prepare(&sql)?;
            let rows = stmt.query_map([], row_to_evidence)?;
            rows.collect()
        }
    }
}

/// List evidence summaries (metadata only, no extracted bodies) ordered
/// newest-first, optionally filtered by exact case label.
pub fn list_evidence_summaries(
    db: &Connection,
    case_filter: Option<&str>,
) -> rusqlite::Result<Vec<EvidenceSummary>> {
    match case_filter {
        Some(case_label) => {
            let sql = format!(
                "SELECT {SELECT_SUMMARY_COLUMNS} FROM evidence \
                 WHERE case_label = ?1 ORDER BY id DESC"
            );
            let mut stmt = db.prepare(&sql)?;
            let rows = stmt.query_map([case_label], row_to_summary)?;
            rows.collect()
        }
        None => {
            let sql = format!("SELECT {SELECT_SUMMARY_COLUMNS} FROM evidence ORDER BY id DESC");
            let mut stmt = db.prepare(&sql)?;
            let rows = stmt.query_map([], row_to_summary)?;
            rows.collect()
        }
    }
}

/// List evidence records for a case ordered oldest-first (suitable for chronological reports).
pub fn list_evidence_by_case_asc(
    db: &Connection,
    case_label: &str,
) -> rusqlite::Result<Vec<Evidence>> {
    let sql =
        format!("SELECT {SELECT_COLUMNS} FROM evidence WHERE case_label = ?1 ORDER BY id ASC");
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt.query_map([case_label], row_to_evidence)?;
    rows.collect()
}

/// List all evidence records ordered oldest-first (suitable for verification sweeps).
pub fn list_all_evidence_asc(db: &Connection) -> rusqlite::Result<Vec<Evidence>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM evidence ORDER BY id ASC");
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt.query_map([], row_to_evidence)?;
    rows.collect()
}

/// Search evidence records across title, URL, final URL, case label, and extracted text.
pub fn search_evidence(db: &Connection, query: &str) -> rusqlite::Result<Vec<Evidence>> {
    let pattern = format!("%{}%", escape_like_pattern(query));
    let sql =
        format!("SELECT {SELECT_COLUMNS} FROM evidence WHERE {SEARCH_WHERE} ORDER BY id DESC");
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt.query_map([pattern], row_to_evidence)?;
    rows.collect()
}

/// Like [`search_evidence`], but returns metadata only (no extracted bodies)
/// for tabular listings. Matching still searches `extracted_text` in SQL.
pub fn search_evidence_summaries(
    db: &Connection,
    query: &str,
) -> rusqlite::Result<Vec<EvidenceSummary>> {
    let pattern = format!("%{}%", escape_like_pattern(query));
    let sql = format!(
        "SELECT {SELECT_SUMMARY_COLUMNS} FROM evidence WHERE {SEARCH_WHERE} ORDER BY id DESC"
    );
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt.query_map([pattern], row_to_summary)?;
    rows.collect()
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn row_to_summary(row: &Row<'_>) -> rusqlite::Result<EvidenceSummary> {
    let raw_status: Option<i64> = row.get(4)?;
    Ok(EvidenceSummary {
        id: row.get(0)?,
        url: row.get(1)?,
        title: row.get(2)?,
        collected_at: row.get(3)?,
        http_status: raw_status.and_then(|code| u16::try_from(code).ok()),
    })
}

fn row_to_evidence(row: &Row<'_>) -> rusqlite::Result<Evidence> {
    let raw_status: Option<i64> = row.get(11)?;
    let http_status = raw_status.and_then(|code| u16::try_from(code).ok());
    Ok(Evidence {
        id: row.get(0)?,
        url: row.get(1)?,
        final_url: row.get(2)?,
        title: row.get(3)?,
        extracted_text: row.get(4)?,
        collected_at: row.get(5)?,
        sha256: row.get(6)?,
        bytes: row.get(7)?,
        content_type: row.get(8)?,
        snapshot_path: row.get(9)?,
        case_label: row.get(10)?,
        http_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_new_evidence<'a>(title: &'a str, case_label: Option<&'a str>) -> NewEvidence<'a> {
        NewEvidence {
            url: "https://example.com/article",
            final_url: "https://example.com/article",
            title,
            extracted_text: "Sample extracted OSINT body text",
            collected_at: "2026-01-01T00:00:00Z",
            sha256: "abc123",
            bytes: 42,
            content_type: Some("text/html; charset=utf-8"),
            snapshot_path: "snapshots/abc123.html",
            case_label,
            http_status: 200,
        }
    }

    #[test]
    fn crud_and_case_filtering_work() {
        let mut db = Connection::open_in_memory().expect("in-memory db");
        init_db(&mut db).expect("init schema");

        let id1 = insert_evidence(&db, &sample_new_evidence("Alpha Report", Some("case-a")))
            .expect("insert 1");
        let id2 = insert_evidence(&db, &sample_new_evidence("Beta Report", Some("case-b")))
            .expect("insert 2");

        let fetched = get_evidence(&db, id1)
            .expect("query")
            .expect("record exists");
        assert_eq!(fetched.id, id1);
        assert_eq!(fetched.title, "Alpha Report");
        assert_eq!(fetched.http_status, Some(200));
        assert_eq!(fetched.case_label.as_deref(), Some("case-a"));

        let all = list_evidence(&db, None).expect("list all");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, id2);
        assert_eq!(all[1].id, id1);

        let filtered = list_evidence(&db, Some("case-a")).expect("list filtered");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, id1);

        assert!(get_evidence(&db, 9999).expect("missing query").is_none());
    }

    #[test]
    fn summaries_carry_listing_metadata_without_bodies() {
        let mut db = Connection::open_in_memory().expect("in-memory db");
        init_db(&mut db).expect("init schema");

        let mut item = sample_new_evidence("Alpha Report", Some("case-a"));
        item.extracted_text = "a very large extracted body";
        let id1 = insert_evidence(&db, &item).expect("insert 1");
        let id2 = insert_evidence(&db, &sample_new_evidence("Beta Report", Some("case-b")))
            .expect("insert 2");

        let summaries = list_evidence_summaries(&db, None).expect("list summaries");
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].id, id2);
        assert_eq!(summaries[1].id, id1);
        assert_eq!(summaries[1].title, "Alpha Report");
        assert_eq!(summaries[1].url, "https://example.com/article");
        assert_eq!(summaries[1].collected_at, "2026-01-01T00:00:00Z");
        assert_eq!(summaries[1].http_status, Some(200));

        let filtered = list_evidence_summaries(&db, Some("case-b")).expect("filtered summaries");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, id2);

        // Summary search still matches extracted text in SQL.
        let found = search_evidence_summaries(&db, "large extracted").expect("search summaries");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, id1);
    }

    #[test]
    fn legacy_database_migrates_http_status_column() {
        let mut db = Connection::open_in_memory().expect("in-memory db");
        db.execute(
            "CREATE TABLE evidence (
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
        )
        .expect("create legacy table");

        db.execute(
            "INSERT INTO evidence (
                url, final_url, title, extracted_text, collected_at, sha256, bytes,
                content_type, snapshot_path, case_label
            ) VALUES (
                'https://legacy.example/', 'https://legacy.example/', 'Legacy', 'Text',
                '2025-01-01T00:00:00Z', 'deadbeef', 10, 'text/html', 'snapshots/deadbeef.html', NULL
            )",
            [],
        )
        .expect("insert legacy row");

        init_db(&mut db).expect("migrate legacy db");
        // Calling init_db again must be idempotent.
        init_db(&mut db).expect("idempotent init");

        let legacy = get_evidence(&db, 1).expect("get legacy").expect("row");
        assert_eq!(legacy.title, "Legacy");
        assert_eq!(legacy.http_status, None);

        let new_id = insert_evidence(&db, &sample_new_evidence("Modern", Some("c1")))
            .expect("insert after migration");
        let modern = get_evidence(&db, new_id).expect("get modern").expect("row");
        assert_eq!(modern.http_status, Some(200));
    }

    #[test]
    fn search_matches_across_fields_and_escapes_wildcards() {
        let mut db = Connection::open_in_memory().expect("in-memory db");
        init_db(&mut db).expect("init");

        let mut e1 = sample_new_evidence("100% Verified Source", Some("ops-1"));
        e1.extracted_text = "Detailed maritime shipping log";
        insert_evidence(&db, &e1).expect("insert e1");

        let mut e2 = sample_new_evidence("Other Note", Some("ops-2"));
        e2.url = "https://tracker.example/vessel";
        e2.extracted_text = "Unrelated text";
        insert_evidence(&db, &e2).expect("insert e2");

        let by_text = search_evidence(&db, "maritime").expect("search text");
        assert_eq!(by_text.len(), 1);
        assert_eq!(by_text[0].title, "100% Verified Source");

        let by_url = search_evidence(&db, "tracker.example").expect("search url");
        assert_eq!(by_url.len(), 1);
        assert_eq!(by_url[0].title, "Other Note");

        let by_case = search_evidence(&db, "ops-2").expect("search case");
        assert_eq!(by_case.len(), 1);

        // Literal '%' must not act as a wildcard matching everything.
        let literal_pct = search_evidence(&db, "100%").expect("search literal %");
        assert_eq!(literal_pct.len(), 1);
        assert_eq!(literal_pct[0].title, "100% Verified Source");
    }
}
