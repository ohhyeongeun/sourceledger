use rusqlite::Connection;
use sourceledger::fetch::FetchOptions;
use sourceledger::{CollectOptions, VerifyStatus, collect, db, verify_evidence};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type RouteHandler = Arc<dyn Fn(&str) -> MockResponse + Send + Sync>;

struct MockResponse {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    omit_content_length: bool,
}

impl MockResponse {
    fn html(status_line: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_line,
            headers: vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )],
            body: body.into(),
            omit_content_length: false,
        }
    }

    fn text(status_line: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_line,
            headers: vec![(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            body: body.into(),
            omit_content_length: false,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status_line: "302 Found",
            headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
            omit_content_length: false,
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(handler: impl Fn(&str) -> MockResponse + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handler: RouteHandler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let route = Arc::clone(&handler);
                        thread::spawn(move || {
                            handle_connection(stream, route.as_ref());
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, handler: &dyn Fn(&str) -> MockResponse) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    // Drain request headers until blank line.
    loop {
        let mut header_line = String::new();
        match reader.read_line(&mut header_line) {
            Ok(0) | Err(_) => break,
            Ok(_) if header_line == "\r\n" || header_line == "\n" => break,
            Ok(_) => {}
        }
    }

    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let resp = handler(path);

    let mut head = format!("HTTP/1.1 {}\r\nConnection: close\r\n", resp.status_line);
    for (k, v) in &resp.headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    if !resp.omit_content_length {
        let _ = write!(head, "Content-Length: {}\r\n", resp.body.len());
    }
    head.push_str("\r\n");

    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_workspace(name: &str) -> PathBuf {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sourceledger_it_{name}_{nanos}_{seq}"));
    fs::create_dir_all(&dir).expect("create temp workspace");
    dir
}

#[test]
fn collect_blocks_loopback_by_default_and_allows_with_flag() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text("200 OK", "User-agent: *\nDisallow: /private/\n"),
        "/page" => MockResponse::html(
            "200 OK",
            "<html><head><title>  Local\nPage  </title></head>\
             <body><nav>SkipNav</nav><main><p>Visible <b>evidence</b></p></main>\
             <script>var x = 1;</script></body></html>",
        ),
        _ => MockResponse::html("404 Not Found", "<html><body>Not found</body></html>"),
    });

    let dir = temp_workspace("allow_private");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    // Default (allow_private = false) must block loopback without creating snapshots/.
    let blocked = collect(
        &mut conn,
        &snapshots,
        &server.url("/page"),
        &CollectOptions::default(),
    );
    assert!(blocked.is_err());
    assert!(!snapshots.exists());

    // With allow_private = true, collection succeeds and extracts clean text.
    let opts = CollectOptions {
        case_label: Some("case-local"),
        fetch: FetchOptions {
            allow_private: true,
            ..FetchOptions::default()
        },
    };
    let id = collect(&mut conn, &snapshots, &server.url("/page"), &opts).expect("collect page");
    assert!(snapshots.exists());

    let ev = db::get_evidence(&conn, id).expect("get").expect("exists");
    assert_eq!(ev.title, "Local Page");
    assert_eq!(ev.http_status, Some(200));
    assert_eq!(ev.extracted_text, "Visible evidence");
    assert_eq!(ev.case_label.as_deref(), Some("case-local"));

    let verification = verify_evidence(&conn, Some(id)).expect("verify");
    assert_eq!(verification.len(), 1);
    assert_eq!(verification[0].status, VerifyStatus::Ok);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_via_hostname_uses_validating_resolver_and_url_port() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text("404 Not Found", ""),
        "/page" => MockResponse::html(
            "200 OK",
            "<html><head><title>Named Host</title></head><body><p>via DNS</p></body></html>",
        ),
        _ => MockResponse::html("404 Not Found", ""),
    });
    // Hostname (not an IP literal), so reqwest must go through the custom
    // validating resolver; the explicit URL port must reach the mock server.
    let named_url = format!("http://localhost:{}/page", server.addr.port());

    let dir = temp_workspace("named_host");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    let blocked = collect(
        &mut conn,
        &snapshots,
        &named_url,
        &CollectOptions::default(),
    );
    assert!(blocked.is_err());

    let opts = CollectOptions {
        case_label: None,
        fetch: FetchOptions {
            allow_private: true,
            ..FetchOptions::default()
        },
    };
    let id = collect(&mut conn, &snapshots, &named_url, &opts).expect("collect via hostname");
    let ev = db::get_evidence(&conn, id).expect("get").expect("row");
    assert_eq!(ev.title, "Named Host");
    assert_eq!(ev.extracted_text, "via DNS");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_follows_redirect_and_rechecks_robots_on_final_url() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text(
            "200 OK",
            "User-agent: *\nDisallow: /blocked/\nAllow: /blocked/public/\n",
        ),
        "/go-ok" => MockResponse::redirect("/blocked/public/article"),
        "/go-denied" => MockResponse::redirect("/blocked/secret"),
        "/blocked/public/article" => MockResponse::html(
            "200 OK",
            "<html><head><title>Redirect Target</title></head>\
             <body><p>Allowed after redirect</p></body></html>",
        ),
        "/blocked/secret" => MockResponse::html(
            "200 OK",
            "<html><head><title>Secret</title></head>\
             <body><p>Should not be stored</p></body></html>",
        ),
        _ => MockResponse::html("404 Not Found", "<html><body>Missing</body></html>"),
    });

    let dir = temp_workspace("redirect_robots");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    let opts = CollectOptions {
        case_label: None,
        fetch: FetchOptions {
            allow_private: true,
            ..FetchOptions::default()
        },
    };

    // Redirect to path allowed by longest-prefix Allow rule succeeds.
    let id = collect(&mut conn, &snapshots, &server.url("/go-ok"), &opts).expect("redirect ok");
    let ev = db::get_evidence(&conn, id).expect("get").expect("row");
    assert!(ev.url.ends_with("/go-ok"));
    assert!(ev.final_url.ends_with("/blocked/public/article"));
    assert_eq!(ev.title, "Redirect Target");

    // Redirect from allowed path to disallowed path must be rejected on final_url robots re-check.
    let denied = collect(&mut conn, &snapshots, &server.url("/go-denied"), &opts);
    assert!(denied.is_err());
    assert!(
        denied
            .unwrap_err()
            .to_string()
            .contains("robots.txt disallows")
    );

    // Direct request to disallowed path must also be rejected.
    let direct_denied = collect(&mut conn, &snapshots, &server.url("/blocked/secret"), &opts);
    assert!(direct_denied.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_rejects_404_unless_allow_error_status_is_set() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text("404 Not Found", ""),
        "/missing" => MockResponse::html(
            "404 Not Found",
            "<html><head><title>Not Found</title></head><body><p>Page removed</p></body></html>",
        ),
        _ => MockResponse::html("200 OK", "<html><body>ok</body></html>"),
    });

    let dir = temp_workspace("error_status");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    let strict_opts = CollectOptions {
        case_label: None,
        fetch: FetchOptions {
            allow_private: true,
            allow_error_status: false,
            ..FetchOptions::default()
        },
    };
    let rejected = collect(&mut conn, &snapshots, &server.url("/missing"), &strict_opts);
    assert!(rejected.is_err());
    assert!(rejected.unwrap_err().to_string().contains("404"));

    let allow_err_opts = CollectOptions {
        case_label: Some("takedown"),
        fetch: FetchOptions {
            allow_private: true,
            allow_error_status: true,
            ..FetchOptions::default()
        },
    };
    let id = collect(
        &mut conn,
        &snapshots,
        &server.url("/missing"),
        &allow_err_opts,
    )
    .expect("collect 404 with flag");
    let ev = db::get_evidence(&conn, id).expect("get").expect("row");
    assert_eq!(ev.http_status, Some(404));
    assert_eq!(ev.extracted_text, "Page removed");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_rejects_oversized_streaming_body_without_content_length() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text("404 Not Found", ""),
        "/huge" => {
            let mut resp = MockResponse::html("200 OK", vec![b'a'; 2048]);
            resp.omit_content_length = true;
            resp
        }
        _ => MockResponse::html("404 Not Found", ""),
    });

    let dir = temp_workspace("oversized");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    let opts = CollectOptions {
        case_label: None,
        fetch: FetchOptions {
            allow_private: true,
            max_body_bytes: 1024,
            ..FetchOptions::default()
        },
    };

    let err = collect(&mut conn, &snapshots, &server.url("/huge"), &opts)
        .expect_err("oversized body must fail");
    assert!(err.to_string().contains("collection limit"));
    assert!(!snapshots.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_preserves_non_utf8_raw_bytes_and_handles_uppercase_content_type() {
    let raw_latin1: Vec<u8> = b"<html><head><title>Caf\xe9</title></head>\
        <body><p>R\xe9sum\xe9</p></body></html>"
        .to_vec();
    let expected_raw = raw_latin1.clone();

    let server = MockServer::start(move |path| match path {
        "/robots.txt" => MockResponse::text("404 Not Found", ""),
        "/latin1" => MockResponse {
            status_line: "200 OK",
            headers: vec![(
                "Content-Type".to_string(),
                "TEXT/HTML; charset=ISO-8859-1".to_string(),
            )],
            body: raw_latin1.clone(),
            omit_content_length: false,
        },
        _ => MockResponse::html("404 Not Found", ""),
    });

    let dir = temp_workspace("latin1");
    let snapshots = dir.join("snapshots");
    let mut conn = Connection::open(dir.join("test.db")).expect("open db");
    db::init_db(&mut conn).expect("init db");

    let opts = CollectOptions {
        case_label: None,
        fetch: FetchOptions {
            allow_private: true,
            ..FetchOptions::default()
        },
    };
    let id = collect(&mut conn, &snapshots, &server.url("/latin1"), &opts)
        .expect("collect non-utf8 html");
    let ev = db::get_evidence(&conn, id).expect("get").expect("row");

    // Exact raw bytes must be preserved on disk and verify cleanly.
    let on_disk = fs::read(&ev.snapshot_path).expect("read snapshot");
    assert_eq!(on_disk, expected_raw);
    let results = verify_evidence(&conn, Some(id)).expect("verify");
    assert_eq!(results[0].status, VerifyStatus::Ok);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_end_to_end_subcommands_and_verify_exit_codes() {
    let server = MockServer::start(|path| match path {
        "/robots.txt" => MockResponse::text("404 Not Found", ""),
        "/a" => MockResponse::html(
            "200 OK",
            "<html><head><title>Alpha Brief</title></head>\
             <body><p>Vessel Aurora sighted</p></body></html>",
        ),
        "/b" => MockResponse::html(
            "200 OK",
            "<html><head><title>Beta Brief</title></head>\
             <body><p>Port registry update</p></body></html>",
        ),
        _ => MockResponse::html("404 Not Found", ""),
    });

    let dir = temp_workspace("cli_e2e");
    let db_path = dir.join("evidence.db");
    let snapshots_dir = dir.join("snapshots");
    let bin = env!("CARGO_BIN_EXE_sourceledger");

    // 0. Check --version flag works.
    let version_out = Command::new(bin)
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(version_out.status.success());
    assert!(String::from_utf8_lossy(&version_out.stdout).contains("sourceledger"));

    // 1. Running `list` must NOT lazily create snapshots/.
    let list_empty = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--snapshots",
            snapshots_dir.to_str().unwrap(),
            "list",
        ])
        .output()
        .expect("run list");
    assert!(list_empty.status.success());
    assert!(!snapshots_dir.exists());

    // 2. Collect two records under the same case.
    for path in ["/a", "/b"] {
        let out = Command::new(bin)
            .args([
                "--db",
                db_path.to_str().unwrap(),
                "--snapshots",
                snapshots_dir.to_str().unwrap(),
                "collect",
                &server.url(path),
                "--case",
                "maritime-01",
                "--allow-private",
            ])
            .output()
            .expect("run collect");
        assert!(
            out.status.success(),
            "collect failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. `list --case maritime-01 --format json`
    let list_json = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "list",
            "--case",
            "maritime-01",
            "--format",
            "json",
        ])
        .output()
        .expect("run list json");
    assert!(list_json.status.success());
    let list_stdout = String::from_utf8_lossy(&list_json.stdout);
    assert!(list_stdout.contains("Alpha Brief"));
    assert!(list_stdout.contains("Beta Brief"));

    // 4. `show 1 --format text` and `--format json`
    let show_text = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "show",
            "1",
            "--format",
            "text",
        ])
        .output()
        .expect("run show text");
    assert!(show_text.status.success());
    assert!(String::from_utf8_lossy(&show_text.stdout).contains("Vessel Aurora sighted"));

    let show_json = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "show",
            "1",
            "--format",
            "json",
        ])
        .output()
        .expect("run show json");
    assert!(show_json.status.success());
    assert!(String::from_utf8_lossy(&show_json.stdout).contains("\"http_status\": 200"));

    // 5. `search Aurora`
    let search_out = Command::new(bin)
        .args(["--db", db_path.to_str().unwrap(), "search", "Aurora"])
        .output()
        .expect("run search");
    assert!(search_out.status.success());
    let search_stdout = String::from_utf8_lossy(&search_out.stdout);
    assert!(search_stdout.contains("Alpha Brief"));
    assert!(!search_stdout.contains("Beta Brief"));

    // 6. `report --case maritime-01` creating nested output directories automatically.
    let nested_md = dir.join("reports").join("nested").join("case.md");
    let report_md = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "report",
            "--case",
            "maritime-01",
            "--output",
            nested_md.to_str().unwrap(),
            "--format",
            "md",
        ])
        .output()
        .expect("run report md");
    assert!(report_md.status.success());
    let md_content = fs::read_to_string(&nested_md).expect("read md report");
    assert!(md_content.contains("# OSINT Case Evidence Report"));
    assert!(md_content.contains("Alpha Brief"));
    assert!(md_content.contains("Beta Brief"));

    let nested_json = dir.join("reports").join("case.json");
    let report_json = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "report",
            "--case",
            "maritime-01",
            "--output",
            nested_json.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run report json");
    assert!(report_json.status.success());
    let json_content = fs::read_to_string(&nested_json).expect("read json report");
    assert!(json_content.contains("\"count\": 2"));

    // 7. `verify` succeeds when snapshots are intact.
    let verify_ok = Command::new(bin)
        .args(["--db", db_path.to_str().unwrap(), "verify"])
        .output()
        .expect("run verify ok");
    assert!(verify_ok.status.success());
    assert!(String::from_utf8_lossy(&verify_ok.stdout).contains("2 ok, 0 failed"));

    // 8. Tamper with a snapshot file and confirm `verify` returns a non-zero exit code.
    let conn = Connection::open(&db_path).expect("open db");
    let ev1 = db::get_evidence(&conn, 1).expect("get 1").expect("row 1");
    fs::write(&ev1.snapshot_path, b"tampered contents").expect("tamper snapshot");

    let verify_fail = Command::new(bin)
        .args(["--db", db_path.to_str().unwrap(), "verify", "1"])
        .output()
        .expect("run verify fail");
    assert!(!verify_fail.status.success());
    assert!(String::from_utf8_lossy(&verify_fail.stdout).contains("MISMATCH"));

    let _ = fs::remove_dir_all(&dir);
}
