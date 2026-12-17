use clap::{Parser, Subcommand, ValueEnum};
use rusqlite::Connection;
use sourceledger::fetch::FetchOptions;
use sourceledger::{
    AppResult, CollectOptions, DEFAULT_TIMEOUT_SECS, VerifyStatus, collect, db, report,
    verify_evidence,
};
use std::path::PathBuf;
use std::process::ExitCode;

const SHOW_SNIPPET_CHARS: usize = 500;

#[derive(Parser)]
#[command(name = "sourceledger", version)]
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

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ListFormat {
    Table,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ShowFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReportFormat {
    Md,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Collect a public URL and store an evidence snapshot
    Collect {
        url: String,
        /// Optional investigation label
        #[arg(short, long)]
        case: Option<String>,
        /// HTTP request timeout in seconds
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
        /// Allow loopback, RFC1918 private, link-local, and unspecified IP targets
        #[arg(long)]
        allow_private: bool,
        /// Store responses with HTTP status >= 400
        #[arg(long)]
        allow_error_status: bool,
    },
    /// List collected evidence
    List {
        /// Filter by investigation case label
        #[arg(short, long)]
        case: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = ListFormat::Table)]
        format: ListFormat,
    },
    /// Display full metadata and text snippet for a single evidence record
    Show {
        evidence_id: i64,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = ShowFormat::Text)]
        format: ShowFormat,
    },
    /// Search collected evidence by title, URL, case label, or extracted text
    Search {
        query: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = ListFormat::Table)]
        format: ListFormat,
    },
    /// Verify stored snapshot SHA-256 digests against SQLite records
    Verify {
        /// Optional evidence ID (verifies all records when omitted)
        evidence_id: Option<i64>,
    },
    /// Generate a Markdown or JSON report for a record or investigation case
    Report {
        /// Evidence record ID to report
        #[arg(conflicts_with = "case", required_unless_present = "case")]
        evidence_id: Option<i64>,
        /// Generate a multi-record report for an investigation case label
        #[arg(
            short,
            long,
            conflicts_with = "evidence_id",
            required_unless_present = "evidence_id"
        )]
        case: Option<String>,
        /// Output file path (parent directories are created automatically)
        #[arg(short, long, default_value = "report.md")]
        output: PathBuf,
        /// Report format
        #[arg(short, long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> AppResult<()> {
    let cli = Cli::parse();
    let mut conn = Connection::open(&cli.db)?;
    db::init_db(&mut conn)?;

    match cli.command {
        Command::Collect {
            url,
            case,
            timeout,
            allow_private,
            allow_error_status,
        } => {
            let options = CollectOptions {
                case_label: case.as_deref(),
                fetch: FetchOptions {
                    timeout_secs: timeout,
                    allow_private,
                    allow_error_status,
                    ..FetchOptions::default()
                },
            };
            let evidence_id = collect(&mut conn, &cli.snapshots, &url, &options)?;
            println!("Collected evidence #{evidence_id}");
        }
        Command::List { case, format } => match format {
            // Table output uses metadata-only summaries so a large database
            // does not load every extracted body into memory.
            ListFormat::Table => {
                let summaries = db::list_evidence_summaries(&conn, case.as_deref())?;
                print!("{}", report::render_list_table(&summaries));
            }
            ListFormat::Json => {
                let records = db::list_evidence(&conn, case.as_deref())?;
                println!("{}", report::evidence_list_to_json(&records));
            }
        },
        Command::Show {
            evidence_id,
            format,
        } => {
            let Some(ev) = db::get_evidence(&conn, evidence_id)? else {
                return Err(format!("Evidence #{evidence_id} not found").into());
            };
            match format {
                ShowFormat::Text => {
                    println!("{}", report::render_show_text(&ev, SHOW_SNIPPET_CHARS));
                }
                ShowFormat::Json => println!("{}", report::evidence_to_json(&ev)),
            }
        }
        Command::Search { query, format } => match format {
            ListFormat::Table => {
                let summaries = db::search_evidence_summaries(&conn, &query)?;
                print!("{}", report::render_list_table(&summaries));
            }
            ListFormat::Json => {
                let records = db::search_evidence(&conn, &query)?;
                println!("{}", report::evidence_list_to_json(&records));
            }
        },
        Command::Verify { evidence_id } => {
            let results = verify_evidence(&conn, evidence_id)?;
            if results.is_empty() {
                println!("No evidence records to verify.");
                return Ok(());
            }

            let mut ok_count = 0usize;
            let mut fail_count = 0usize;
            for result in &results {
                match &result.status {
                    VerifyStatus::Ok => {
                        ok_count += 1;
                        println!("OK       #{}  {}", result.id, result.snapshot_path);
                    }
                    VerifyStatus::Mismatch { actual_sha256 } => {
                        fail_count += 1;
                        println!(
                            "MISMATCH #{}  {} (expected {}, got {})",
                            result.id, result.snapshot_path, result.expected_sha256, actual_sha256
                        );
                    }
                    VerifyStatus::Missing => {
                        fail_count += 1;
                        println!("MISSING  #{}  {}", result.id, result.snapshot_path);
                    }
                    VerifyStatus::Error(msg) => {
                        fail_count += 1;
                        println!("ERROR    #{}  {} ({msg})", result.id, result.snapshot_path);
                    }
                }
            }
            println!(
                "Verified {} record(s): {} ok, {} failed",
                results.len(),
                ok_count,
                fail_count
            );
            if fail_count > 0 {
                return Err(
                    format!("Integrity verification failed for {fail_count} record(s)").into(),
                );
            }
        }
        Command::Report {
            evidence_id,
            case,
            output,
            format,
        } => {
            let (records, case_heading) = match (evidence_id, case) {
                (Some(id), None) => {
                    let Some(ev) = db::get_evidence(&conn, id)? else {
                        return Err(format!("Evidence #{id} not found").into());
                    };
                    (vec![ev], None)
                }
                (None, Some(case_label)) => {
                    let rows = db::list_evidence_by_case_asc(&conn, &case_label)?;
                    if rows.is_empty() {
                        return Err(format!("No evidence found for case '{case_label}'").into());
                    }
                    (rows, Some(case_label))
                }
                _ => return Err("Provide either an evidence ID or --case <label>".into()),
            };

            let content = match format {
                ReportFormat::Md => {
                    report::render_markdown_report(&records, case_heading.as_deref())
                }
                ReportFormat::Json => report::render_json_report(&records, case_heading.as_deref()),
            };
            report::write_report_file(&output, &content)?;
            println!("Wrote {}", output.display());
        }
    }

    Ok(())
}
