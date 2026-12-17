use crate::AppResult;
use crate::db::{Evidence, EvidenceSummary};
use crate::extract::truncate;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Escape inline Markdown metacharacters and collapse line breaks to keep headings,
/// tables, and metadata list items safe from Markdown injection.
pub fn escape_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch == '\r' || ch == '\n' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = ch == ' ';
        push_escaped_md_char(&mut out, ch);
    }
    out.trim().to_string()
}

/// Escape Markdown metacharacters across multiline extracted text while preserving newlines.
pub fn escape_markdown_multiline(text: &str) -> String {
    text.lines()
        .map(escape_markdown_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn escape_markdown_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let trimmed = line.trim_start();
    let leading_spaces = line.len() - trimmed.len();
    for _ in 0..leading_spaces {
        out.push(' ');
    }

    let mut chars = trimmed.chars().peekable();
    // Neutralize list/quote starters at line start (e.g. "- ", "+ ", "> ", "1. ").
    if let Some(&first) = chars.peek()
        && matches!(first, '-' | '+' | '>')
    {
        out.push('\\');
        out.push(first);
        chars.next();
    }

    for ch in chars {
        push_escaped_md_char(&mut out, ch);
    }
    out
}

fn push_escaped_md_char(out: &mut String, ch: char) {
    match ch {
        '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '~' | '!' => {
            out.push('\\');
            out.push(ch);
        }
        _ => out.push(ch),
    }
}

/// Format an inline Markdown code span safely even if `value` contains backticks.
pub fn format_code_span(value: &str) -> String {
    let mut max_run = 0usize;
    let mut current_run = 0usize;
    for ch in value.chars() {
        if ch == '`' {
            current_run += 1;
            max_run = max_run.max(current_run);
        } else {
            current_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if value.starts_with('`')
        || value.ends_with('`')
        || value.starts_with(' ')
        || value.ends_with(' ')
    {
        format!("{fence} {value} {fence}")
    } else {
        format!("{fence}{value}{fence}")
    }
}

fn format_markdown_url(url: &str) -> String {
    let sanitized = url
        .replace(['\r', '\n'], "")
        .replace('<', "%3C")
        .replace('>', "%3E");
    format!("<{sanitized}>")
}

/// Render a Markdown report for one or more evidence records.
pub fn render_markdown_report(records: &[Evidence], case_heading: Option<&str>) -> String {
    let mut report = String::new();
    let multi = records.len() > 1 || case_heading.is_some();

    if multi {
        report.push_str("# OSINT Case Evidence Report\n\n");
        if let Some(case) = case_heading {
            let _ = writeln!(report, "**Case:** {}\n", escape_markdown(case));
        }
        let _ = writeln!(report, "**Records:** {}\n", records.len());

        report.push_str("## Summary\n\n");
        report.push_str("| ID | Collected | HTTP | Title | SHA-256 |\n");
        report.push_str("| --- | --- | --- | --- | --- |\n");
        for ev in records {
            let status = ev
                .http_status
                .map_or_else(|| "-".to_string(), |code| code.to_string());
            let short_hash = truncate(&ev.sha256, 12);
            let _ = writeln!(
                report,
                "| #{} | {} | {} | {} | {} |",
                ev.id,
                escape_markdown(&ev.collected_at),
                status,
                escape_markdown(truncate(&ev.title, 50)),
                format_code_span(short_hash),
            );
        }
        report.push('\n');
    } else {
        report.push_str("# OSINT Evidence Report\n\n");
        if let Some(ev) = records.first()
            && let Some(case) = ev.case_label.as_deref()
        {
            let _ = writeln!(report, "**Case:** {}\n", escape_markdown(case));
        }
    }

    for ev in records {
        append_evidence_section(&mut report, ev);
    }

    report.push_str("## Method and limitations\n\n");
    report.push_str("- Collected from the HTTP response subject to robots.txt rules.\n");
    report.push_str(
        "- HTML text was extracted automatically and may omit layout, images, or embedded media.\n",
    );
    report.push_str("- Verify claims against the preserved snapshot and the original source.\n");

    report
}

fn append_evidence_section(report: &mut String, ev: &Evidence) {
    let _ = writeln!(
        report,
        "## Evidence #{}: {}\n",
        ev.id,
        escape_markdown(&ev.title)
    );
    report.push_str("### Source\n\n");
    let _ = writeln!(report, "- Original URL: {}", format_markdown_url(&ev.url));
    let _ = writeln!(
        report,
        "- Final URL: {}",
        format_markdown_url(&ev.final_url)
    );
    if let Some(status) = ev.http_status {
        let _ = writeln!(report, "- HTTP status: {status}");
    }
    let _ = writeln!(
        report,
        "- Collected at: {}",
        escape_markdown(&ev.collected_at)
    );
    let _ = writeln!(report, "- SHA-256: {}", format_code_span(&ev.sha256));
    let _ = writeln!(report, "- Size: {} bytes", ev.bytes);
    if let Some(content_type) = ev.content_type.as_deref() {
        let _ = writeln!(report, "- Content type: {}", escape_markdown(content_type));
    }
    if let Some(case_label) = ev.case_label.as_deref() {
        let _ = writeln!(report, "- Case: {}", escape_markdown(case_label));
    }
    let _ = writeln!(
        report,
        "- Snapshot: {}\n",
        format_code_span(&ev.snapshot_path)
    );
    report.push_str("### Extracted text\n\n");
    report.push_str(&escape_markdown_multiline(&ev.extracted_text));
    report.push_str("\n\n");
}

/// Write report content to `output`, creating parent directories automatically if needed.
pub fn write_report_file(output: &Path, content: &str) -> AppResult<()> {
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, content)?;
    Ok(())
}

/// Escape a string according to RFC 8259 JSON rules (without surrounding quotes).
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

fn json_opt_string(value: Option<&str>) -> String {
    match value {
        Some(v) => json_string(v),
        None => "null".to_string(),
    }
}

fn json_opt_u16(value: Option<u16>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

/// Render a single `Evidence` record as a pretty-printed JSON object.
pub fn evidence_to_json(ev: &Evidence) -> String {
    evidence_to_json_indented(ev, 0)
}

fn evidence_to_json_indented(ev: &Evidence, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    format!(
        "{pad}{{\n\
         {inner}\"id\": {},\n\
         {inner}\"url\": {},\n\
         {inner}\"final_url\": {},\n\
         {inner}\"http_status\": {},\n\
         {inner}\"title\": {},\n\
         {inner}\"extracted_text\": {},\n\
         {inner}\"collected_at\": {},\n\
         {inner}\"sha256\": {},\n\
         {inner}\"bytes\": {},\n\
         {inner}\"content_type\": {},\n\
         {inner}\"snapshot_path\": {},\n\
         {inner}\"case_label\": {}\n\
         {pad}}}",
        ev.id,
        json_string(&ev.url),
        json_string(&ev.final_url),
        json_opt_u16(ev.http_status),
        json_string(&ev.title),
        json_string(&ev.extracted_text),
        json_string(&ev.collected_at),
        json_string(&ev.sha256),
        ev.bytes,
        json_opt_string(ev.content_type.as_deref()),
        json_string(&ev.snapshot_path),
        json_opt_string(ev.case_label.as_deref()),
    )
}

/// Render a list of `Evidence` records as a pretty-printed JSON array.
pub fn evidence_list_to_json(records: &[Evidence]) -> String {
    if records.is_empty() {
        return "[]".to_string();
    }
    let items: Vec<String> = records
        .iter()
        .map(|ev| evidence_to_json_indented(ev, 2))
        .collect();
    format!("[\n{}\n]", items.join(",\n"))
}

/// Render a structured JSON report for single or multi-record reports.
pub fn render_json_report(records: &[Evidence], case_label: Option<&str>) -> String {
    let effective_case = case_label.or_else(|| {
        if records.len() == 1 {
            records[0].case_label.as_deref()
        } else {
            None
        }
    });
    let items = if records.is_empty() {
        "[]".to_string()
    } else {
        let rendered: Vec<String> = records
            .iter()
            .map(|ev| evidence_to_json_indented(ev, 4))
            .collect();
        format!("[\n{}\n  ]", rendered.join(",\n"))
    };

    format!(
        "{{\n  \"case\": {},\n  \"count\": {},\n  \"evidence\": {items}\n}}\n",
        json_opt_string(effective_case),
        records.len(),
    )
}

/// Format a human-readable single-record view with full metadata and text snippet.
pub fn render_show_text(ev: &Evidence, snippet_chars: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Evidence #{}", ev.id);
    let _ = writeln!(out, "Title:        {}", ev.title);
    let _ = writeln!(
        out,
        "Case:         {}",
        ev.case_label.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(out, "URL:          {}", ev.url);
    let _ = writeln!(out, "Final URL:    {}", ev.final_url);
    let _ = writeln!(
        out,
        "HTTP Status:  {}",
        ev.http_status
            .map_or_else(|| "(unknown)".to_string(), |code| code.to_string())
    );
    let _ = writeln!(out, "Collected At: {}", ev.collected_at);
    let _ = writeln!(out, "SHA-256:      {}", ev.sha256);
    let _ = writeln!(out, "Bytes:        {}", ev.bytes);
    let _ = writeln!(
        out,
        "Content-Type: {}",
        ev.content_type.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(out, "Snapshot:     {}", ev.snapshot_path);
    out.push_str("\nSnippet:\n");
    let snippet = truncate(&ev.extracted_text, snippet_chars);
    out.push_str(snippet);
    if snippet.len() < ev.extracted_text.len() {
        out.push_str("...");
    }
    out
}

/// Format a tabular listing of evidence summaries (metadata only).
pub fn render_list_table(records: &[EvidenceSummary]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<5} {:<21} {:<6} {:<50} URL",
        "ID", "COLLECTED", "HTTP", "TITLE"
    );
    for ev in records {
        let status = ev
            .http_status
            .map_or_else(|| "-".to_string(), |code| code.to_string());
        let _ = writeln!(
            out,
            "{:<5} {:<21} {:<6} {:<50} {}",
            ev.id,
            ev.collected_at,
            status,
            truncate(&ev.title, 50),
            ev.url
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_evidence(id: i64, title: &str, case_label: Option<&str>) -> Evidence {
        Evidence {
            id,
            url: "https://example.com/a".to_string(),
            final_url: "https://example.com/a".to_string(),
            title: title.to_string(),
            extracted_text: "Line one\n## Fake heading\n- Fake bullet".to_string(),
            collected_at: "2026-01-01T00:00:00Z".to_string(),
            sha256: "0123456789abcdef0123456789abcdef".to_string(),
            bytes: 128,
            content_type: Some("text/html; charset=utf-8".to_string()),
            snapshot_path: "snapshots/0123.html".to_string(),
            case_label: case_label.map(str::to_string),
            http_status: Some(200),
        }
    }

    #[test]
    fn markdown_escaping_neutralizes_injection() {
        let malicious = "Title #1 [link](evil) *bold* _it_ `code` <script>\n## Injected";
        let escaped = escape_markdown(malicious);
        assert!(!escaped.contains('\n'));
        assert!(escaped.contains("\\#1"));
        assert!(escaped.contains("\\[link\\]"));
        assert!(escaped.contains("\\<script\\>"));
        assert!(escaped.contains("\\`code\\`"));
        assert!(escaped.contains("\\*bold\\*"));
        assert!(escaped.contains("\\_it\\_"));

        let block = escape_markdown_multiline("Normal\n## Fake\n- Bullet\n> Quote");
        assert!(block.contains("\\#\\# Fake"));
        assert!(block.contains("\\- Bullet"));
        assert!(block.contains("\\> Quote"));
    }

    #[test]
    fn code_span_handles_embedded_backticks() {
        assert_eq!(format_code_span("plain.html"), "`plain.html`");
        assert_eq!(format_code_span("a`b.html"), "``a`b.html``");
        assert_eq!(format_code_span("`edge`"), "`` `edge` ``");
    }

    #[test]
    fn single_and_case_reports_render_properly() {
        let e1 = sample_evidence(1, "First <Finding>", Some("case-alpha"));
        let single = render_markdown_report(std::slice::from_ref(&e1), None);
        assert!(single.contains("# OSINT Evidence Report"));
        assert!(single.contains("**Case:** case-alpha"));
        assert!(single.contains("## Evidence #1: First \\<Finding\\>"));
        assert!(single.contains("- HTTP status: 200"));
        assert!(single.contains("\\#\\# Fake heading"));

        let e2 = sample_evidence(2, "Second Finding", Some("case-alpha"));
        let multi = render_markdown_report(&[e1, e2], Some("case-alpha"));
        assert!(multi.contains("# OSINT Case Evidence Report"));
        assert!(multi.contains("**Records:** 2"));
        assert!(multi.contains("## Summary"));
        assert!(multi.contains("## Evidence #1:"));
        assert!(multi.contains("## Evidence #2:"));
    }

    #[test]
    fn json_escaping_and_report_output_are_valid() {
        assert_eq!(json_escape("a\"b\\c\nd\t\x01"), "a\\\"b\\\\c\\nd\\t\\u0001");
        let ev = sample_evidence(1, "Quote \"Title\"", Some("case-1"));
        let json = render_json_report(&[ev], Some("case-1"));
        assert!(json.contains("\"case\": \"case-1\""));
        assert!(json.contains("\"count\": 1"));
        assert!(json.contains("\"http_status\": 200"));
        assert!(json.contains("\"title\": \"Quote \\\"Title\\\"\""));
    }
}
