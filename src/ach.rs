use chrono::{SecondsFormat, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;

const SCHEMA_VERSION: u8 = 1;

#[derive(Deserialize)]
struct CaseFile {
    schema_version: u8,
    title: String,
    analyst: String,
    #[serde(default)]
    assumptions: Vec<String>,
    #[serde(default)]
    information_gaps: Vec<String>,
    #[serde(default)]
    uncertainties: Vec<String>,
    hypotheses: Vec<Hypothesis>,
    evidence: Vec<Evidence>,
    #[serde(default)]
    assessments: Vec<Assessment>,
}

#[derive(Deserialize)]
struct Hypothesis {
    id: String,
    statement: String,
}

#[derive(Deserialize)]
struct Evidence {
    id: String,
    description: String,
    source: String,
    source_credibility: String,
    #[serde(default)]
    source_url: Option<String>,
    #[serde(default)]
    excerpt: Option<String>,
}

#[derive(Deserialize)]
struct Assessment {
    evidence_id: String,
    hypothesis_id: String,
    assessment: AssessmentKind,
    rationale: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AssessmentKind {
    Consistent,
    Inconsistent,
    Neutral,
    Unassessed,
}

impl AssessmentKind {
    fn label(self) -> &'static str {
        match self {
            Self::Consistent => "Consistent",
            Self::Inconsistent => "Inconsistent",
            Self::Neutral => "Neutral",
            Self::Unassessed => "Unassessed",
        }
    }
}

pub fn run(input: &Path, output: &Path) -> Result<(), Box<dyn Error>> {
    if input.canonicalize()?
        == output
            .canonicalize()
            .unwrap_or_else(|_| output.to_path_buf())
    {
        return Err("The report output must not overwrite the case file".into());
    }

    let bytes = fs::read(input)?;
    let case: CaseFile = serde_json::from_slice(&bytes)?;
    validate(&case)?;
    fs::write(output, render(&case, input, &bytes))?;
    println!("Wrote ACH report to {}", output.display());
    Ok(())
}

fn validate(case: &CaseFile) -> Result<(), Box<dyn Error>> {
    if case.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "Unsupported ACH case schema version {}; expected {SCHEMA_VERSION}",
            case.schema_version
        )
        .into());
    }
    if case.title.trim().is_empty() || case.analyst.trim().is_empty() {
        return Err("Case title and analyst must not be empty".into());
    }
    if case.hypotheses.is_empty() {
        return Err("An ACH case must contain at least one hypothesis".into());
    }

    let hypothesis_ids = unique_ids(
        case.hypotheses
            .iter()
            .map(|hypothesis| (hypothesis.id.as_str(), hypothesis.statement.as_str())),
        "hypothesis",
    )?;
    let evidence_ids = unique_ids(
        case.evidence
            .iter()
            .map(|evidence| (evidence.id.as_str(), evidence.description.as_str())),
        "evidence",
    )?;
    for evidence in &case.evidence {
        if evidence.source.trim().is_empty() {
            return Err(format!(
                "Evidence {:?} must include a source identifier",
                evidence.id
            )
            .into());
        }
        if evidence.source_credibility.trim().is_empty() {
            return Err(format!(
                "Evidence {:?} must include an analyst-entered source credibility assessment",
                evidence.id
            )
            .into());
        }
        if evidence
            .source_url
            .as_ref()
            .is_some_and(|url| url.trim().is_empty())
        {
            return Err(format!(
                "Source URL for evidence {:?} must not be empty",
                evidence.id
            )
            .into());
        }
    }
    let mut assessed_pairs = HashSet::new();
    for assessment in &case.assessments {
        if assessment.rationale.trim().is_empty() {
            return Err(format!(
                "Assessment for evidence {:?} and hypothesis {:?} must include an analyst rationale",
                assessment.evidence_id, assessment.hypothesis_id
            )
            .into());
        }
        if !evidence_ids.contains(assessment.evidence_id.as_str()) {
            return Err(format!(
                "Assessment refers to unknown evidence {:?}",
                assessment.evidence_id
            )
            .into());
        }
        if !hypothesis_ids.contains(assessment.hypothesis_id.as_str()) {
            return Err(format!(
                "Assessment refers to unknown hypothesis {:?}",
                assessment.hypothesis_id
            )
            .into());
        }
        if !assessed_pairs.insert((
            assessment.evidence_id.as_str(),
            assessment.hypothesis_id.as_str(),
        )) {
            return Err(format!(
                "Duplicate assessment for evidence {:?} and hypothesis {:?}",
                assessment.evidence_id, assessment.hypothesis_id
            )
            .into());
        }
    }
    Ok(())
}

fn unique_ids<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str)>,
    kind: &str,
) -> Result<HashSet<&'a str>, Box<dyn Error>> {
    let mut ids = HashSet::new();
    for (id, description) in entries {
        if id.trim().is_empty() || description.trim().is_empty() {
            return Err(format!("{kind} IDs and descriptions must not be empty").into());
        }
        if !ids.insert(id) {
            return Err(format!("Duplicate {kind} ID {id:?}").into());
        }
    }
    Ok(ids)
}

fn render(case: &CaseFile, input: &Path, bytes: &[u8]) -> String {
    let mut report = String::new();
    report.push_str(&format!("# ACH: {}\n\n", markdown_text(&case.title)));
    report.push_str(&format!(
        "- Analyst: {}\n- Case file: {}\n- Case SHA-256: `{}`\n- Schema version: {}\n- Generated at (UTC): {}\n\n",
        markdown_text(&case.analyst),
        markdown_text(&input.display().to_string()),
        hex::encode(Sha256::digest(bytes)),
        SCHEMA_VERSION,
        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    ));
    report.push_str(
        "> This is a structured analyst worksheet, not a probability model or an automated judgment. \
         Assessments are analyst-entered; no hypothesis is selected, ranked, or declared correct.\n\n",
    );

    append_list(&mut report, "Assumptions", &case.assumptions);
    append_list(&mut report, "Uncertainties", &case.uncertainties);
    append_list(&mut report, "Information gaps", &case.information_gaps);

    report.push_str("## Evidence register\n\n");
    if case.evidence.is_empty() {
        report.push_str("_No evidence items have been entered._\n\n");
    }
    for evidence in &case.evidence {
        report.push_str(&format!(
            "### Evidence {}\n\n{}\n\nSource: {}\n\nSource credibility/quality (analyst-entered): {}\n\n",
            markdown_text(&evidence.id),
            markdown_text(&evidence.description),
            markdown_text(&evidence.source),
            markdown_text(&evidence.source_credibility)
        ));
        if let Some(url) = &evidence.source_url {
            report.push_str(&format!(
                "User-supplied source URL: {}\n\n",
                markdown_text(url)
            ));
        }
        if let Some(excerpt) = &evidence.excerpt {
            report.push_str("Excerpt as entered:\n\n");
            report.push_str(&fenced_block(excerpt));
            report.push('\n');
        }
    }

    report.push_str("## Hypothesis matrix\n\n");
    for hypothesis in &case.hypotheses {
        report.push_str(&format!(
            "### Hypothesis {} — {}\n\n| Evidence | Assessment | Analyst rationale |\n|---|---|---|\n",
            markdown_text(&hypothesis.id),
            markdown_text(&hypothesis.statement)
        ));
        let mut rows = 0;
        for evidence in &case.evidence {
            if let Some(assessment) = case.assessments.iter().find(|assessment| {
                assessment.evidence_id == evidence.id && assessment.hypothesis_id == hypothesis.id
            }) {
                report.push_str(&format!(
                    "| {} | {} | {} |\n",
                    markdown_text(&evidence.id),
                    assessment.assessment.label(),
                    markdown_text(&assessment.rationale)
                ));
            } else {
                report.push_str(&format!(
                    "| {} | Unassessed | No analyst assessment supplied. |\n",
                    markdown_text(&evidence.id)
                ));
            }
            rows += 1;
        }
        if rows == 0 {
            report.push_str("| _No evidence items_ | Unassessed | No evidence was entered. |\n");
        }
        report.push('\n');
    }
    report.push_str(
        "Interpret the matrix qualitatively. In particular, consider evidence that contradicts a hypothesis, \
         the reliability and relevance of each source, assumptions, and information gaps. The number of \
         consistent entries is not a score, likelihood, or probability.\n",
    );
    report
}

fn append_list(report: &mut String, heading: &str, values: &[String]) {
    report.push_str(&format!("## {heading}\n\n"));
    if values.is_empty() {
        report.push_str("_None recorded._\n\n");
    } else {
        for value in values {
            report.push_str(&format!("- {}\n", markdown_text(value)));
        }
        report.push('\n');
    }
}

fn fenced_block(value: &str) -> String {
    let longest_backtick_run = value
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(3.max(longest_backtick_run + 1));
    format!("{fence}\n{value}\n{fence}\n")
}

fn markdown_text(value: &str) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        escaped.push_str(match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '|' => "&#124;",
            '*' => "&#42;",
            '_' => "&#95;",
            '[' => "&#91;",
            ']' => "&#93;",
            '(' => "&#40;",
            ')' => "&#41;",
            '\\' => "&#92;",
            '`' => "&#96;",
            '#' => "&#35;",
            '+' => "&#43;",
            '-' => "&#45;",
            '.' => "&#46;",
            '!' => "&#33;",
            '~' => "&#126;",
            '\r' => continue,
            '\n' => "<br>",
            _ => {
                escaped.push(character);
                continue;
            }
        });
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_case() -> CaseFile {
        serde_json::from_str(
            r#"{
                "schema_version": 1,
                "title": "Sample case",
                "analyst": "Analyst",
                "assumptions": ["Assumption A"],
                "information_gaps": ["Missing source detail"],
                "uncertainties": ["Origin not independently verified"],
                "hypotheses": [
                    {"id": "H1", "statement": "Hypothesis one"},
                    {"id": "H2", "statement": "Hypothesis two"}
                ],
                "evidence": [
                    {"id": "E1", "description": "First item", "source": "Report A",
                     "source_credibility": "Origin not independently verified",
                     "source_url": "https://example.org/a", "excerpt": "A `quoted` excerpt"},
                    {"id": "E2", "description": "Second item", "source": "Record B",
                     "source_credibility": "Method not documented"},
                    {"id": "E3", "description": "Third item", "source": "Record C",
                     "source_credibility": "Not yet assessed"}
                ],
                "assessments": [
                    {"evidence_id": "E1", "hypothesis_id": "H1",
                     "assessment": "consistent", "rationale": "Supports H1"},
                    {"evidence_id": "E2", "hypothesis_id": "H1",
                     "assessment": "inconsistent", "rationale": "Contradicts H1"},
                    {"evidence_id": "E1", "hypothesis_id": "H2",
                     "assessment": "neutral", "rationale": "Does not distinguish"},
                    {"evidence_id": "E2", "hypothesis_id": "H2",
                     "assessment": "unassessed", "rationale": "Needs further review"}
                ]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn matrix_preserves_analyst_assessments_and_marks_missing_cells_unassessed() {
        let case = example_case();
        validate(&case).unwrap();
        let report = render(&case, Path::new("case.json"), br#"{"case":true}"#);

        assert!(report.contains("| E1 | Consistent | Supports H1 |"));
        assert!(report.contains("| E2 | Inconsistent | Contradicts H1 |"));
        assert!(report.contains("| E1 | Neutral | Does not distinguish |"));
        assert!(report.contains("| E2 | Unassessed | Needs further review |"));
        assert!(report.contains("| E3 | Unassessed | No analyst assessment supplied. |"));
        assert!(report.contains("A `quoted` excerpt"));
        assert!(report.contains("Missing source detail"));
        assert!(report.contains("Source credibility/quality"));
        assert!(report.contains("not a score, likelihood, or probability"));
    }

    #[test]
    fn validation_rejects_duplicate_and_unknown_assessment_pairs() {
        let mut case = example_case();
        case.assessments.push(Assessment {
            evidence_id: "E1".to_string(),
            hypothesis_id: "H1".to_string(),
            assessment: AssessmentKind::Neutral,
            rationale: "Duplicate".to_string(),
        });
        assert!(
            validate(&case)
                .unwrap_err()
                .to_string()
                .contains("Duplicate assessment")
        );

        let mut case = example_case();
        case.assessments[0].hypothesis_id = "H9".to_string();
        assert!(
            validate(&case)
                .unwrap_err()
                .to_string()
                .contains("unknown hypothesis")
        );
    }

    #[test]
    fn validation_requires_source_credibility_and_assessment_rationale() {
        let mut case = example_case();
        case.evidence[0].source_credibility.clear();
        assert!(
            validate(&case)
                .unwrap_err()
                .to_string()
                .contains("source credibility assessment")
        );

        let mut case = example_case();
        case.assessments[0].rationale.clear();
        assert!(
            validate(&case)
                .unwrap_err()
                .to_string()
                .contains("analyst rationale")
        );
    }

    #[test]
    fn report_text_is_escaped_for_markdown_tables() {
        assert_eq!(
            markdown_text("claim | *bold* <tag>"),
            "claim &#124; &#42;bold&#42; &lt;tag&gt;"
        );
        assert_eq!(markdown_text("&lt;"), "&amp;lt;");
    }
}
