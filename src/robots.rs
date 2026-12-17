use crate::{AppResult, MAX_ROBOTS_BYTES, USER_AGENT_TOKEN};
use reqwest::blocking::Client;
use std::io::Read;
use url::Url;

#[derive(Debug, Clone)]
struct Rule {
    allow: bool,
    pattern: String,
}

#[derive(Debug, Default)]
struct Group {
    agents: Vec<String>,
    rules: Vec<Rule>,
}

/// Build the request path + optional query string used for `robots.txt` matching.
pub fn path_and_query(url: &Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    }
}

/// Fetch and evaluate `robots.txt` for `url` using a bounded response read.
pub fn check_robots(client: &Client, url: &Url) -> AppResult<()> {
    let mut robots_url = url.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);
    robots_url.set_fragment(None);

    let response = match client.get(robots_url).send() {
        Ok(resp) => resp,
        Err(_) => return Ok(()),
    };
    if !response.status().is_success() {
        return Ok(());
    }

    let mut raw = Vec::new();
    let _ = response.take(MAX_ROBOTS_BYTES).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let target = path_and_query(url);
    if is_path_disallowed(&text, &target, USER_AGENT_TOKEN) {
        return Err(format!("robots.txt disallows {target}").into());
    }
    Ok(())
}

/// Evaluate whether `path` is disallowed for `user_agent` according to `robots`.
///
/// Follows RFC 9309 semantics:
/// - Supports multi-`User-agent` blocks sharing rules.
/// - Matches specific `user_agent` groups before falling back to `*`.
/// - Resolves `Allow:` and `Disallow:` conflicts using longest-prefix precedence,
///   with `Allow:` winning on ties.
pub fn is_path_disallowed(robots: &str, path: &str, user_agent: &str) -> bool {
    let groups = parse_groups(robots);
    let ua_lower = user_agent.trim().to_ascii_lowercase();

    let has_specific = groups.iter().any(|g| {
        g.agents
            .iter()
            .any(|a| agent_matches_specific(a, &ua_lower))
    });

    let applicable_rules: Vec<&Rule> = if has_specific {
        groups
            .iter()
            .filter(|g| {
                g.agents
                    .iter()
                    .any(|a| agent_matches_specific(a, &ua_lower))
            })
            .flat_map(|g| g.rules.iter())
            .collect()
    } else {
        groups
            .iter()
            .filter(|g| g.agents.iter().any(|a| a == "*"))
            .flat_map(|g| g.rules.iter())
            .collect()
    };

    let mut best_match: Option<(usize, bool)> = None;
    for rule in applicable_rules {
        if rule_matches(&rule.pattern, path) {
            let len = rule.pattern.len();
            let should_replace = match best_match {
                None => true,
                Some((best_len, best_allow)) => {
                    len > best_len || (len == best_len && rule.allow && !best_allow)
                }
            };
            if should_replace {
                best_match = Some((len, rule.allow));
            }
        }
    }

    matches!(best_match, Some((_, false)))
}

fn agent_matches_specific(group_agent: &str, target_lower: &str) -> bool {
    if group_agent == "*" || group_agent.is_empty() || target_lower.is_empty() {
        return false;
    }
    group_agent == target_lower
        || group_agent
            .strip_prefix(target_lower)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_groups(robots: &str) -> Vec<Group> {
    let content = robots.strip_prefix('\u{feff}').unwrap_or(robots);
    let mut groups = Vec::new();
    let mut current = Group::default();
    let mut in_rules = false;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();

        match key.as_str() {
            "user-agent" => {
                if val.is_empty() {
                    continue;
                }
                if in_rules {
                    if !current.agents.is_empty() {
                        groups.push(current);
                    }
                    current = Group::default();
                    in_rules = false;
                }
                current.agents.push(val.to_ascii_lowercase());
            }
            "disallow" => {
                if !current.agents.is_empty() {
                    in_rules = true;
                    if !val.is_empty() {
                        current.rules.push(Rule {
                            allow: false,
                            pattern: val.to_string(),
                        });
                    }
                }
            }
            "allow" => {
                if !current.agents.is_empty() {
                    in_rules = true;
                    if !val.is_empty() {
                        current.rules.push(Rule {
                            allow: true,
                            pattern: val.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if !current.agents.is_empty() {
        groups.push(current);
    }
    groups
}

fn rule_matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let (core, anchored_end) = match pattern.strip_suffix('$') {
        Some(stripped) => (stripped, true),
        None => (pattern, false),
    };

    if !core.contains('*') {
        return if anchored_end {
            path == core
        } else {
            path.starts_with(core)
        };
    }

    let parts: Vec<&str> = core.split('*').collect();
    let mut remainder = path;

    let first = parts[0];
    if !remainder.starts_with(first) {
        return false;
    }
    remainder = &remainder[first.len()..];

    let last_idx = parts.len() - 1;
    for part in &parts[1..last_idx] {
        if part.is_empty() {
            continue;
        }
        match remainder.find(part) {
            Some(pos) => remainder = &remainder[pos + part.len()..],
            None => return false,
        }
    }

    let last = parts[last_idx];
    if anchored_end {
        last.is_empty() || remainder.ends_with(last)
    } else {
        last.is_empty() || remainder.contains(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_disallow_matches_prefix() {
        let robots = "User-agent: *\nDisallow: /private/\n";
        assert!(is_path_disallowed(
            robots,
            "/private/report",
            "sourceledger"
        ));
        assert!(!is_path_disallowed(
            robots,
            "/public/report",
            "sourceledger"
        ));
    }

    #[test]
    fn disallow_is_scoped_to_matching_group() {
        let robots = "User-agent: Googlebot\nDisallow: /\n\nUser-agent: *\nDisallow: /members/\n";
        assert!(is_path_disallowed(
            robots,
            "/members/report",
            "sourceledger"
        ));
        assert!(!is_path_disallowed(
            robots,
            "/public/report",
            "sourceledger"
        ));
    }

    #[test]
    fn multi_user_agent_block_applies_to_all_listed_agents() {
        let robots = "\
User-agent: OtherBot
User-agent: sourceledger
Disallow: /secret/
";
        assert!(is_path_disallowed(robots, "/secret/doc", "sourceledger"));
        assert!(!is_path_disallowed(robots, "/open/doc", "sourceledger"));
    }

    #[test]
    fn specific_agent_overrides_wildcard_group() {
        let allow_specific = "\
User-agent: *
Disallow: /

User-agent: SourceLedger
Disallow:
";
        assert!(!is_path_disallowed(
            allow_specific,
            "/anything",
            "sourceledger"
        ));

        let deny_specific = "\
User-agent: *
Allow: /

User-agent: sourceledger
Disallow: /blocked
";
        assert!(is_path_disallowed(
            deny_specific,
            "/blocked/page",
            "sourceledger"
        ));
    }

    #[test]
    fn allow_and_disallow_use_longest_prefix_and_allow_wins_ties() {
        let robots = "\
User-agent: *
Disallow: /private/
Allow: /private/public/
Disallow: /private/public/internal/
Disallow: /tie
Allow: /tie
";
        assert!(is_path_disallowed(robots, "/private/a", "sourceledger"));
        assert!(!is_path_disallowed(
            robots,
            "/private/public/a",
            "sourceledger"
        ));
        assert!(is_path_disallowed(
            robots,
            "/private/public/internal/a",
            "sourceledger"
        ));
        assert!(!is_path_disallowed(robots, "/tie", "sourceledger"));
    }

    #[test]
    fn wildcards_and_end_anchor_work() {
        let robots = "\
User-agent: *
Disallow: /*.pdf$
Allow: /public/*.pdf$
";
        assert!(is_path_disallowed(robots, "/docs/file.pdf", "sourceledger"));
        assert!(!is_path_disallowed(
            robots,
            "/docs/file.pdf?download=1",
            "sourceledger"
        ));
        assert!(!is_path_disallowed(
            robots,
            "/public/report.pdf",
            "sourceledger"
        ));
    }
}
