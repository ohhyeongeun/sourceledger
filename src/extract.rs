use scraper::{ElementRef, Html, Node, Selector};

/// Extract and normalize the document `<title>`, returning `"(no title)"` if absent or blank.
pub fn extract_title(document: &Html) -> String {
    let head_title = Selector::parse("head > title")
        .ok()
        .and_then(|sel| document.select(&sel).next());
    let fallback_title = Selector::parse("title").ok().and_then(|sel| {
        document
            .select(&sel)
            .find(|el| !has_ancestor_tag(*el, "svg"))
    });

    let title_el = head_title.or(fallback_title);
    let raw = title_el
        .map(|el| el.text().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    let normalized = normalize_whitespace(&raw);
    if normalized.is_empty() {
        "(no title)".to_string()
    } else {
        normalized
    }
}

fn has_ancestor_tag(element: ElementRef<'_>, tag_name: &str) -> bool {
    let mut current = element.parent();
    while let Some(parent) = current {
        if let Some(el) = ElementRef::wrap(parent)
            && el.value().name().eq_ignore_ascii_case(tag_name)
        {
            return true;
        }
        current = parent.parent();
    }
    false
}

/// Extract readable text from an HTML document using iterative DOM traversal.
///
/// Skips `script`, `style`, `noscript`, `nav`, `header`, `footer`, `svg`, and `template`
/// subtrees completely and avoids duplicating nested element text.
///
/// The traversal uses an explicit heap-allocated stack instead of recursion, so
/// deeply nested (untrusted) markup cannot overflow the call stack.
pub fn extract_text(document: &Html) -> String {
    let root = Selector::parse("body")
        .ok()
        .and_then(|selector| document.select(&selector).next())
        .unwrap_or_else(|| document.root_element());

    let mut current = String::new();
    let mut lines = Vec::new();
    collect_from_element(root, &mut current, &mut lines);
    flush_line(&mut current, &mut lines);
    lines.join("\n")
}

/// A pending traversal step: entering an element, emitting a text node, or
/// exiting an element whose children have all been processed (`block`/`cell`
/// mirror the enter-time classification so exit handling matches the former
/// recursive version).
enum TraversalStep<'a> {
    Enter(ElementRef<'a>),
    Text(&'a str),
    Exit { block: bool, cell: bool },
}

fn collect_from_element(root: ElementRef<'_>, current: &mut String, lines: &mut Vec<String>) {
    let mut stack = vec![TraversalStep::Enter(root)];
    while let Some(step) = stack.pop() {
        match step {
            TraversalStep::Exit { block, cell } => {
                if block {
                    flush_line(current, lines);
                } else if cell && !current.is_empty() {
                    current.push(' ');
                }
            }
            TraversalStep::Text(text) => {
                current.push_str(text);
            }
            TraversalStep::Enter(element) => {
                let tag = element.value().name();
                if is_skipped_tag(tag) {
                    if is_skipped_block_tag(tag) {
                        flush_line(current, lines);
                    }
                    continue;
                }

                let block = is_block_tag(tag);
                let cell = is_table_cell_tag(tag);
                if block {
                    flush_line(current, lines);
                } else if cell && !current.is_empty() {
                    current.push(' ');
                }

                stack.push(TraversalStep::Exit { block, cell });
                // Push children in reverse so they are visited in document order.
                let children: Vec<_> = element.children().collect();
                for child in children.into_iter().rev() {
                    match child.value() {
                        Node::Text(text) => stack.push(TraversalStep::Text(text)),
                        Node::Element(_) => {
                            if let Some(child_el) = ElementRef::wrap(child) {
                                stack.push(TraversalStep::Enter(child_el));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn flush_line(current: &mut String, lines: &mut Vec<String>) {
    if current.is_empty() {
        return;
    }
    let normalized = normalize_whitespace(current);
    current.clear();
    if !normalized.is_empty() {
        lines.push(normalized);
    }
}

fn is_skipped_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "script" | "style" | "noscript" | "nav" | "header" | "footer" | "svg" | "template"
    )
}

fn is_skipped_block_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "nav" | "header" | "footer"
    )
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "br"
            | "dd"
            | "details"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "hr"
            | "li"
            | "main"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "summary"
            | "table"
            | "tr"
            | "ul"
    )
}

fn is_table_cell_tag(tag: &str) -> bool {
    matches!(tag.to_ascii_lowercase().as_str(), "td" | "th")
}

/// Collapse runs of ASCII/Unicode whitespace into single spaces and trim ends.
pub fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Truncate a string slice to at most `max_chars` Unicode scalar values without panicking.
pub fn truncate(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &value[..byte_idx],
        None => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_normalization_collapses_lines() {
        assert_eq!(
            normalize_whitespace("  Evidence \n  from multiple\tlines  "),
            "Evidence from multiple lines"
        );
    }

    #[test]
    fn extract_text_skips_excluded_subtrees_and_avoids_duplication() {
        let html = r#"
            <!doctype html>
            <html>
            <head><title>Test</title></head>
            <body>
                <header><h1>Site Banner</h1></header>
                <nav><ul><li><a href="/">Home</a></li><li>About</li></ul></nav>
                <main>
                    <article>
                        <div>
                            <p>Primary <strong>finding</strong> in <a href="/src">document</a>.</p>
                        </div>
                        <script>const secret = "do not extract";</script>
                        <style>.hidden { color: red; }</style>
                        <noscript><p>Enable JS</p></noscript>
                        <svg><title>Icon</title><text>SVG text</text></svg>
                        <template><p>Template content</p></template>
                        <p>Second paragraph<br>After break</p>
                    </article>
                </main>
                <footer><p>Copyright 2026</p></footer>
            </body>
            </html>
        "#;
        let doc = Html::parse_document(html);
        let text = extract_text(&doc);
        assert_eq!(
            text,
            "Primary finding in document.\nSecond paragraph\nAfter break"
        );
    }

    #[test]
    fn extract_text_handles_deeply_nested_elements() {
        // Run on a deliberately small stack: a recursive traversal needs a
        // call frame per nesting level and overflows here, while the
        // iterative traversal must not. (A much deeper document would also
        // overflow a normal stack, but is slow to parse in debug builds.)
        const DEPTH: usize = 3_000;
        let mut html = String::from("<html><body>");
        html.push_str(&"<div>".repeat(DEPTH));
        html.push_str("deep finding");
        html.push_str(&"</div>".repeat(DEPTH));
        html.push_str("</body></html>");

        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let doc = Html::parse_document(&html);
                extract_text(&doc)
            })
            .expect("spawn small-stack thread");
        assert_eq!(handle.join().expect("traversal thread"), "deep finding");
    }

    #[test]
    fn extract_title_normalizes_and_defaults_on_blank() {
        let doc =
            Html::parse_document("<html><head><title>  Hello \n\t World </title></head></html>");
        assert_eq!(extract_title(&doc), "Hello World");

        let blank = Html::parse_document("<html><head><title>   \n\t  </title></head></html>");
        assert_eq!(extract_title(&blank), "(no title)");

        let missing =
            Html::parse_document("<html><body><svg><title>SVG</title></svg></body></html>");
        assert_eq!(extract_title(&missing), "(no title)");
    }

    #[test]
    fn truncate_counts_chars_for_cjk_and_emoji() {
        assert_eq!(truncate("가나다라마바", 3), "가나다");
        assert_eq!(truncate("가나다", 3), "가나다");
        assert_eq!(truncate("가나다", 10), "가나다");
        assert_eq!(truncate("hello world", 5), "hello");
        assert_eq!(truncate("🔍🔎📄", 2), "🔍🔎");
        assert_eq!(truncate("abc", 0), "");
        assert_eq!(truncate("", 5), "");
    }
}
