use scraper::{Html, Selector};

use crate::domain::{VendorExtract, VendorLine};

pub fn extract_vendor(html: &str, cve_id: &str) -> VendorExtract {
    let document = Html::parse_document(html);
    let scope = select_scope(&document, cve_id);
    let fragment = scope.unwrap_or_else(|| document.root_element().html());
    let parsed = Html::parse_fragment(&fragment);
    let lines = parse_tables(&parsed);
    let mut excerpt = normalize(&parsed.root_element().text().collect::<Vec<_>>().join(" "));
    if let Some(cut) = excerpt.find("Reporting Security Vulnerabilities") {
        excerpt.truncate(cut);
        excerpt = excerpt.trim().to_string();
    }
    if excerpt.len() > 8_000 {
        excerpt.truncate(8_000);
    }
    let lower = excerpt.to_ascii_lowercase();
    let mentions_row_security = lower.contains("create policy")
        || lower.contains("row-level security")
        || lower.contains("row security");
    let title = parsed
        .select(&Selector::parse("h1").unwrap())
        .next()
        .map(|node| normalize(&node.text().collect::<Vec<_>>().join(" ")))
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| cve_id.to_string());
    VendorExtract {
        excerpt,
        title,
        lines,
        mentions_row_security,
    }
}

fn select_scope(document: &Html, cve_id: &str) -> Option<String> {
    let content = Selector::parse("#pgContentWrap").ok()?;
    if let Some(node) = document.select(&content).next() {
        let text = node.text().collect::<Vec<_>>().join(" ");
        if text.contains(cve_id) {
            return Some(node.html());
        }
    }
    let selector = Selector::parse("section, article, div, li").ok()?;
    let mut best: Option<(usize, usize, String)> = None;
    for node in document.select(&selector) {
        let text = normalize(&node.text().collect::<Vec<_>>().join(" "));
        if text.len() < 40 || !text.contains(cve_id) {
            continue;
        }
        let others = cve_count(&text) - 1;
        let rank = (others, text.len());
        if best
            .as_ref()
            .is_none_or(|current| rank < (current.0, current.1))
        {
            best = Some((others, text.len(), node.html()));
        }
    }
    best.map(|(_, _, html)| html)
}

fn cve_count(text: &str) -> usize {
    text.match_indices("CVE-").count()
}

fn parse_tables(document: &Html) -> Vec<VendorLine> {
    let table_sel = Selector::parse("table").unwrap();
    let row_sel = Selector::parse("tr").unwrap();
    let cell_sel = Selector::parse("th, td").unwrap();
    for table in document.select(&table_sel) {
        let rows: Vec<Vec<String>> = table
            .select(&row_sel)
            .map(|row| {
                row.select(&cell_sel)
                    .map(|cell| normalize(&cell.text().collect::<Vec<_>>().join(" ")))
                    .filter(|cell| !cell.is_empty())
                    .collect()
            })
            .filter(|row: &Vec<String>| !row.is_empty())
            .collect();
        if rows.is_empty() {
            continue;
        }
        let header = rows[0].join(" ").to_ascii_lowercase();
        if !header.contains("fixed") && !header.contains("korrigiert") {
            continue;
        }
        let affected_idx = column_index(&rows[0], &["affected", "produkt", "product"]);
        let fixed_idx = column_index(&rows[0], &["fixed", "korrigiert"]);
        let published_idx = column_index(&rows[0], &["published", "datum", "date"]);
        let Some(fixed_idx) = fixed_idx else {
            continue;
        };
        let mut lines = Vec::new();
        for row in rows.iter().skip(1) {
            let Some(fixed) = row.get(fixed_idx).cloned() else {
                continue;
            };
            if fixed.to_ascii_lowercase().contains("fixed") {
                continue;
            }
            let affected = affected_idx
                .and_then(|index| row.get(index))
                .cloned()
                .unwrap_or_else(|| "Produkt".into());
            let published = published_idx.and_then(|index| row.get(index).cloned());
            lines.push(VendorLine {
                affected,
                fixed_in: fixed,
                published,
            });
        }
        if !lines.is_empty() {
            return lines;
        }
    }
    Vec::new()
}

fn column_index(header: &[String], needles: &[&str]) -> Option<usize> {
    header.iter().position(|cell| {
        let lower = cell.to_ascii_lowercase();
        needles.iter().any(|needle| lower.contains(needle))
    })
}

fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_postgresql_fix_table() {
        let html = include_str!("../../fixtures/vendor/CVE-2024-10976.html");
        let extracted = extract_vendor(html, "CVE-2024-10976");
        let line = extracted
            .lines
            .iter()
            .find(|line| line.affected == "16")
            .expect("Zeile 16");
        assert_eq!(line.fixed_in, "16.5");
        assert_eq!(line.published.as_deref(), Some("2024-11-14"));
        assert!(extracted.mentions_row_security);
        assert!(!extracted.excerpt.contains("Quick Links"));
        assert!(extracted.excerpt.contains("CVE-2024-10976"));
    }

    #[test]
    fn picks_one_section_from_a_collective_page() {
        let html = r#"
            <html><body>
              <nav>Quick Links Docker Desktop</nav>
              <section><h2>CVE-2024-8695</h2><p>Docker Desktop extension issue.</p>
                <table><tr><th>Affected Version</th><th>Fixed In</th><th>Fix Published</th></tr>
                <tr><td>Docker Desktop</td><td>4.34.2</td><td>2024-09-12</td></tr></table>
              </section>
              <section><h2>CVE-2025-9074</h2><p>Docker Desktop engine access.</p>
                <table><tr><th>Affected Version</th><th>Fixed In</th><th>Fix Published</th></tr>
                <tr><td>Docker Desktop</td><td>4.44.3</td><td>2025-08-20</td></tr></table>
              </section>
            </body></html>"#;
        let extracted = extract_vendor(html, "CVE-2025-9074");
        assert_eq!(extracted.lines[0].fixed_in, "4.44.3");
        assert!(!extracted.excerpt.contains("4.34.2"));
    }
}
