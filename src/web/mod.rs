use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Datelike, Timelike, Utc};
use chrono_tz::Europe::Zurich;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::domain::{ChangeField, Facts};
use crate::sources::policy::Policy;
use crate::store::{
    EvidenceView, ListRow, ReportRow, Store, dashboard, evidence_by_ids, list_reports, load_report,
};

const WEEKDAYS: [&str; 7] = [
    "Montag",
    "Dienstag",
    "Mittwoch",
    "Donnerstag",
    "Freitag",
    "Samstag",
    "Sonntag",
];
const MONTHS: [&str; 12] = [
    "Januar",
    "Februar",
    "März",
    "April",
    "Mai",
    "Juni",
    "Juli",
    "August",
    "September",
    "Oktober",
    "November",
    "Dezember",
];

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub expected_host: String,
    pub links: Policy,
}

pub fn router(state: AppState) -> Router {
    let host = state.expected_host.clone();
    Router::new()
        .route("/", get(index))
        .route("/reports/{id}", get(detail))
        .route("/static/style.css", get(css))
        .fallback(missing_route)
        .layer(from_fn(move |headers: HeaderMap, request, next: Next| {
            let host = host.clone();
            async move { enforce_host(headers, request, next, &host).await }
        }))
        .with_state(state)
}

async fn enforce_host(
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
    expected: &str,
) -> Response {
    if headers.contains_key("x-forwarded-host") || headers.contains_key("forwarded") {
        return (StatusCode::BAD_REQUEST, "Host").into_response();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if host != expected {
        return (StatusCode::BAD_REQUEST, "Host").into_response();
    }
    next.run(request).await
}

async fn css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("style.css"),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct PageQuery {
    before: Option<String>,
    before_id: Option<String>,
}

async fn index(State(state): State<AppState>, Query(query): Query<PageQuery>) -> Response {
    let before = match (&query.before, &query.before_id) {
        (Some(before), Some(id)) => Some((before.clone(), id.clone())),
        _ => None,
    };
    let listed = state
        .store
        .read_with(move |conn| {
            let cursor = before.as_ref().map(|(ts, id)| (ts.as_str(), id.as_str()));
            let rows = list_reports(conn, cursor, 50)?;
            let board = dashboard(conn)?;
            Ok((rows, board))
        })
        .await;
    let (rows, board) = match listed {
        Ok(value) => value,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    };
    let page = IndexPage::from_parts(&rows, &board);
    Html(page.render().unwrap_or_else(|err| err.to_string())).into_response()
}

async fn detail(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let links = state.links.clone();
    let loaded = state
        .store
        .read_with(move |conn| {
            let report = load_report(conn, &id)?;
            let evidence = if let Some(report) = &report {
                let ids: Vec<i64> =
                    serde_json::from_str(&report.evidence_ids_json).unwrap_or_default();
                evidence_by_ids(conn, &ids)?
            } else {
                Vec::new()
            };
            Ok((report, evidence))
        })
        .await;
    let (report, evidence) = match loaded {
        Ok(value) => value,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    };
    let Some(report) = report else {
        return not_found();
    };
    let page = ReportPage::from_row(&report, &evidence, &links);
    Html(page.render().unwrap_or_else(|err| err.to_string())).into_response()
}

async fn missing_route() -> Response {
    not_found()
}

pub fn render_report_html(row: &ReportRow, evidence: &[EvidenceView], links: &Policy) -> String {
    ReportPage::from_row(row, evidence, links)
        .render()
        .unwrap_or_else(|err| err.to_string())
}

fn not_found() -> Response {
    let page = MissingPage;
    (
        StatusCode::NOT_FOUND,
        Html(page.render().unwrap_or_else(|err| err.to_string())),
    )
        .into_response()
}

#[derive(Template)]
#[template(path = "missing.html")]
struct MissingPage;

#[derive(Template)]
#[template(path = "index.html")]
struct IndexPage {
    status_line: String,
    status_class: String,
    status_detail: String,
    nvd_coverage: String,
    vendor_check: String,
    pending: String,
    catalog_note: String,
    groups: Vec<DayGroup>,
    next_href: String,
}

struct DayGroup {
    day: String,
    items: Vec<ListItem>,
}

struct ListItem {
    id: String,
    cve_id: String,
    profile: String,
    change: String,
    preview: String,
}

impl IndexPage {
    fn from_parts(rows: &[ListRow], board: &crate::store::DashboardData) -> Self {
        let (status_line, status_class) = status_line(board);
        let mut groups: Vec<DayGroup> = Vec::new();
        for row in rows {
            let facts: Option<Facts> = serde_json::from_str(&row.facts_json).ok();
            let profile = facts
                .as_ref()
                .map(|facts| facts.profile_label.clone())
                .unwrap_or_else(|| "Meldung".into());
            let change = change_label(&row.change_fields_json);
            let day = swiss_day(&row.published_at);
            let item = ListItem {
                id: row.id.clone(),
                cve_id: row.cve_id.clone(),
                profile,
                change,
                preview: preview(&row.summary_de),
            };
            if groups.last().is_some_and(|group| group.day == day) {
                groups.last_mut().unwrap().items.push(item);
            } else {
                groups.push(DayGroup {
                    day,
                    items: vec![item],
                });
            }
        }
        let next_href = if rows.len() == 50 {
            rows.last()
                .map(|row| {
                    format!(
                        "/?before={}&before_id={}",
                        urlencoding_encode(&row.published_at),
                        urlencoding_encode(&row.id)
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let pending = if board.pending.is_empty() {
            "keine".into()
        } else {
            board
                .pending
                .iter()
                .map(|item| {
                    format!(
                        "{} ({})",
                        item.cve_id,
                        item.last_error.as_deref().unwrap_or("ausstehend")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let vendor_check = if board.vendor_checks.is_empty() {
            "noch keine".into()
        } else {
            board
                .vendor_checks
                .iter()
                .take(3)
                .map(|check| {
                    format!(
                        "{} · {} · {}",
                        check.checked_at.as_deref().unwrap_or("ohne Zeit"),
                        check
                            .http_status
                            .map(|code| code.to_string())
                            .unwrap_or_else(|| "ohne Status".into()),
                        check.error_class.as_deref().unwrap_or("geprüft")
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let nvd_coverage = match (&board.coverage_start, &board.coverage_end) {
            (Some(start), Some(end)) => format!("{} bis {}", swiss_stamp(start), swiss_stamp(end)),
            (None, Some(end)) => format!("bis {}", swiss_stamp(end)),
            _ => "noch kein vollständiges Fenster".into(),
        };
        let catalog_note = board
            .catalog
            .as_ref()
            .map(|catalog| match &catalog.deviation {
                Some(deviation) => format!(
                    "Katalog {} / {}: {}",
                    catalog.provider_name.as_deref().unwrap_or("Anbieter"),
                    catalog.api_base.as_deref().unwrap_or("ohne Basis"),
                    deviation
                ),
                None => format!(
                    "Katalog {} bestätigt {}",
                    catalog.slug,
                    catalog
                        .api_base
                        .as_deref()
                        .unwrap_or("die konfigurierte Basis")
                ),
            })
            .unwrap_or_default();
        let detail = board
            .run
            .as_ref()
            .map(|run| run.detail.clone().unwrap_or_default())
            .unwrap_or_default();
        Self {
            status_line,
            status_class,
            status_detail: detail,
            nvd_coverage,
            vendor_check,
            pending,
            catalog_note,
            groups,
            next_href,
        }
    }
}

fn status_line(board: &crate::store::DashboardData) -> (String, String) {
    let Some(run) = &board.run else {
        return ("Noch kein Lauf".into(), "status-warn".into());
    };
    let counters: Value = serde_json::from_str(&run.counters_json).unwrap_or(Value::Null);
    let published = counters
        .get("published")
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    match run.result.as_str() {
        "running" => ("läuft".into(), "status-warn".into()),
        "interrupted" => ("unterbrochen".into(), "status-warn".into()),
        "failed" => ("fehlgeschlagen".into(), "status-warn".into()),
        "partial" => ("teilweise".into(), "status-warn".into()),
        "success" if board.pending.is_empty() && published == 0 => {
            ("Erfolgreich · keine Änderung".into(), "status-ok".into())
        }
        "success" => ("erfolgreich".into(), "status-ok".into()),
        other => (other.into(), "status-warn".into()),
    }
}

fn change_label(json: &str) -> String {
    let changes: Vec<ChangeField> = serde_json::from_str(json).unwrap_or_default();
    if changes.iter().any(|change| change.field == "Zurückgezogen") {
        "Zurückgezogen".into()
    } else if changes
        .iter()
        .any(|change| change.field.starts_with("Fixstand"))
    {
        "Fixstand geändert".into()
    } else if changes.iter().any(|change| change.field == "Neu") {
        "Neu".into()
    } else if changes.iter().any(|change| change.field == "Fundstelle") {
        "Fundstelle aktualisiert".into()
    } else if changes.is_empty() {
        "Stand".into()
    } else {
        changes[0].field.clone()
    }
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportPage {
    title: String,
    profile: String,
    kind: String,
    cve_id: String,
    withdrawn: bool,
    summary: String,
    lines: Vec<LineView>,
    conditions: String,
    own_installation: String,
    published_at: String,
    model: String,
    predecessor: String,
    changes: Vec<ChangeField>,
    evidence: Vec<EvidenceItem>,
    nvd_linked: bool,
    nvd_href: String,
}

struct LineView {
    name: String,
    affected: String,
    fixed: String,
    published: String,
    conflict: String,
}

struct EvidenceItem {
    kind: String,
    fetched_at: String,
    hash: String,
    href: String,
    linked: bool,
    excerpt: String,
}

impl ReportPage {
    fn from_row(row: &ReportRow, evidence: &[EvidenceView], links: &Policy) -> Self {
        let facts: Facts = serde_json::from_str(&row.facts_json).unwrap_or_else(|_| Facts {
            cve_id: row.cve_id.clone(),
            vuln_status: String::new(),
            profile: String::new(),
            profile_label: "Meldung".into(),
            assignment_status: String::new(),
            assignment_reason: String::new(),
            product_lines: Vec::new(),
            conditions: Vec::new(),
            own_installation: "Offen".into(),
            withdrawn: false,
            contradictions: Vec::new(),
            vendor_name: None,
            vendor_url: None,
            nvd_detail_url: String::new(),
            references: Vec::new(),
            description_en: String::new(),
            vendor_check: String::new(),
        });
        let lines = facts
            .product_lines
            .iter()
            .map(|line| LineView {
                name: line.name.clone(),
                affected: line.affected.clone(),
                fixed: line.fixed_in.clone(),
                published: line.fix_published.clone().unwrap_or_default(),
                conflict: if line.origin == "widersprüchlich" {
                    format!(
                        "Hersteller {}, NVD {}",
                        line.vendor_fix.as_deref().unwrap_or("nicht angegeben"),
                        line.nvd_fix.as_deref().unwrap_or("nicht angegeben")
                    )
                } else {
                    String::new()
                },
            })
            .collect();
        let evidence = evidence
            .iter()
            .map(|item| EvidenceItem {
                kind: item.source_kind.clone(),
                fetched_at: swiss_stamp(&item.fetched_at),
                hash: item.content_hash.chars().take(12).collect(),
                linked: link_allowed(&item.url, links),
                href: item.url.clone(),
                excerpt: item.excerpt.clone(),
            })
            .collect();
        let nvd_href = facts.nvd_detail_url.clone();
        Self {
            title: format!("{} {}", facts.profile_label, facts.cve_id),
            profile: facts.profile_label,
            kind: facts.vendor_name.clone().unwrap_or_else(|| {
                if facts.vendor_check == "belegt" {
                    "Herstellerhinweis".into()
                } else {
                    String::new()
                }
            }),
            cve_id: facts.cve_id,
            withdrawn: facts.withdrawn,
            summary: row.summary_de.clone(),
            lines,
            conditions: if facts.conditions.is_empty() {
                "keine zusätzliche Bedingung".into()
            } else {
                facts.conditions.join("; ")
            },
            own_installation: facts.own_installation,
            published_at: swiss_stamp(&row.published_at),
            model: format!(
                "{} · {} · Format {}",
                row.model_id, row.model_digest, row.format_version
            ),
            predecessor: row.predecessor_report_id.clone().unwrap_or_default(),
            changes: serde_json::from_str(&row.change_fields_json).unwrap_or_default(),
            evidence,
            nvd_linked: link_allowed(&nvd_href, links),
            nvd_href,
        }
    }
}

fn link_allowed(raw: &str, links: &Policy) -> bool {
    Url::parse(raw)
        .ok()
        .and_then(|url| links.authorize(&url).ok())
        .is_some()
}

pub fn swiss_day(rfc3339: &str) -> String {
    parse_utc(rfc3339)
        .map(|dt| {
            let local = dt.with_timezone(&Zurich);
            format!(
                "{}, {}. {} {}",
                WEEKDAYS[local.weekday().num_days_from_monday() as usize],
                local.day(),
                MONTHS[local.month0() as usize],
                local.year()
            )
        })
        .unwrap_or_else(|| rfc3339.to_string())
}

fn swiss_stamp(rfc3339: &str) -> String {
    parse_utc(rfc3339)
        .map(|dt| {
            let local = dt.with_timezone(&Zurich);
            format!(
                "{:02}.{:02}.{:04} {:02}:{:02} Europe/Zurich",
                local.day(),
                local.month(),
                local.year(),
                local.hour(),
                local.minute()
            )
        })
        .unwrap_or_else(|| rfc3339.to_string())
}

fn parse_utc(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn preview(summary: &str) -> String {
    let mut text = summary.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() > 180 {
        text = text.chars().take(180).collect();
        text.push('…');
    }
    text
}

fn urlencoding_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_markup_stays_text() {
        let html = ReportPage {
            title: "t".into(),
            profile: "PostgreSQL".into(),
            kind: String::new(),
            cve_id: "CVE-1".into(),
            withdrawn: false,
            summary: "<script>alert(1)</script>".into(),
            lines: vec![],
            conditions: "keine".into(),
            own_installation: "Offen".into(),
            published_at: "jetzt".into(),
            model: "test".into(),
            predecessor: String::new(),
            changes: vec![],
            evidence: vec![EvidenceItem {
                kind: "vendor".into(),
                fetched_at: "jetzt".into(),
                hash: "abc".into(),
                href: "https://example.invalid".into(),
                linked: false,
                excerpt: "<img src=x onerror=alert(1)>".into(),
            }],
            nvd_linked: false,
            nvd_href: String::new(),
        }
        .render()
        .unwrap();
        assert!(
            html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
            "{html}"
        );
        assert!(html.contains("&#60;img src=x onerror=alert(1)&#62;"));
        assert!(!html.contains("<script>alert"));
    }
}
