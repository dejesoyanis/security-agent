use rusqlite::{Connection, OptionalExtension, params};

use super::StoreResult;

#[derive(Debug, Clone)]
pub struct ListRow {
    pub id: String,
    pub cve_id: String,
    pub published_at: String,
    pub summary_de: String,
    pub facts_json: String,
    pub change_fields_json: String,
}

#[derive(Debug, Clone)]
pub struct ReportRow {
    pub id: String,
    pub cve_id: String,
    pub published_at: String,
    pub summary_de: String,
    pub facts_json: String,
    pub change_fields_json: String,
    pub model_id: String,
    pub model_digest: String,
    pub format_version: i64,
    pub evidence_ids_json: String,
    pub predecessor_report_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EvidenceView {
    pub id: i64,
    pub source_kind: String,
    pub url: String,
    pub fetched_at: String,
    pub excerpt: String,
    pub content_hash: String,
}

#[derive(Debug, Clone)]
pub struct PendingRevision {
    pub id: i64,
    pub cve_id: String,
    pub revision_no: i64,
    pub facts_json: String,
    pub evidence_ids_json: String,
    pub last_error: Option<String>,
    pub attempt_count: i64,
}

#[derive(Debug, Clone)]
pub struct RunView {
    pub id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub result: String,
    pub nvd_window_start: Option<String>,
    pub nvd_window_end: Option<String>,
    pub counters_json: String,
    pub error_class: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VendorCheckView {
    pub url: String,
    pub checked_at: Option<String>,
    pub http_status: Option<i64>,
    pub error_class: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CatalogView {
    pub observed_at: String,
    pub slug: String,
    pub provider_name: Option<String>,
    pub api_base: Option<String>,
    pub deviation: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DashboardData {
    pub run: Option<RunView>,
    pub coverage_start: Option<String>,
    pub coverage_end: Option<String>,
    pub vendor_checks: Vec<VendorCheckView>,
    pub pending: Vec<PendingRevision>,
    pub catalog: Option<CatalogView>,
    pub report_total: i64,
}

pub fn list_reports(
    conn: &Connection,
    before: Option<(&str, &str)>,
    limit: i64,
) -> StoreResult<Vec<ListRow>> {
    let limit = limit.clamp(1, 50);
    let mut rows = Vec::new();
    if let Some((published_at, id)) = before {
        let mut stmt = conn.prepare(
            "SELECT id, cve_id, published_at, summary_de, facts_json, change_fields_json
             FROM reports
             WHERE published_at < ?1 OR (published_at = ?1 AND id < ?2)
             ORDER BY published_at DESC, id DESC
             LIMIT ?3",
        )?;
        let mapped = stmt.query_map(params![published_at, id, limit], map_list)?;
        for row in mapped {
            rows.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, cve_id, published_at, summary_de, facts_json, change_fields_json
             FROM reports
             ORDER BY published_at DESC, id DESC
             LIMIT ?1",
        )?;
        let mapped = stmt.query_map(params![limit], map_list)?;
        for row in mapped {
            rows.push(row?);
        }
    }
    Ok(rows)
}

fn map_list(row: &rusqlite::Row<'_>) -> rusqlite::Result<ListRow> {
    Ok(ListRow {
        id: row.get(0)?,
        cve_id: row.get(1)?,
        published_at: row.get(2)?,
        summary_de: row.get(3)?,
        facts_json: row.get(4)?,
        change_fields_json: row.get(5)?,
    })
}

pub fn load_report(conn: &Connection, id: &str) -> StoreResult<Option<ReportRow>> {
    Ok(conn
        .query_row(
            "SELECT id, cve_id, published_at, summary_de, facts_json, change_fields_json,
                    model_id, model_digest, format_version, evidence_ids_json, predecessor_report_id
             FROM reports WHERE id = ?1",
            params![id],
            |row| {
                Ok(ReportRow {
                    id: row.get(0)?,
                    cve_id: row.get(1)?,
                    published_at: row.get(2)?,
                    summary_de: row.get(3)?,
                    facts_json: row.get(4)?,
                    change_fields_json: row.get(5)?,
                    model_id: row.get(6)?,
                    model_digest: row.get(7)?,
                    format_version: row.get(8)?,
                    evidence_ids_json: row.get(9)?,
                    predecessor_report_id: row.get(10)?,
                })
            },
        )
        .optional()?)
}

pub fn evidence_by_ids(conn: &Connection, ids: &[i64]) -> StoreResult<Vec<EvidenceView>> {
    let mut views = Vec::new();
    for id in ids {
        if let Some(view) = conn
            .query_row(
                "SELECT id, source_kind, url, fetched_at, excerpt, content_hash FROM evidence WHERE id = ?1",
                params![id],
                |row| {
                    Ok(EvidenceView {
                        id: row.get(0)?,
                        source_kind: row.get(1)?,
                        url: row.get(2)?,
                        fetched_at: row.get(3)?,
                        excerpt: row.get(4)?,
                        content_hash: row.get(5)?,
                    })
                },
            )
            .optional()?
        {
            views.push(view);
        }
    }
    Ok(views)
}

pub fn pending_revisions(conn: &Connection) -> StoreResult<Vec<PendingRevision>> {
    let mut stmt = conn.prepare(
        "SELECT r.id, a.cve_id, r.revision_no, r.facts_json, r.evidence_ids_json, r.last_error, r.attempt_count
         FROM revisions r
         JOIN advisories a ON a.id = r.advisory_id
         WHERE r.status = 'pending'
         ORDER BY a.cve_id, r.revision_no",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(PendingRevision {
            id: row.get(0)?,
            cve_id: row.get(1)?,
            revision_no: row.get(2)?,
            facts_json: row.get(3)?,
            evidence_ids_json: row.get(4)?,
            last_error: row.get(5)?,
            attempt_count: row.get(6)?,
        })
    })?;
    let mut pending = Vec::new();
    for row in rows {
        pending.push(row?);
    }
    Ok(pending)
}

pub fn known_vendor_urls(conn: &Connection) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT vendor_url FROM advisories WHERE vendor_url IS NOT NULL ORDER BY vendor_url",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut urls = Vec::new();
    for row in rows {
        urls.push(row?);
    }
    Ok(urls)
}

pub fn cursor(conn: &Connection) -> StoreResult<(Option<String>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT coverage_start, last_complete_end FROM nvd_cursor WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or((None, None)))
}

pub fn dashboard(conn: &Connection) -> StoreResult<DashboardData> {
    let run = conn
        .query_row(
            "SELECT id, started_at, finished_at, result, nvd_window_start, nvd_window_end, counters_json, error_class, detail
             FROM runs ORDER BY id DESC LIMIT 1",
            [],
            |row| {
                Ok(RunView {
                    id: row.get(0)?,
                    started_at: row.get(1)?,
                    finished_at: row.get(2)?,
                    result: row.get(3)?,
                    nvd_window_start: row.get(4)?,
                    nvd_window_end: row.get(5)?,
                    counters_json: row.get(6)?,
                    error_class: row.get(7)?,
                    detail: row.get(8)?,
                })
            },
        )
        .optional()?;
    let (coverage_start, coverage_end) = cursor(conn)?;
    let mut vendor_stmt = conn.prepare(
        "SELECT url, checked_at, http_status, error_class FROM vendor_checks ORDER BY checked_at DESC LIMIT 20",
    )?;
    let vendor_rows = vendor_stmt.query_map([], |row| {
        Ok(VendorCheckView {
            url: row.get(0)?,
            checked_at: row.get(1)?,
            http_status: row.get(2)?,
            error_class: row.get(3)?,
        })
    })?;
    let mut vendor_checks = Vec::new();
    for row in vendor_rows {
        vendor_checks.push(row?);
    }
    let pending = pending_revisions(conn)?;
    let catalog = conn
        .query_row(
            "SELECT observed_at, slug, provider_name, api_base, deviation
             FROM catalog_observations ORDER BY id DESC LIMIT 1",
            [],
            |row| {
                Ok(CatalogView {
                    observed_at: row.get(0)?,
                    slug: row.get(1)?,
                    provider_name: row.get(2)?,
                    api_base: row.get(3)?,
                    deviation: row.get(4)?,
                })
            },
        )
        .optional()?;
    let report_total = report_count(conn)?;
    Ok(DashboardData {
        run,
        coverage_start,
        coverage_end,
        vendor_checks,
        pending,
        catalog,
        report_total,
    })
}

pub struct KnownVendor {
    pub cve_id: String,
    pub vendor_url: String,
    pub vendor_hash: Option<String>,
}

pub fn known_vendors(conn: &Connection) -> StoreResult<Vec<KnownVendor>> {
    let mut stmt = conn.prepare(
        "SELECT a.cve_id, a.vendor_url, r.vendor_hash
         FROM advisories a
         LEFT JOIN revisions r ON r.id = a.latest_revision_id
         WHERE a.vendor_url IS NOT NULL
         ORDER BY a.cve_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(KnownVendor {
            cve_id: row.get(0)?,
            vendor_url: row.get(1)?,
            vendor_hash: row.get(2)?,
        })
    })?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }
    Ok(items)
}

pub fn known_cve_ids(conn: &Connection) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare("SELECT cve_id FROM advisories ORDER BY cve_id")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row?);
    }
    Ok(ids)
}

pub fn report_ids(conn: &Connection) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare("SELECT id FROM reports ORDER BY published_at, id")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row?);
    }
    Ok(ids)
}

pub fn report_count(conn: &Connection) -> StoreResult<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM reports", [], |row| row.get(0))?)
}
