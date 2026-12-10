use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::domain::{ChangeField, Facts, content_signature, diff_facts};

use super::StoreResult;

#[derive(Debug, Clone)]
pub struct EvidenceDraft {
    pub source_kind: String,
    pub url: String,
    pub fetched_at: String,
    pub excerpt: String,
    pub content_hash: String,
    pub http_status: Option<i64>,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BatchItem {
    pub cve_id: String,
    pub profile: Option<String>,
    pub assignment_status: String,
    pub assignment_reason: String,
    pub nvd_last_modified: Option<String>,
    pub vendor_url: Option<String>,
    pub facts: Facts,
    pub nvd_hash: String,
    pub vendor_hash: Option<String>,
    pub evidence: Vec<EvidenceDraft>,
}

#[derive(Debug, Clone)]
pub struct VendorCheckDraft {
    pub url: String,
    pub checked_at: String,
    pub http_status: Option<i64>,
    pub error_class: Option<String>,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApplyBatch {
    pub items: Vec<BatchItem>,
    pub cursor_start: Option<String>,
    pub cursor_end: Option<String>,
    pub vendor_checks: Vec<VendorCheckDraft>,
    pub now: String,
}

#[derive(Debug, Clone)]
pub struct CreatedRevision {
    pub id: i64,
    pub cve_id: String,
    pub revision_no: i64,
}

#[derive(Debug, Clone)]
pub struct AdvisoryHead {
    pub id: i64,
    pub nvd_last_modified: Option<String>,
    pub vendor_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LatestRevision {
    pub id: i64,
    pub revision_no: i64,
    pub signature: String,
    pub vendor_hash: Option<String>,
    pub report_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PublishDraft {
    pub revision_id: i64,
    pub published_at: String,
    pub summary_de: String,
    pub model_id: String,
    pub model_digest: String,
    pub format_version: i32,
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub url: String,
    pub etag: Option<String>,
    pub body: Vec<u8>,
    pub content_type: Option<String>,
    pub stored_at_ms: i64,
    pub fresh_until_ms: i64,
    pub status: i64,
}

pub fn apply_batch(conn: &Connection, batch: &ApplyBatch) -> StoreResult<Vec<CreatedRevision>> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = apply_batch_inner(conn, batch);
    match result {
        Ok(created) => {
            conn.execute_batch("COMMIT")?;
            Ok(created)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn apply_batch_inner(conn: &Connection, batch: &ApplyBatch) -> StoreResult<Vec<CreatedRevision>> {
    let mut created = Vec::new();
    for item in &batch.items {
        if let Some(revision) = upsert_observation(conn, item, &batch.now)? {
            created.push(revision);
        }
    }
    for check in &batch.vendor_checks {
        touch_vendor(
            conn,
            &check.url,
            &check.checked_at,
            check.http_status,
            check.error_class.as_deref(),
            check.etag.as_deref(),
        )?;
    }
    if let Some(end) = &batch.cursor_end {
        advance_cursor(conn, batch.cursor_start.as_deref(), end, &batch.now)?;
    }
    Ok(created)
}

fn upsert_observation(
    conn: &Connection,
    item: &BatchItem,
    now: &str,
) -> StoreResult<Option<CreatedRevision>> {
    let signature = content_signature(&item.facts, &item.nvd_hash, item.vendor_hash.as_deref());
    let existing = advisory_by_cve(conn, &item.cve_id)?;
    let latest = existing
        .as_ref()
        .and_then(|head| latest_revision(conn, head.id).transpose())
        .transpose()?;
    if let Some(head) = &existing {
        if is_older(
            item.nvd_last_modified.as_deref(),
            head.nvd_last_modified.as_deref(),
        ) && latest.as_ref().and_then(|rev| rev.vendor_hash.as_deref())
            == item.vendor_hash.as_deref()
        {
            return Ok(None);
        }
    }
    if let Some(latest) = &latest {
        if latest.signature == signature {
            if let Some(head) = &existing {
                if !is_older(
                    item.nvd_last_modified.as_deref(),
                    head.nvd_last_modified.as_deref(),
                ) {
                    conn.execute(
                        "UPDATE advisories SET nvd_last_modified = COALESCE(?1, nvd_last_modified), vendor_url = COALESCE(?2, vendor_url) WHERE id = ?3",
                        params![item.nvd_last_modified, item.vendor_url, head.id],
                    )?;
                }
            }
            return Ok(None);
        }
    }

    let advisory_id = match existing {
        Some(head) => {
            conn.execute(
                "UPDATE advisories
                 SET profile = ?1, assignment_status = ?2, assignment_reason = ?3,
                     nvd_last_modified = COALESCE(?4, nvd_last_modified),
                     vendor_url = COALESCE(?5, vendor_url)
                 WHERE id = ?6",
                params![
                    item.profile,
                    item.assignment_status,
                    item.assignment_reason,
                    item.nvd_last_modified,
                    item.vendor_url,
                    head.id
                ],
            )?;
            head.id
        }
        None => conn.query_row(
            "INSERT INTO advisories (
                source_system, cve_id, profile, assignment_status, assignment_reason, nvd_last_modified, vendor_url
             ) VALUES ('nvd', ?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
            params![
                item.cve_id,
                item.profile,
                item.assignment_status,
                item.assignment_reason,
                item.nvd_last_modified,
                item.vendor_url
            ],
            |row| row.get(0),
        )?,
    };

    let mut evidence_ids = Vec::new();
    for evidence in &item.evidence {
        evidence_ids.push(reuse_or_insert_evidence(conn, evidence)?);
    }
    let revision_no = latest.as_ref().map(|rev| rev.revision_no + 1).unwrap_or(1);
    let predecessor = latest.as_ref().map(|rev| rev.id);
    let facts_json = serde_json::to_string(&item.facts)
        .map_err(|err| super::StoreError::Message(err.to_string()))?;
    let evidence_json = serde_json::to_string(&evidence_ids)
        .map_err(|err| super::StoreError::Message(err.to_string()))?;
    let revision_id = conn.query_row(
        "INSERT INTO revisions (
            advisory_id, revision_no, predecessor_id, status, facts_json, content_signature,
            evidence_ids_json, created_at, nvd_hash, vendor_hash
         ) VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?8, ?9) RETURNING id",
        params![
            advisory_id,
            revision_no,
            predecessor,
            facts_json,
            signature,
            evidence_json,
            now,
            item.nvd_hash,
            item.vendor_hash
        ],
        |row| row.get(0),
    )?;
    Ok(Some(CreatedRevision {
        id: revision_id,
        cve_id: item.cve_id.clone(),
        revision_no,
    }))
}

fn reuse_or_insert_evidence(conn: &Connection, evidence: &EvidenceDraft) -> StoreResult<i64> {
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM evidence WHERE url = ?1 AND content_hash = ?2",
            params![evidence.url, evidence.content_hash],
            |row| row.get(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    Ok(conn.query_row(
        "INSERT INTO evidence (source_kind, url, fetched_at, excerpt, content_hash, http_status, etag)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id",
        params![
            evidence.source_kind,
            evidence.url,
            evidence.fetched_at,
            evidence.excerpt,
            evidence.content_hash,
            evidence.http_status,
            evidence.etag
        ],
        |row| row.get(0),
    )?)
}

pub fn advisory_by_cve(conn: &Connection, cve_id: &str) -> StoreResult<Option<AdvisoryHead>> {
    Ok(conn
        .query_row(
            "SELECT id, nvd_last_modified, vendor_url FROM advisories WHERE source_system = 'nvd' AND cve_id = ?1",
            params![cve_id],
            |row| {
                Ok(AdvisoryHead {
                    id: row.get(0)?,
                    nvd_last_modified: row.get(1)?,
                    vendor_url: row.get(2)?,
                })
            },
        )
        .optional()?)
}

pub fn latest_revision(conn: &Connection, advisory_id: i64) -> StoreResult<Option<LatestRevision>> {
    Ok(conn
        .query_row(
            "SELECT r.id, r.revision_no, r.content_signature, r.vendor_hash, p.id
             FROM revisions r
             LEFT JOIN reports p ON p.revision_id = r.id
             WHERE r.advisory_id = ?1
             ORDER BY r.revision_no DESC LIMIT 1",
            params![advisory_id],
            |row| {
                Ok(LatestRevision {
                    id: row.get(0)?,
                    revision_no: row.get(1)?,
                    signature: row.get(2)?,
                    vendor_hash: row.get(3)?,
                    report_id: row.get(4)?,
                })
            },
        )
        .optional()?)
}

fn advance_cursor(conn: &Connection, start: Option<&str>, end: &str, now: &str) -> StoreResult<()> {
    let current: Option<String> = conn
        .query_row(
            "SELECT last_complete_end FROM nvd_cursor WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    if let Some(current) = &current {
        if end < current.as_str() {
            return Ok(());
        }
    }
    conn.execute(
        "INSERT INTO nvd_cursor (id, last_complete_end, coverage_start, updated_at)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
            last_complete_end = excluded.last_complete_end,
            coverage_start = COALESCE(nvd_cursor.coverage_start, excluded.coverage_start),
            updated_at = excluded.updated_at",
        params![end, start, now],
    )?;
    Ok(())
}

pub fn touch_vendor(
    conn: &Connection,
    url: &str,
    checked_at: &str,
    status: Option<i64>,
    error_class: Option<&str>,
    etag: Option<&str>,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO vendor_checks (url, checked_at, http_status, error_class, etag)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(url) DO UPDATE SET
            checked_at = excluded.checked_at,
            http_status = excluded.http_status,
            error_class = excluded.error_class,
            etag = COALESCE(excluded.etag, vendor_checks.etag)",
        params![url, checked_at, status, error_class, etag],
    )?;
    Ok(())
}

pub fn publish_report(conn: &Connection, draft: &PublishDraft) -> StoreResult<String> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = publish_inner(conn, draft);
    match result {
        Ok(id) => {
            conn.execute_batch("COMMIT")?;
            Ok(id)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn publish_inner(conn: &Connection, draft: &PublishDraft) -> StoreResult<String> {
    let (advisory_id, cve_id, facts_json, evidence_json, predecessor_id, nvd_hash, vendor_hash): (
        i64,
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
    ) = conn.query_row(
        "SELECT r.advisory_id, a.cve_id, r.facts_json, r.evidence_ids_json, r.predecessor_id, r.nvd_hash, r.vendor_hash
         FROM revisions r JOIN advisories a ON a.id = r.advisory_id WHERE r.id = ?1",
        params![draft.revision_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
    )?;
    let existing: Option<String> = conn
        .query_row(
            "SELECT id FROM reports WHERE revision_id = ?1",
            params![draft.revision_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let facts: Facts = serde_json::from_str(&facts_json)
        .map_err(|err| super::StoreError::Message(err.to_string()))?;
    let revision_no: i64 = conn.query_row(
        "SELECT revision_no FROM revisions WHERE id = ?1",
        params![draft.revision_id],
        |row| row.get(0),
    )?;
    let report_id = format!("{cve_id}-r{revision_no}");
    let (changes, predecessor_report) = match predecessor_id {
        Some(previous_id) => {
            let (prev_facts, prev_nvd, prev_vendor, prev_report): (
                String,
                String,
                Option<String>,
                Option<String>,
            ) = conn.query_row(
                "SELECT r.facts_json, r.nvd_hash, r.vendor_hash, p.id
                 FROM revisions r LEFT JOIN reports p ON p.revision_id = r.id WHERE r.id = ?1",
                params![previous_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            let previous: Facts = serde_json::from_str(&prev_facts)
                .map_err(|err| super::StoreError::Message(err.to_string()))?;
            (
                diff_facts(
                    &previous,
                    &facts,
                    &prev_nvd,
                    &nvd_hash,
                    prev_vendor.as_deref(),
                    vendor_hash.as_deref(),
                ),
                prev_report,
            )
        }
        None => (
            vec![ChangeField {
                field: "Neu".into(),
                old_value: String::new(),
                new_value: cve_id.clone(),
            }],
            None,
        ),
    };
    let changes_json = serde_json::to_string(&changes)
        .map_err(|err| super::StoreError::Message(err.to_string()))?;
    conn.execute(
        "INSERT INTO reports (
            id, revision_id, advisory_id, cve_id, published_at, summary_de, facts_json,
            change_fields_json, model_id, model_digest, format_version, evidence_ids_json,
            predecessor_report_id, render_version
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1)",
        params![
            report_id,
            draft.revision_id,
            advisory_id,
            cve_id,
            draft.published_at,
            draft.summary_de,
            facts_json,
            changes_json,
            draft.model_id,
            draft.model_digest,
            draft.format_version,
            evidence_json,
            predecessor_report
        ],
    )?;
    conn.execute(
        "UPDATE revisions SET status = 'published', last_error = NULL WHERE id = ?1",
        params![draft.revision_id],
    )?;
    conn.execute(
        "UPDATE advisories SET latest_revision_id = ?1 WHERE id = ?2",
        params![draft.revision_id, advisory_id],
    )?;
    Ok(report_id)
}

pub fn mark_attempt(conn: &Connection, revision_id: i64, error: &str) -> StoreResult<()> {
    conn.execute(
        "UPDATE revisions SET attempt_count = attempt_count + 1, last_error = ?1 WHERE id = ?2 AND status = 'pending'",
        params![error, revision_id],
    )?;
    Ok(())
}

pub fn record_model_call(
    conn: &Connection,
    revision_id: Option<i64>,
    cve_id: &str,
    calls: i64,
    outcome: &str,
    now: &str,
) -> StoreResult<()> {
    if calls == 0 {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO model_calls (revision_id, cve_id, called_at, calls, outcome) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![revision_id, cve_id, now, calls, outcome],
    )?;
    Ok(())
}

pub fn insert_run(conn: &Connection, started_at: &str) -> StoreResult<i64> {
    Ok(conn.query_row(
        "INSERT INTO runs (started_at, result, counters_json) VALUES (?1, 'running', '{}') RETURNING id",
        params![started_at],
        |row| row.get(0),
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn finish_run(
    conn: &Connection,
    run_id: i64,
    finished_at: &str,
    result: &str,
    window_start: Option<&str>,
    window_end: Option<&str>,
    counters: &Value,
    error_class: Option<&str>,
    detail: Option<&str>,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE runs SET finished_at = ?1, result = ?2, nvd_window_start = ?3, nvd_window_end = ?4,
            counters_json = ?5, error_class = ?6, detail = ?7 WHERE id = ?8",
        params![
            finished_at,
            result,
            window_start,
            window_end,
            counters.to_string(),
            error_class,
            detail,
            run_id
        ],
    )?;
    Ok(())
}

pub fn mark_interrupted(conn: &Connection, now: &str) -> StoreResult<()> {
    conn.execute(
        "UPDATE runs SET result = 'interrupted', finished_at = ?1 WHERE result = 'running'",
        params![now],
    )?;
    Ok(())
}

pub fn save_catalog(
    conn: &Connection,
    observed_at: &str,
    slug: &str,
    provider_name: Option<&str>,
    api_base: Option<&str>,
    deviation: Option<&str>,
    raw_json: &str,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO catalog_observations (observed_at, slug, provider_name, api_base, deviation, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![observed_at, slug, provider_name, api_base, deviation, raw_json],
    )?;
    Ok(())
}

pub fn cache_get(conn: &Connection, url: &str) -> StoreResult<Option<CacheEntry>> {
    Ok(conn
        .query_row(
            "SELECT url, etag, body, content_type, stored_at_ms, fresh_until_ms, status FROM http_cache WHERE url = ?1",
            params![url],
            |row| {
                Ok(CacheEntry {
                    url: row.get(0)?,
                    etag: row.get(1)?,
                    body: row.get(2)?,
                    content_type: row.get(3)?,
                    stored_at_ms: row.get(4)?,
                    fresh_until_ms: row.get(5)?,
                    status: row.get(6)?,
                })
            },
        )
        .optional()?)
}

pub fn cache_put(conn: &Connection, entry: &CacheEntry) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO http_cache (url, etag, body, content_type, stored_at_ms, fresh_until_ms, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(url) DO UPDATE SET
            etag = excluded.etag,
            body = excluded.body,
            content_type = excluded.content_type,
            stored_at_ms = excluded.stored_at_ms,
            fresh_until_ms = excluded.fresh_until_ms,
            status = excluded.status",
        params![
            entry.url,
            entry.etag,
            entry.body,
            entry.content_type,
            entry.stored_at_ms,
            entry.fresh_until_ms,
            entry.status
        ],
    )?;
    Ok(())
}

pub fn extend_cache_freshness(
    conn: &Connection,
    url: &str,
    fresh_until_ms: i64,
    etag: Option<&str>,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE http_cache SET fresh_until_ms = ?1, etag = COALESCE(?2, etag), stored_at_ms = ?1 WHERE url = ?3",
        params![fresh_until_ms, etag, url],
    )?;
    Ok(())
}

pub fn save_cooldown(conn: &Connection, source: &str, until_wall_ms: i64) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO source_cooldowns (source_key, until_wall_ms) VALUES (?1, ?2)
         ON CONFLICT(source_key) DO UPDATE SET until_wall_ms = excluded.until_wall_ms",
        params![source, until_wall_ms],
    )?;
    Ok(())
}

pub fn load_cooldowns(conn: &Connection) -> StoreResult<HashMap<String, i64>> {
    let mut stmt = conn.prepare("SELECT source_key, until_wall_ms FROM source_cooldowns")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut map = HashMap::new();
    for row in rows {
        let (key, value) = row?;
        map.insert(key, value);
    }
    Ok(map)
}

pub fn insert_synthetic_reports(conn: &Connection, count: i64) -> StoreResult<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> StoreResult<()> {
        for index in 0..count {
            let cve = format!("CVE-2099-{index:05}");
            let advisory_id: i64 = conn.query_row(
                "INSERT INTO advisories (source_system, cve_id, assignment_status, assignment_reason)
                 VALUES ('nvd', ?1, 'zugeordnet', 'synthetisch') RETURNING id",
                params![cve],
                |row| row.get(0),
            )?;
            let evidence_id: i64 = conn.query_row(
                "INSERT INTO evidence (source_kind, url, fetched_at, excerpt, content_hash)
                 VALUES ('nvd', ?1, '2026-01-01T00:00:00Z', 'synthetisch', ?2) RETURNING id",
                params![
                    format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"),
                    format!("h{index}")
                ],
                |row| row.get(0),
            )?;
            let facts = format!(
                r#"{{"cve_id":"{cve}","vuln_status":"Analyzed","profile":"postgresql","profile_label":"PostgreSQL","assignment_status":"zugeordnet","assignment_reason":"synthetisch","product_lines":[],"conditions":[],"own_installation":"Offen","withdrawn":false,"contradictions":[],"vendor_name":null,"vendor_url":null,"nvd_detail_url":"https://nvd.nist.gov/vuln/detail/{cve}","references":[],"description_en":"synthetic","vendor_check":"nicht vorhanden"}}"#
            );
            let revision_id: i64 = conn.query_row(
                "INSERT INTO revisions (
                    advisory_id, revision_no, status, facts_json, content_signature, evidence_ids_json, created_at, nvd_hash
                 ) VALUES (?1, 1, 'published', ?2, ?3, ?4, '2026-01-01T00:00:00Z', 'n') RETURNING id",
                params![advisory_id, facts, format!("sig{index}"), format!("[{evidence_id}]")],
                |row| row.get(0),
            )?;
            let second = index % 60;
            let minute = (index / 60) % 60;
            let hour = (index / 3600) % 24;
            let day = 1 + (index / 86400) % 27;
            let published = format!("2026-03-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
            let report_id = format!("{cve}-r1");
            conn.execute(
                "INSERT INTO reports (
                    id, revision_id, advisory_id, cve_id, published_at, summary_de, facts_json,
                    change_fields_json, model_id, model_digest, format_version, evidence_ids_json, render_version
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '[]', 'test', 'digest', 1, ?8, 1)",
                params![
                    report_id,
                    revision_id,
                    advisory_id,
                    cve,
                    published,
                    format!("Kurzfassung {cve}"),
                    facts,
                    format!("[{evidence_id}]")
                ],
            )?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn is_older(incoming: Option<&str>, stored: Option<&str>) -> bool {
    match (parse_time(incoming), parse_time(stored)) {
        (Some(incoming), Some(stored)) => incoming < stored,
        _ => false,
    }
}

fn parse_time(value: Option<&str>) -> Option<DateTime<Utc>> {
    let value = value?;
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| {
            DateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        })
}

pub fn model_call_total(conn: &Connection) -> StoreResult<i64> {
    Ok(conn.query_row(
        "SELECT COALESCE(SUM(calls), 0) FROM model_calls",
        [],
        |row| row.get(0),
    )?)
}
