use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::json;

use crate::agent::{Draft, EvidenceBlob, Harness, HarnessInput};
use crate::domain::{Assignment, FactInput, Facts, assign, build_facts, choose_vendor_url};
use crate::hash::sha256_hex;
use crate::sources::SourceError;
use crate::sources::catalog::CatalogApi;
use crate::sources::http::{HttpClient, HttpTransport, ReqOpts};
use crate::sources::nvd::{CveQuery, CveRecord, NvdApi, excerpt_for, to_observation};
use crate::sources::vendor::extract_vendor;
use crate::store::{
    ApplyBatch, BatchItem, EvidenceDraft, PublishDraft, Store, VendorCheckDraft, apply_batch,
    evidence_by_ids, finish_run, insert_run, known_cve_ids, known_vendors, mark_attempt,
    model_call_total, pending_revisions, publish_report, record_model_call, save_catalog,
};
use crate::urlcanon::canonical_url;

use super::config::Config;

pub struct Services<T: HttpTransport> {
    pub http: Arc<HttpClient<T>>,
    pub catalog: CatalogApi<T>,
    pub nvd: NvdApi<T>,
    pub store: Arc<Store>,
    pub harness: Harness,
    pub config: Config,
}

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub result: String,
    pub published: Vec<String>,
    pub detail: String,
    pub model_calls: i64,
}

struct Page {
    status: u16,
    extract_excerpt: Option<String>,
    lines_json: String,
    mentions_row_security: bool,
    excerpt_hash: Option<String>,
    etag: Option<String>,
    error: Option<String>,
    error_class: Option<String>,
}

impl Page {
    fn extract(&self) -> Option<crate::domain::VendorExtract> {
        let excerpt = self.extract_excerpt.clone()?;
        let lines = serde_json::from_str(&self.lines_json).unwrap_or_default();
        Some(crate::domain::VendorExtract {
            excerpt,
            title: String::new(),
            lines,
            mentions_row_security: self.mentions_row_security,
        })
    }
}

enum Prepared {
    Item(Box<BatchItem>, Vec<VendorCheckDraft>),
    Check(VendorCheckDraft),
    Skip,
}

impl<T: HttpTransport> Services<T> {
    pub async fn run_daily(&self, now: DateTime<Utc>) -> anyhow::Result<RunOutcome> {
        let started = stamp(now);
        let started_for_run = started.clone();
        let run_id = self
            .store
            .write_with(move |conn| insert_run(conn, &started_for_run))
            .await?;
        let mut notes = Vec::new();
        let mut catalog_failed = false;
        match self.sync_catalog(&started).await {
            Ok(note) => notes.push(note),
            Err(err) => {
                catalog_failed = true;
                notes.push(format!("Katalog nicht gelesen: {err}"));
                tracing::warn!(
                    run_id,
                    error_class = "catalog",
                    "Katalogabgleich fehlgeschlagen"
                );
            }
        }
        let (cursor_end, _) = self.store.read_with(crate::store::cursor).await?;
        let cursor_dt = cursor_end.as_deref().and_then(parse_time);
        let windows = super::schedule::plan_windows(cursor_dt, now, &self.config.schedule);
        let mut known = self
            .store
            .read_with(known_cve_ids)
            .await?
            .into_iter()
            .collect::<HashSet<_>>();
        let mut seen_vendor = HashSet::new();
        let mut pages = 0u32;
        let mut hits = 0u32;
        let mut revisions = 0u32;
        let mut vendor_errors = 0u32;
        let mut completed: Option<(String, String)> = None;
        let mut window_failed = false;
        for (start, end) in windows {
            match self.nvd.cves_in_window(start, end).await {
                Ok(collected) => {
                    pages += collected.pages;
                    let mut items = Vec::new();
                    let mut checks = Vec::new();
                    for (record, request_url) in
                        collected.items.into_iter().zip(collected.request_urls)
                    {
                        match self
                            .prepare(
                                &record,
                                &request_url,
                                &started,
                                false,
                                &known,
                                &mut seen_vendor,
                            )
                            .await
                        {
                            Prepared::Item(item, item_checks) => {
                                if item.facts.vendor_check == "offen" {
                                    vendor_errors += 1;
                                }
                                hits += 1;
                                checks.extend(item_checks);
                                items.push(*item);
                            }
                            Prepared::Check(check) => {
                                if check.error_class.is_some() {
                                    vendor_errors += 1;
                                }
                                checks.push(check);
                            }
                            Prepared::Skip => {}
                        }
                    }
                    let created = self
                        .commit(
                            items,
                            checks,
                            Some(stamp(start)),
                            Some(stamp(end)),
                            &started,
                        )
                        .await?;
                    revisions += created.len() as u32;
                    for id in created.iter().map(|item| item.cve_id.clone()) {
                        known.insert(id);
                    }
                    completed = Some((stamp(start), stamp(end)));
                    tracing::info!(
                        run_id,
                        source = "nvd",
                        pages,
                        hits,
                        revisions,
                        "Fenster vollständig"
                    );
                }
                Err(err) => {
                    window_failed = true;
                    notes.push(format!("NVD-Fenster unvollständig: {err}"));
                    tracing::warn!(
                        run_id,
                        source = "nvd",
                        error_class = error_class(&err),
                        "Fenster nicht übernommen"
                    );
                    break;
                }
            }
        }
        if !window_failed {
            let extra = self.recheck_vendors(&started, &mut seen_vendor).await?;
            revisions += extra.0;
            vendor_errors += extra.1;
            if !extra.2.is_empty() {
                notes.push(extra.2);
            }
        }
        let (published, model_failed) = self.publish_pending(&started).await?;
        let pending_left = self.store.read_with(pending_revisions).await?.len();
        let result = if window_failed && completed.is_none() && published.is_empty() {
            "failed"
        } else if window_failed
            || catalog_failed
            || model_failed
            || vendor_errors > 0
            || pending_left > 0
        {
            "partial"
        } else {
            "success"
        };
        if result == "success" && published.is_empty() {
            notes.push("Keine Änderung".into());
        }
        let detail = notes.join(" ");
        let counters = json!({
            "pages": pages,
            "hits": hits,
            "revisions": revisions,
            "published": published.len(),
            "vendor_errors": vendor_errors,
        });
        let error_class =
            (result != "success").then_some(if window_failed { "nvd" } else { "partial" });
        self.store
            .write_with({
                let detail = detail.clone();
                let start = completed.as_ref().map(|(start, _)| start.clone());
                let end = completed.as_ref().map(|(_, end)| end.clone());
                let finished = stamp(Utc::now());
                move |conn| {
                    finish_run(
                        conn,
                        run_id,
                        &finished,
                        result,
                        start.as_deref(),
                        end.as_deref(),
                        &counters,
                        error_class,
                        Some(&detail),
                    )
                }
            })
            .await?;
        let model_calls = self.store.read_with(model_call_total).await?;
        tracing::info!(
            run_id,
            result,
            published = published.len(),
            revisions,
            "Lauf beendet"
        );
        Ok(RunOutcome {
            result: result.into(),
            published,
            detail,
            model_calls,
        })
    }

    pub async fn ingest_cve(&self, cve_id: &str, now: DateTime<Utc>) -> anyhow::Result<RunOutcome> {
        let started = stamp(now);
        let _ = self.sync_catalog(&started).await;
        let page = self
            .nvd
            .cves(&CveQuery {
                cve_id: Some(cve_id.to_string()),
                ..CveQuery::default()
            })
            .await?;
        let record = page
            .vulnerabilities
            .into_iter()
            .next()
            .map(|item| item.cve)
            .ok_or_else(|| anyhow::anyhow!("NVD enthält {cve_id} nicht"))?;
        let request_url = format!(
            "{}/cves/2.0?cveId={cve_id}",
            self.config.nvd.base.trim_end_matches('/')
        );
        let request_url = canonical_url(&request_url)
            .map_err(|_| anyhow::anyhow!("NVD-Adresse"))?
            .to_string();
        let known = self
            .store
            .read_with(known_cve_ids)
            .await?
            .into_iter()
            .collect::<HashSet<_>>();
        let mut seen = HashSet::new();
        let mut items = Vec::new();
        let mut checks = Vec::new();
        match self
            .prepare(&record, &request_url, &started, true, &known, &mut seen)
            .await
        {
            Prepared::Item(item, item_checks) => {
                checks.extend(item_checks);
                items.push(*item);
            }
            Prepared::Check(check) => checks.push(check),
            Prepared::Skip => {}
        }
        self.commit(items, checks, None, None, &started).await?;
        let (published, model_failed) = self.publish_pending(&started).await?;
        let model_calls = self.store.read_with(model_call_total).await?;
        Ok(RunOutcome {
            result: if model_failed {
                "partial".into()
            } else {
                "success".into()
            },
            published,
            detail: cve_id.into(),
            model_calls,
        })
    }

    async fn sync_catalog(&self, now: &str) -> Result<String, String> {
        let listed = self
            .catalog
            .security_datasets()
            .await
            .map_err(|err| err.to_string())?;
        let detail = self
            .catalog
            .dataset(&self.config.catalog.slug)
            .await
            .map_err(|err| err.to_string())?;
        let summary = CatalogApi::<T>::summarize_dataset(&detail.data);
        let configured = self.config.nvd.base.trim_end_matches('/');
        let observed = summary
            .api_base
            .as_deref()
            .map(|value| value.trim_end_matches('/').to_string());
        let mut deviation = match &observed {
            Some(base) if base != configured => Some(format!(
                "Katalog nennt {base}. Abgerufen wird die konfigurierte Basis {configured}."
            )),
            None => Some(
                "Katalog nennt keine API-Basis. Abgerufen wird die konfigurierte Basis.".into(),
            ),
            Some(_) => None,
        };
        if !listed
            .iter()
            .any(|item| item.slug == self.config.catalog.slug)
        {
            let note = format!(
                "Datensatz {} fehlt in der Security-Liste",
                self.config.catalog.slug
            );
            deviation = Some(match deviation {
                Some(existing) => format!("{existing} {note}"),
                None => note,
            });
        }
        let raw = json!({
            "slug": summary.slug,
            "provider": summary.provider_name,
            "api_base": summary.api_base,
            "category": summary.category,
        })
        .to_string();
        let slug = summary.slug.clone();
        let provider = summary.provider_name.clone();
        let api_base = summary.api_base.clone();
        let deviation_store = deviation.clone();
        let observed_at = now.to_string();
        self.store
            .write_with(move |conn| {
                save_catalog(
                    conn,
                    &observed_at,
                    &slug,
                    provider.as_deref(),
                    api_base.as_deref(),
                    deviation_store.as_deref(),
                    &raw,
                )
            })
            .await
            .map_err(|err| err.to_string())?;
        Ok(deviation.unwrap_or_else(|| format!("Katalog bestätigt {configured}")))
    }

    async fn prepare(
        &self,
        record: &CveRecord,
        request_url: &str,
        now: &str,
        force: bool,
        known: &HashSet<String>,
        seen_vendor: &mut HashSet<String>,
    ) -> Prepared {
        let observation = to_observation(record);
        let assignment = assign(&observation);
        let is_known = known.contains(&observation.cve_id);
        if matches!(assignment, Assignment::Out) && !is_known && !force {
            return Prepared::Skip;
        }
        let rules = self.config.vendor_rules();
        let chosen = choose_vendor_url(&observation.cve_id, &observation.references, &rules)
            .and_then(|raw| canonical_url(raw).ok())
            .map(|url| url.to_string());
        let mut vendor_failed = false;
        let mut vendor_name = None;
        let mut vendor_extract = None;
        let mut checks = Vec::new();
        if let Some(url) = &chosen {
            seen_vendor.insert(url.clone());
            let page = self.load_vendor(url, &observation.cve_id).await;
            checks.push(check_from(url, now, &page));
            if page.error.is_some() && is_known && !force {
                return Prepared::Check(checks.pop().unwrap());
            }
            if page.error.is_some() {
                vendor_failed = true;
            } else {
                vendor_extract = page.extract();
                vendor_name = rules
                    .iter()
                    .find(|rule| url.contains(&rule.host))
                    .map(|rule| rule.display_name.clone());
            }
        }
        let facts = build_facts(FactInput {
            observation: &observation,
            assignment: &assignment,
            vendor: vendor_extract.as_ref(),
            vendor_name,
            vendor_url: chosen.clone(),
            vendor_failed,
        });
        let nvd_excerpt = excerpt_for(record);
        let nvd_hash = sha256_hex(nvd_excerpt.as_bytes());
        let mut evidence = vec![EvidenceDraft {
            source_kind: "nvd".into(),
            url: request_url.to_string(),
            fetched_at: now.to_string(),
            excerpt: nvd_excerpt,
            content_hash: nvd_hash.clone(),
            http_status: Some(200),
            etag: None,
        }];
        let vendor_hash = vendor_extract.as_ref().map(|extract| {
            let hash = sha256_hex(extract.excerpt.as_bytes());
            evidence.push(EvidenceDraft {
                source_kind: "vendor".into(),
                url: chosen.clone().unwrap_or_default(),
                fetched_at: now.to_string(),
                excerpt: extract.excerpt.clone(),
                content_hash: hash.clone(),
                http_status: Some(200),
                etag: None,
            });
            hash
        });
        let item = BatchItem {
            cve_id: observation.cve_id,
            profile: assignment
                .profile()
                .map(|profile| profile.as_str().to_string()),
            assignment_status: assignment.status_label().to_string(),
            assignment_reason: assignment.reason().to_string(),
            nvd_last_modified: record.last_modified.clone(),
            vendor_url: chosen,
            facts,
            nvd_hash,
            vendor_hash,
            evidence,
        };
        Prepared::Item(Box::new(item), checks)
    }

    async fn recheck_vendors(
        &self,
        now: &str,
        seen: &mut HashSet<String>,
    ) -> anyhow::Result<(u32, u32, String)> {
        let known = self.store.read_with(known_vendors).await?;
        let mut revisions = 0u32;
        let mut errors = 0u32;
        let mut note = String::new();
        for vendor in known {
            let url = canonical_url(&vendor.vendor_url)
                .map(|url| url.to_string())
                .unwrap_or(vendor.vendor_url.clone());
            if seen.contains(&url) {
                continue;
            }
            seen.insert(url.clone());
            let page = self.load_vendor(&url, &vendor.cve_id).await;
            if page.error.is_some() {
                errors += 1;
                let check = check_from(&url, now, &page);
                self.commit(Vec::new(), vec![check], None, None, now)
                    .await?;
                continue;
            }
            if page.excerpt_hash.as_deref() == vendor.vendor_hash.as_deref()
                && vendor.vendor_hash.is_some()
            {
                let check = check_from(&url, now, &page);
                self.commit(Vec::new(), vec![check], None, None, now)
                    .await?;
                continue;
            }
            let page_nvd = self
                .nvd
                .cves(&CveQuery {
                    cve_id: Some(vendor.cve_id.clone()),
                    ..CveQuery::default()
                })
                .await;
            let Ok(page_nvd) = page_nvd else {
                errors += 1;
                note = format!("Herstellerseite {url} geändert, NVD-Nachzug fehlgeschlagen");
                continue;
            };
            let Some(record) = page_nvd
                .vulnerabilities
                .into_iter()
                .next()
                .map(|item| item.cve)
            else {
                continue;
            };
            let request_url = canonical_url(&format!(
                "{}/cves/2.0?cveId={}",
                self.config.nvd.base.trim_end_matches('/'),
                vendor.cve_id
            ))
            .map(|url| url.to_string())
            .unwrap_or_default();
            let ids = self
                .store
                .read_with(known_cve_ids)
                .await?
                .into_iter()
                .collect::<HashSet<_>>();
            if let Prepared::Item(item, item_checks) = self
                .prepare(&record, &request_url, now, true, &ids, seen)
                .await
            {
                let created = self
                    .commit(vec![*item], item_checks, None, None, now)
                    .await?;
                revisions += created.len() as u32;
            }
        }
        Ok((revisions, errors, note))
    }

    async fn load_vendor(&self, url: &str, cve_id: &str) -> Page {
        match self.http.get(url, ReqOpts::html()).await {
            Ok(response) if response.status < 400 => {
                let text = response.text().unwrap_or_default();
                let extract = extract_vendor(&text, cve_id);
                let hash = sha256_hex(extract.excerpt.as_bytes());
                let lines = serde_json::to_string(&extract.lines).unwrap_or_else(|_| "[]".into());
                Page {
                    status: response.status,
                    extract_excerpt: Some(extract.excerpt),
                    lines_json: lines,
                    mentions_row_security: extract.mentions_row_security,
                    excerpt_hash: Some(hash),
                    etag: response.header("etag").map(str::to_string),
                    error: None,
                    error_class: None,
                }
            }
            Ok(response) => Page {
                status: response.status,
                extract_excerpt: None,
                lines_json: "[]".into(),
                mentions_row_security: false,
                excerpt_hash: None,
                etag: response.header("etag").map(str::to_string),
                error: Some(format!("HTTP {}", response.status)),
                error_class: Some(
                    if response.status == 404 {
                        "not_found"
                    } else {
                        "http"
                    }
                    .into(),
                ),
            },
            Err(err) => Page {
                status: 0,
                extract_excerpt: None,
                lines_json: "[]".into(),
                mentions_row_security: false,
                excerpt_hash: None,
                etag: None,
                error: Some(err.to_string()),
                error_class: Some(error_class(&err).into()),
            },
        }
    }

    async fn commit(
        &self,
        items: Vec<BatchItem>,
        vendor_checks: Vec<VendorCheckDraft>,
        cursor_start: Option<String>,
        cursor_end: Option<String>,
        now: &str,
    ) -> anyhow::Result<Vec<crate::store::CreatedRevision>> {
        let now = now.to_string();
        self.store
            .write_with(move |conn| {
                apply_batch(
                    conn,
                    &ApplyBatch {
                        items,
                        cursor_start,
                        cursor_end,
                        vendor_checks,
                        now,
                    },
                )
            })
            .await
            .map_err(Into::into)
    }

    async fn publish_pending(&self, now: &str) -> anyhow::Result<(Vec<String>, bool)> {
        let pending = self.store.read_with(pending_revisions).await?;
        let mut published = Vec::new();
        let mut failed = false;
        for revision in pending {
            let facts: Facts = serde_json::from_str(&revision.facts_json)
                .unwrap_or_else(|_| empty_facts(&revision.cve_id));
            let ids: Vec<i64> =
                serde_json::from_str(&revision.evidence_ids_json).unwrap_or_default();
            let evidence = self
                .store
                .read_with(move |conn| evidence_by_ids(conn, &ids))
                .await?;
            let blobs = evidence
                .iter()
                .map(|item| EvidenceBlob {
                    id: item.id,
                    url: item.url.clone(),
                    fetched_at: item.fetched_at.clone(),
                    text: item.excerpt.clone(),
                })
                .collect();
            let (calls, draft) = self
                .harness
                .summarize(&HarnessInput {
                    cve_id: revision.cve_id.clone(),
                    facts,
                    evidence: blobs,
                })
                .await;
            let outcome = if draft.is_ok() { "ok" } else { "invalid" };
            let cve_id = revision.cve_id.clone();
            let revision_id = revision.id;
            let called_at = now.to_string();
            self.store
                .write_with(move |conn| {
                    record_model_call(
                        conn,
                        Some(revision_id),
                        &cve_id,
                        i64::from(calls),
                        outcome,
                        &called_at,
                    )
                })
                .await?;
            match draft {
                Ok(draft) => {
                    let id = self.store_publish(revision.id, now, draft).await?;
                    published.push(id);
                }
                Err(err) => {
                    failed = true;
                    let message = err.to_string();
                    self.store
                        .write_with(move |conn| mark_attempt(conn, revision_id, &message))
                        .await?;
                    tracing::warn!(cve = %revision.cve_id, error_class = "model", "Revision bleibt ausstehend");
                }
            }
        }
        Ok((published, failed))
    }

    async fn store_publish(
        &self,
        revision_id: i64,
        now: &str,
        draft: Draft,
    ) -> anyhow::Result<String> {
        let published_at = now.to_string();
        self.store
            .write_with(move |conn| {
                publish_report(
                    conn,
                    &PublishDraft {
                        revision_id,
                        published_at,
                        summary_de: draft.summary_de,
                        model_id: draft.model_id,
                        model_digest: draft.model_digest,
                        format_version: draft.format_version,
                    },
                )
            })
            .await
            .map_err(Into::into)
    }
}

fn check_from(url: &str, now: &str, page: &Page) -> VendorCheckDraft {
    VendorCheckDraft {
        url: url.to_string(),
        checked_at: now.to_string(),
        http_status: (page.status > 0).then_some(i64::from(page.status)),
        error_class: page.error_class.clone(),
        etag: page.etag.clone(),
    }
}

fn empty_facts(cve_id: &str) -> Facts {
    serde_json::from_value(json!({
        "cve_id": cve_id,
        "vuln_status": "",
        "profile": "offen",
        "profile_label": "Zuordnung offen",
        "assignment_status": "offen",
        "assignment_reason": "",
        "product_lines": [],
        "conditions": [],
        "own_installation": "Offen",
        "withdrawn": false,
        "contradictions": [],
        "vendor_name": null,
        "vendor_url": null,
        "nvd_detail_url": "",
        "references": [],
        "description_en": "",
        "vendor_check": "offen"
    }))
    .unwrap_or_else(|_| panic!("Faktenrahmen"))
}

fn stamp(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn error_class(err: &SourceError) -> &'static str {
    match err {
        SourceError::Denied(_) => "denied",
        SourceError::Timeout => "timeout",
        SourceError::Incomplete => "incomplete",
        SourceError::NotFound(_) => "not_found",
        SourceError::Http { status, .. } if *status == 429 => "rate_limit",
        SourceError::Http { .. } | SourceError::Transport { .. } => "transport",
        SourceError::BadLink(_) => "bad_link",
        _ => "source",
    }
}
