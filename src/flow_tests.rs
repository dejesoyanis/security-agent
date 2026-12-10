use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use tokio::net::TcpListener;

use crate::agent::{ChatModel, ChatRequest, ChatResponse, Harness, ModelError};
use crate::app::Config;
use crate::sources::SourceError;
use crate::sources::catalog::{CatalogApi, DatasetQuery, FacetQuery};
use crate::sources::gate::{FetchGate, MemoryCooldowns, StartMode, VirtualClock};
use crate::sources::http::{HttpClient, Inbound, Method, Outbound, ScriptedTransport};
use crate::sources::nvd::{CpeMatchQuery, CpeQuery, CveQuery, HistoryQuery, NvdApi, SourceQuery};
use crate::store::{
    Store, cursor, dashboard, evidence_by_ids, insert_run, insert_synthetic_reports, load_report,
    model_call_total, report_count, report_ids,
};
use crate::web::{AppState, render_report_html, router};

struct Lab {
    services: crate::app::Services<ScriptedTransport>,
    vendor_html: Arc<Mutex<String>>,
    nvd_status: Arc<Mutex<String>>,
    nvd_fix: Arc<Mutex<String>>,
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sr-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn inbound(url: &str, status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Inbound {
    Inbound {
        status,
        headers: vec![("content-type".into(), content_type.into())],
        body: body.into(),
        url: url.into(),
        content_type: Some(content_type.into()),
        from_cache: false,
    }
}

fn catalog_list() -> String {
    r#"{"data":[{"slug":"nvd-cve-api","name":"NVD CVE API","provider":{"name":"NIST","type":"government"},"category":"security","summary":"CVE","api":{"base_url":"https://services.nvd.nist.gov/rest/json"}}],"meta":{"total":1,"limit":200,"offset":0,"count":1},"links":{"self":"https://endtime-instruments.org/free-datasets/api/v1/datasets","first":"https://endtime-instruments.org/free-datasets/api/v1/datasets","prev":null,"next":null,"last":"https://endtime-instruments.org/free-datasets/api/v1/datasets"}}"#.into()
}

fn nvd_body(
    id: &str,
    status: &str,
    description: &str,
    cpe: &str,
    start: &str,
    end_excl: &str,
    reference: &str,
) -> String {
    format!(
        r#"{{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{{"cve":{{"id":"{id}","vulnStatus":"{status}","lastModified":"2024-11-14T12:00:00.000","descriptions":[{{"lang":"en","value":"{description}"}}],"configurations":[{{"nodes":[{{"cpeMatch":[{{"vulnerable":true,"criteria":"{cpe}","versionStartIncluding":"{start}","versionEndExcluding":"{end_excl}"}}]}}]}}],"references":[{{"url":"{reference}"}}]}}}}]}}"#
    )
}

fn empty_nvd() -> String {
    r#"{"resultsPerPage":5,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#.into()
}

async fn lab(dir: PathBuf, mode: crate::agent::ScriptMode) -> Lab {
    let vendor_html = Arc::new(Mutex::new(String::new()));
    let nvd_status = Arc::new(Mutex::new("Analyzed".into()));
    let nvd_fix = Arc::new(Mutex::new("16.5".into()));
    let calls = Arc::new(AtomicU32::new(0));
    build_lab(
        dir,
        vendor_html,
        nvd_status,
        nvd_fix,
        Arc::new(crate::agent::ScriptedModel { mode, calls }),
    )
    .await
}

async fn build_lab(
    dir: PathBuf,
    vendor_html: Arc<Mutex<String>>,
    nvd_status: Arc<Mutex<String>>,
    nvd_fix: Arc<Mutex<String>>,
    model: Arc<dyn ChatModel>,
) -> Lab {
    let mut config = Config::parse(Config::default_text()).unwrap();
    config.nvd.results_per_page = 5;
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Arc::new(Store::open(&dir, &config_path).unwrap());
    let policy = config.fetch_policy();
    let clock = VirtualClock::new(0, 1_700_000_000_000);
    let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
    let html = Arc::clone(&vendor_html);
    let status = Arc::clone(&nvd_status);
    let fix = Arc::clone(&nvd_fix);
    let transport = ScriptedTransport::new(move |request: Outbound| {
        if request.method != Method::Get {
            return Ok(inbound(&request.url, 200, "text/plain", Vec::new()));
        }
        if request.url.contains("endtime-instruments.org")
            && request.url.contains("/datasets/nvd-cve-api")
        {
            return Ok(inbound(
                &request.url,
                200,
                "application/json",
                r#"{"data":{"slug":"nvd-cve-api","provider":{"name":"NIST","type":"government"},"api":{"base_url":"https://services.nvd.nist.gov/rest/json"}},"links":{}}"#,
            ));
        }
        if request.url.contains("endtime-instruments.org") && request.url.contains("/datasets") {
            return Ok(inbound(
                &request.url,
                200,
                "application/json",
                catalog_list(),
            ));
        }
        if request.url.contains("/cves/2.0") {
            if request.url.contains("cveId=") {
                let id = request
                    .url
                    .split("cveId=")
                    .nth(1)
                    .unwrap_or("CVE-1")
                    .split('&')
                    .next()
                    .unwrap();
                let id = urlencoding_decode(id);
                return Ok(inbound(
                    &request.url,
                    200,
                    "application/json",
                    case_nvd(&id, &status.lock().unwrap(), &fix.lock().unwrap()),
                ));
            }
            return Ok(inbound(&request.url, 200, "application/json", empty_nvd()));
        }
        let page = html.lock().unwrap().clone();
        if page.is_empty() {
            return Err(SourceError::NotFound(request.url));
        }
        Ok(inbound(&request.url, 200, "text/html", page))
    });
    let http = Arc::new(HttpClient::new(
        transport,
        gate,
        policy,
        Arc::clone(&store),
        clock,
    ));
    let catalog = CatalogApi::new(Arc::clone(&http), &config.catalog.base).unwrap();
    let nvd = NvdApi::new(
        Arc::clone(&http),
        &config.nvd.base,
        config.nvd.results_per_page,
    );
    let harness = Harness::new(model, "lca-coder");
    Lab {
        services: crate::app::Services {
            http,
            catalog,
            nvd,
            store,
            harness,
            config,
        },
        vendor_html,
        nvd_status,
        nvd_fix,
    }
}

fn urlencoding_decode(value: &str) -> String {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("20");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b' '));
            index += 3;
        } else if bytes[index] == b'+' {
            out.push(b' ');
            index += 1;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn case_nvd(id: &str, status: &str, fix: &str) -> String {
    let (description, cpe, start, reference) = if matches!(
        id,
        "CVE-2024-10976" | "CVE-2024-10978" | "CVE-2025-1094" | "CVE-CONFLICT"
    ) {
        (
            "row security in the PostgreSQL server",
            "cpe:2.3:a:postgresql:postgresql:16.0:*:*:*:*:*:*:*",
            "16.0",
            format!("https://www.postgresql.org/support/security/{id}/"),
        )
    } else if matches!(id, "CVE-2025-9164" | "CVE-2025-9074" | "CVE-2024-8695") {
        (
            "Docker Desktop for Windows local service",
            "cpe:2.3:a:docker:docker_desktop:4.0:*:*:*:*:windows:*:*",
            "4.0",
            "https://docs.docker.com/security/".into(),
        )
    } else if id == "CVE-2024-21147" {
        (
            "Eclipse Temurin build of OpenJDK",
            "cpe:2.3:a:oracle:openjdk:17.0.11:*:*:*:*:*:*:*",
            "17.0.11",
            "https://adoptium.net/temurin/cve".into(),
        )
    } else {
        (
            "OpenJDK networking",
            "cpe:2.3:a:oracle:openjdk:21.0.4:*:*:*:*:*:*:*",
            "21.0.4",
            "https://openjdk.org/groups/vulnerability/advisories/2024-10-15.html".into(),
        )
    };
    nvd_body(id, status, description, cpe, start, fix, &reference)
}

fn vendor_page(id: &str, affected: &str, fixed: &str, published: &str) -> String {
    format!(
        r#"<div id="pgContentWrap"><h1>{id}</h1><p>CREATE POLICY row security</p><table><tr><th>Affected Version</th><th>Fixed In</th><th>Fix Published</th></tr><tr><td>{affected}</td><td>{fixed}</td><td>{published}</td></tr></table></div>"#
    )
}

struct SelectiveModel {
    calls: Arc<AtomicU32>,
}

#[async_trait]
impl ChatModel for SelectiveModel {
    async fn digest(&self) -> Result<String, ModelError> {
        Ok("script-digest".into())
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, ModelError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let blob = request
            .messages
            .iter()
            .map(|message| message.content.clone())
            .collect::<Vec<_>>()
            .join("\n");
        if blob.contains("CVE-MODEL-BAD") {
            return Ok(ChatResponse {
                content: "kein json".into(),
                tool_calls: vec![],
            });
        }
        let id = request
            .messages
            .iter()
            .rev()
            .find_map(|message| {
                let part = message.content.split("allowed_evidence_ids").nth(1)?;
                part.split('"')
                    .find(|item| !item.is_empty() && item.chars().all(|ch| ch.is_ascii_digit()))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "1".into());
        Ok(ChatResponse {
            content: format!(
                r#"{{"summary_de":"Kurzfassung auf Deutsch für den belegten Stand dieser Meldung.","cited_evidence_ids":["{id}"]}}"#
            ),
            tool_calls: vec![],
        })
    }
}

#[tokio::test]
async fn unchanged_evidence_keeps_one_report_without_a_second_model_call() {
    let dir = temp_dir("dedup");
    let lab = lab(dir, crate::agent::ScriptMode::Direct).await;
    let html = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/vendor/CVE-2024-10976.html"),
    )
    .unwrap_or_else(|_| vendor_page("CVE-2024-10976", "16", "16.5", "2024-11-14"));
    *lab.vendor_html.lock().unwrap() = html;
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap();
    let first = lab
        .services
        .ingest_cve("CVE-2024-10976", now)
        .await
        .unwrap();
    assert_eq!(first.published, vec!["CVE-2024-10976-r1".to_string()]);
    let calls = lab
        .services
        .store
        .read_with(model_call_total)
        .await
        .unwrap();
    let second = lab
        .services
        .ingest_cve("CVE-2024-10976", now)
        .await
        .unwrap();
    assert!(second.published.is_empty());
    let calls_after = lab
        .services
        .store
        .read_with(model_call_total)
        .await
        .unwrap();
    assert_eq!(calls_after, calls);
    let ids = lab.services.store.read_with(report_ids).await.unwrap();
    assert_eq!(ids, vec!["CVE-2024-10976-r1".to_string()]);
    let report = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10976-r1"))
        .await
        .unwrap()
        .unwrap();
    assert!(report.facts_json.contains("PostgreSQL 16"));
    assert!(report.facts_json.contains("16.5"));
    assert!(
        report
            .facts_json
            .contains("https://www.postgresql.org/support/security/CVE-2024-10976/")
    );
    write_review(&lab, "CVE-2024-10976-r1").await;
}

#[tokio::test]
async fn vendor_fix_withdrawal_and_return_keep_history() {
    let dir = temp_dir("history");
    let lab = lab(dir, crate::agent::ScriptMode::Direct).await;
    *lab.vendor_html.lock().unwrap() = vendor_page("CVE-2024-10978", "16", "16.5", "2024-11-14");
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap();
    lab.services
        .ingest_cve("CVE-2024-10978", now)
        .await
        .unwrap();
    let original = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10978-r1"))
        .await
        .unwrap()
        .unwrap();
    *lab.vendor_html.lock().unwrap() = vendor_page("CVE-2024-10978", "16", "16.6", "2024-11-21");
    *lab.nvd_fix.lock().unwrap() = "16.6".into();
    lab.services
        .ingest_cve("CVE-2024-10978", now)
        .await
        .unwrap();
    *lab.vendor_html.lock().unwrap() = vendor_page("CVE-2024-10978", "16", "16.5", "2024-11-14");
    *lab.nvd_fix.lock().unwrap() = "16.5".into();
    lab.services
        .ingest_cve("CVE-2024-10978", now)
        .await
        .unwrap();
    *lab.nvd_status.lock().unwrap() = "Rejected".into();
    lab.services
        .ingest_cve("CVE-2024-10978", now)
        .await
        .unwrap();
    let ids = lab.services.store.read_with(report_ids).await.unwrap();
    assert_eq!(
        ids,
        vec![
            "CVE-2024-10978-r1".to_string(),
            "CVE-2024-10978-r2".to_string(),
            "CVE-2024-10978-r3".to_string(),
            "CVE-2024-10978-r4".to_string(),
        ]
    );
    let kept = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10978-r1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.facts_json, original.facts_json);
    assert_eq!(kept.summary_de, original.summary_de);
    let corrected = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10978-r2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        corrected.predecessor_report_id.as_deref(),
        Some("CVE-2024-10978-r1")
    );
    assert!(corrected.facts_json.contains("16.6"));
    let returned = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10978-r3"))
        .await
        .unwrap()
        .unwrap();
    assert!(returned.facts_json.contains("16.5"));
    let withdrawn = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-10978-r4"))
        .await
        .unwrap()
        .unwrap();
    assert!(withdrawn.change_fields_json.contains("Zurückgezogen"));
    assert!(withdrawn.facts_json.contains("\"withdrawn\":true"));
}

#[tokio::test]
async fn model_failure_leaves_one_revision_pending() {
    let dir = temp_dir("model");
    let calls = Arc::new(AtomicU32::new(0));
    let lab = build_lab(
        dir,
        Arc::new(Mutex::new(vendor_page("x", "21", "21.0.5", "2024-10-15"))),
        Arc::new(Mutex::new("Analyzed".into())),
        Arc::new(Mutex::new("21.0.5".into())),
        Arc::new(SelectiveModel { calls }),
    )
    .await;
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap();
    let bad = lab.services.ingest_cve("CVE-MODEL-BAD", now).await.unwrap();
    assert!(bad.published.is_empty());
    assert_eq!(bad.result, "partial");
    *lab.vendor_html.lock().unwrap() = vendor_page("CVE-2024-21217", "21", "21.0.5", "2024-10-15");
    let good = lab
        .services
        .ingest_cve("CVE-2024-21217", now)
        .await
        .unwrap();
    assert_eq!(good.published, vec!["CVE-2024-21217-r1".to_string()]);
    let pending = lab
        .services
        .store
        .read_with(crate::store::pending_revisions)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].cve_id, "CVE-MODEL-BAD");
}

#[tokio::test]
async fn catalog_failure_is_partial_and_incomplete_window_does_not_advance() {
    let dir = temp_dir("partial");
    let mut config = Config::parse(Config::default_text()).unwrap();
    config.nvd.results_per_page = 5;
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Arc::new(Store::open(&dir, &config_path).unwrap());
    let policy = config.fetch_policy();
    let clock = VirtualClock::new(0, 1_700_000_000_000);
    let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
    let transport = ScriptedTransport::new(|request: Outbound| {
        if request.url.contains("endtime-instruments.org") {
            return Ok(inbound(
                &request.url,
                500,
                "application/json",
                r#"{"detail":"down"}"#,
            ));
        }
        Ok(inbound(&request.url, 200, "application/json", empty_nvd()))
    });
    let http = Arc::new(HttpClient::new(
        transport,
        gate,
        policy,
        Arc::clone(&store),
        clock,
    ));
    let services = crate::app::Services {
        catalog: CatalogApi::new(Arc::clone(&http), &config.catalog.base).unwrap(),
        nvd: NvdApi::new(
            Arc::clone(&http),
            &config.nvd.base,
            config.nvd.results_per_page,
        ),
        http,
        store: Arc::clone(&store),
        harness: Harness::new(
            Arc::new(crate::agent::ScriptedModel {
                mode: crate::agent::ScriptMode::Direct,
                calls: Arc::new(AtomicU32::new(0)),
            }),
            "lca-coder",
        ),
        config,
    };
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap();
    let outcome = services.run_daily(now).await.unwrap();
    assert_eq!(outcome.result, "partial");
    let marked = store.read_with(cursor).await.unwrap();
    assert!(marked.1.is_some());

    let dir = temp_dir("incomplete");
    let mut config = Config::parse(Config::default_text()).unwrap();
    config.nvd.results_per_page = 5;
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Arc::new(Store::open(&dir, &config_path).unwrap());
    let policy = config.fetch_policy();
    let clock = VirtualClock::new(0, 1_700_000_000_000);
    let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
    let transport = ScriptedTransport::new(|request: Outbound| {
        if request.url.contains("endtime-instruments.org") {
            return Ok(inbound(
                &request.url,
                200,
                "application/json",
                catalog_list(),
            ));
        }
        Ok(inbound(
            &request.url,
            200,
            "application/json",
            r#"{"resultsPerPage":5,"startIndex":0,"totalResults":4,"vulnerabilities":[]}"#,
        ))
    });
    let http = Arc::new(HttpClient::new(
        transport,
        gate,
        policy,
        Arc::clone(&store),
        clock,
    ));
    let services = crate::app::Services {
        catalog: CatalogApi::new(Arc::clone(&http), &config.catalog.base).unwrap(),
        nvd: NvdApi::new(Arc::clone(&http), &config.nvd.base, 5),
        http,
        store: Arc::clone(&store),
        harness: Harness::new(
            Arc::new(crate::agent::ScriptedModel {
                mode: crate::agent::ScriptMode::Direct,
                calls: Arc::new(AtomicU32::new(0)),
            }),
            "lca-coder",
        ),
        config,
    };
    let outcome = services.run_daily(now).await.unwrap();
    assert_eq!(outcome.result, "failed");
    let marked = store.read_with(cursor).await.unwrap();
    assert!(marked.1.is_none());
}

#[tokio::test]
async fn interrupted_run_and_restore() {
    let dir = temp_dir("restore");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Store::open(&dir, &config_path).unwrap();
    store
        .write_with(|conn| insert_run(conn, "2026-12-10T18:00:00Z"))
        .await
        .unwrap();
    drop(store);
    let store = Store::open(&dir, &config_path).unwrap();
    let board = store.read_with(dashboard).await.unwrap();
    assert_eq!(board.run.unwrap().result, "interrupted");
    store
        .write_with(|conn| insert_synthetic_reports(conn, 3))
        .await
        .unwrap();
    let snapshot = dir.join("snap.sqlite");
    store.backup_file(&snapshot).unwrap();
    let into = temp_dir("restore-into");
    let restored = crate::store::restore_into(&snapshot, &config_path, &into).unwrap();
    assert_eq!(restored.integrity, "ok");
    assert_eq!(restored.reports, 3);
    let copy = Store::open(&into, &into.join("config.toml")).unwrap();
    assert_eq!(copy.read_with(report_count).await.unwrap(), 3);
}

#[tokio::test]
async fn historical_cases_and_contradiction_are_archived() {
    let dir = temp_dir("cases");
    let lab = lab(dir, crate::agent::ScriptMode::ToolThenFinal).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap();
    let cases = [
        ("CVE-2024-10976", "16", "16.5", "2024-11-14", "16.5"),
        ("CVE-2024-10978", "16", "16.5", "2024-11-14", "16.5"),
        ("CVE-2025-1094", "17", "17.3", "2025-02-13", "17.3"),
        ("CVE-2025-9164", "4", "4.49.0", "2025-10-23", "4.49.0"),
        ("CVE-2025-9074", "4", "4.44.3", "2025-08-20", "4.44.3"),
        ("CVE-2024-8695", "4", "4.34.2", "2024-09-12", "4.34.2"),
        ("CVE-2024-21217", "21", "21.0.5", "2024-10-15", "21.0.5"),
        ("CVE-2024-21147", "17", "17.0.12", "2024-07-16", "17.0.12"),
        ("CVE-2024-20952", "17", "17.0.10", "2024-01-16", "17.0.10"),
        ("CVE-CONFLICT", "16", "16.5", "2024-11-14", "16.4"),
    ];
    for (id, affected, fixed, published, nvd_fix) in cases {
        *lab.vendor_html.lock().unwrap() = vendor_page(id, affected, fixed, published);
        *lab.nvd_fix.lock().unwrap() = nvd_fix.into();
        *lab.nvd_status.lock().unwrap() = "Analyzed".into();
        let outcome = lab.services.ingest_cve(id, now).await.unwrap();
        assert_eq!(outcome.published.len(), 1, "{id}");
        write_review(&lab, &outcome.published[0]).await;
    }
    let conflict = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-CONFLICT-r1"))
        .await
        .unwrap()
        .unwrap();
    assert!(conflict.facts_json.contains("widersprüchlich"));
    let java = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-21217-r1"))
        .await
        .unwrap()
        .unwrap();
    assert!(java.facts_json.contains("Eclipse Temurin"));
    assert!(java.facts_json.contains("nicht angegeben"));
    let temurin = lab
        .services
        .store
        .read_with(|conn| load_report(conn, "CVE-2024-21147-r1"))
        .await
        .unwrap()
        .unwrap();
    assert!(temurin.facts_json.contains("Eclipse Temurin"));
}

async fn write_review(lab: &Lab, report_id: &str) {
    let id = report_id.to_string();
    let report = lab
        .services
        .store
        .read_with(move |conn| load_report(conn, &id))
        .await
        .unwrap()
        .unwrap();
    let ids: Vec<i64> = serde_json::from_str(&report.evidence_ids_json).unwrap();
    let evidence = lab
        .services
        .store
        .read_with(move |conn| evidence_by_ids(conn, &ids))
        .await
        .unwrap();
    let html = render_report_html(&report, &evidence, &lab.services.config.link_policy());
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("review")
        .join("cases");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{report_id}.html")), html).unwrap();
    let excerpt = evidence
        .iter()
        .map(|item| format!("{}\n{}\n", item.url, item.excerpt))
        .collect::<String>();
    std::fs::write(dir.join(format!("{report_id}.beleg.txt")), excerpt).unwrap();
}

#[tokio::test]
async fn adapter_routes_accept_representative_payloads() {
    let dir = temp_dir("routes");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Arc::new(Store::open(&dir, &config_path).unwrap());
    let config = Config::parse(Config::default_text()).unwrap();
    let policy = config.fetch_policy();
    let clock = VirtualClock::new(0, 1_700_000_000_000);
    let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
    let transport = ScriptedTransport::new(|request: Outbound| {
        let body = route_body(&request.url);
        let content_type = if request.url.ends_with("/llms.txt") {
            "text/plain"
        } else if request.url.ends_with("/schema") {
            "application/schema+json"
        } else {
            "application/json"
        };
        if request.method != Method::Get {
            return Ok(inbound(&request.url, 204, "text/plain", Vec::new()));
        }
        Ok(inbound(&request.url, 200, content_type, body))
    });
    let http = Arc::new(HttpClient::new(transport, gate, policy, store, clock));
    let catalog = CatalogApi::new(Arc::clone(&http), &config.catalog.base).unwrap();
    catalog.index().await.unwrap();
    catalog
        .datasets(&DatasetQuery {
            limit: Some(1),
            ..DatasetQuery::default()
        })
        .await
        .unwrap();
    catalog.dataset("nvd-cve-api").await.unwrap();
    catalog.categories().await.unwrap();
    catalog.category("security").await.unwrap();
    catalog.tags().await.unwrap();
    catalog.facets(&FacetQuery::default()).await.unwrap();
    catalog.schema().await.unwrap();
    catalog.openapi().await.unwrap();
    assert!(catalog.llms_txt().await.unwrap().contains("datasets"));
    catalog.head("/api/v1").await.unwrap();
    catalog.options("/api/v1").await.unwrap();
    let nvd = NvdApi::new(http, &config.nvd.base, 1);
    nvd.cves(&CveQuery::default()).await.unwrap();
    nvd.cve_history(&HistoryQuery::default()).await.unwrap();
    nvd.cpes(&CpeQuery::default()).await.unwrap();
    nvd.cpe_match(&CpeMatchQuery::default()).await.unwrap();
    nvd.sources(&SourceQuery::default()).await.unwrap();
}

fn route_body(url: &str) -> String {
    if url.contains("/cvehistory/") {
        return r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"cveChanges":[{"change":{"cveId":"CVE-2024-10976","eventName":"Initial Analysis","cveChangeId":"1","created":"2024-11-14T00:00:00.000","details":[]}}]}"#.into();
    }
    if url.contains("/cves/") {
        return r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-10976","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"x"}]}}]}"#.into();
    }
    if url.contains("/cpematch/") {
        return r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"matchStrings":[{"matchString":{"matchCriteriaId":"m","criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","status":"Active"}}]}"#.into();
    }
    if url.contains("/cpes/") {
        return r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"products":[{"cpe":{"cpeName":"cpe:2.3:a:postgresql:postgresql:16.5:*:*:*:*:*:*:*","cpeNameId":"id","deprecated":false,"titles":[{"title":"PostgreSQL","lang":"en"}]}}]}"#.into();
    }
    if url.contains("/source/") {
        return r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"sources":[{"name":"NIST","sourceIdentifiers":["nvd@nist.gov"]}]}"#.into();
    }
    if url.contains("/openapi.json") {
        return r#"{"openapi":"3.1.0","info":{"title":"t","version":"1.0.0"},"paths":{}}"#.into();
    }
    if url.ends_with("/schema") {
        return r#"{"$schema":"https://json-schema.org/draft/2020-12/schema"}"#.into();
    }
    if url.ends_with("/llms.txt") {
        return "datasets and categories".into();
    }
    if url.contains("/datasets/") {
        return r#"{"data":{"slug":"nvd-cve-api"},"links":{"self":"https://endtime-instruments.org/free-datasets/api/v1/datasets/nvd-cve-api"}}"#.into();
    }
    if url.contains("/categories/") {
        return r#"{"data":{"id":"security","name":"Security"},"links":{}}"#.into();
    }
    if url.contains("/datasets") || url.contains("/categories") || url.contains("/tags") {
        return r#"{"data":[],"meta":{"total":0,"limit":1,"offset":0,"count":0},"links":{"self":"https://endtime-instruments.org/free-datasets/api/v1/datasets","first":"https://endtime-instruments.org/free-datasets/api/v1/datasets","prev":null,"next":null,"last":"https://endtime-instruments.org/free-datasets/api/v1/datasets"}}"#.into();
    }
    if url.contains("/facets") {
        return r#"{"data":{"category":[]},"links":{}}"#.into();
    }
    r#"{"name":"Endtime","description":"Katalog","version":"1.0.0","counts":{},"links":{}}"#.into()
}

#[tokio::test]
async fn local_pages_stay_under_half_a_second() {
    let dir = temp_dir("perf");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, Config::default_text()).unwrap();
    let store = Arc::new(Store::open(&dir, &config_path).unwrap());
    store
        .write_with(|conn| insert_synthetic_reports(conn, 1000))
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = format!("127.0.0.1:{}", addr.port());
    let state = AppState {
        store: Arc::clone(&store),
        expected_host: host.clone(),
        links: Config::parse(Config::default_text()).unwrap().link_policy(),
    };
    tokio::spawn(async move {
        axum::serve(listener, router(state)).await.unwrap();
    });
    let worker = Arc::clone(&store);
    tokio::spawn(async move {
        loop {
            let _ = worker.read_with(dashboard).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    });
    let client = reqwest::Client::new();
    let list = format!("http://{host}/");
    let detail = format!("http://{host}/reports/CVE-2099-00000-r1");
    for _ in 0..10 {
        client
            .get(&list)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        client
            .get(&detail)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
    }
    let mut lists = Vec::new();
    let mut details = Vec::new();
    for _ in 0..100 {
        let started = Instant::now();
        let response = client.get(&list).send().await.unwrap();
        assert!(response.status().is_success());
        response.text().await.unwrap();
        lists.push(started.elapsed());
        let started = Instant::now();
        let response = client.get(&detail).send().await.unwrap();
        assert!(response.status().is_success());
        response.text().await.unwrap();
        details.push(started.elapsed());
    }
    let missing = client
        .get(format!("http://{host}/reports/fehlt"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
    lists.sort();
    details.sort();
    assert!(
        lists[94] < Duration::from_millis(500),
        "Liste p95 {:?}",
        lists[94]
    );
    assert!(
        details[94] < Duration::from_millis(500),
        "Detail p95 {:?}",
        details[94]
    );
}
