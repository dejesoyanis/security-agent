use std::time::Duration;

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::Deserialize;
use serde_json::Value;

use crate::domain::{CpeHit, Observation};
use crate::urlcanon::canonical_url;

use super::error::SourceError;
use super::http::{HttpClient, HttpTransport, ReqOpts, interpret_status};

#[derive(Debug, Clone, Default)]
pub struct CveQuery {
    pub cpe_name: Option<String>,
    pub cve_id: Option<String>,
    pub cvss_v2_metrics: Option<String>,
    pub cvss_v3_metrics: Option<String>,
    pub cvss_v4_metrics: Option<String>,
    pub cwe_id: Option<String>,
    pub has_cert_alerts: Option<bool>,
    pub has_cert_notes: Option<bool>,
    pub has_kev: Option<bool>,
    pub has_oval: Option<bool>,
    pub is_vulnerable: Option<bool>,
    pub keyword_exact_match: Option<bool>,
    pub keyword_search: Option<String>,
    pub last_mod_start: Option<DateTime<Utc>>,
    pub last_mod_end: Option<DateTime<Utc>>,
    pub no_rejected: Option<bool>,
    pub pub_start: Option<DateTime<Utc>>,
    pub pub_end: Option<DateTime<Utc>>,
    pub results_per_page: Option<u32>,
    pub start_index: Option<u32>,
    pub source_identifier: Option<String>,
    pub version_start: Option<String>,
    pub version_start_type: Option<String>,
    pub version_end: Option<String>,
    pub version_end_type: Option<String>,
    pub virtual_match_string: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HistoryQuery {
    pub cve_id: Option<String>,
    pub cve_ids: Vec<String>,
    pub change_start: Option<DateTime<Utc>>,
    pub change_end: Option<DateTime<Utc>>,
    pub event_name: Option<String>,
    pub results_per_page: Option<u32>,
    pub start_index: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct CpeQuery {
    pub cpe_name_id: Option<String>,
    pub cpe_match_string: Option<String>,
    pub keyword_exact_match: Option<bool>,
    pub keyword_search: Option<String>,
    pub last_mod_start: Option<DateTime<Utc>>,
    pub last_mod_end: Option<DateTime<Utc>>,
    pub match_criteria_id: Option<String>,
    pub results_per_page: Option<u32>,
    pub start_index: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct CpeMatchQuery {
    pub cve_id: Option<String>,
    pub cve_ids: Vec<String>,
    pub match_criteria_id: Option<String>,
    pub match_string_search: Option<String>,
    pub last_mod_start: Option<DateTime<Utc>>,
    pub last_mod_end: Option<DateTime<Utc>>,
    pub results_per_page: Option<u32>,
    pub start_index: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct SourceQuery {
    pub source_identifier: Option<String>,
    pub last_mod_start: Option<DateTime<Utc>>,
    pub last_mod_end: Option<DateTime<Utc>>,
    pub results_per_page: Option<u32>,
    pub start_index: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CvePage {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub vulnerabilities: Vec<CveItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CveItem {
    pub cve: CveRecord,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CveRecord {
    pub id: String,
    #[serde(default, rename = "sourceIdentifier")]
    pub source_identifier: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default, rename = "lastModified")]
    pub last_modified: Option<String>,
    #[serde(default, rename = "vulnStatus")]
    pub vuln_status: Option<String>,
    #[serde(default)]
    pub descriptions: Vec<LangText>,
    #[serde(default)]
    pub metrics: Value,
    #[serde(default)]
    pub configurations: Vec<NvdConfig>,
    #[serde(default)]
    pub references: Vec<NvdReference>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LangText {
    pub lang: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdConfig {
    #[serde(default)]
    pub nodes: Vec<NvdNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdNode {
    #[serde(default, rename = "cpeMatch")]
    pub cpe_match: Vec<NvdCpeMatch>,
    #[serde(default)]
    pub children: Vec<NvdNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdCpeMatch {
    #[serde(default)]
    pub vulnerable: bool,
    pub criteria: String,
    #[serde(default, rename = "versionStartIncluding")]
    pub version_start_including: Option<String>,
    #[serde(default, rename = "versionStartExcluding")]
    pub version_start_excluding: Option<String>,
    #[serde(default, rename = "versionEndIncluding")]
    pub version_end_including: Option<String>,
    #[serde(default, rename = "versionEndExcluding")]
    pub version_end_excluding: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdReference {
    pub url: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HistoryPage {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(default, rename = "cveChanges")]
    pub cve_changes: Vec<HistoryItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HistoryItem {
    pub change: HistoryChange,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HistoryChange {
    #[serde(rename = "cveId")]
    pub cve_id: String,
    #[serde(rename = "eventName")]
    pub event_name: String,
    #[serde(default, rename = "cveChangeId")]
    pub cve_change_id: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub details: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CpePage {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(default)]
    pub products: Vec<CpeProduct>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CpeProduct {
    pub cpe: CpeRecord,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CpeRecord {
    #[serde(rename = "cpeName")]
    pub cpe_name: String,
    #[serde(default, rename = "cpeNameId")]
    pub cpe_name_id: Option<String>,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default, rename = "lastModified")]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub titles: Vec<CpeTitle>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CpeTitle {
    pub title: String,
    pub lang: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CpeMatchPage {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(default, rename = "matchStrings")]
    pub match_strings: Vec<MatchStringItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MatchStringItem {
    #[serde(rename = "matchString")]
    pub match_string: MatchString,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MatchString {
    #[serde(rename = "matchCriteriaId")]
    pub match_criteria_id: String,
    pub criteria: String,
    #[serde(default, rename = "lastModified")]
    pub last_modified: Option<String>,
    #[serde(default, rename = "cpeLastModified")]
    pub cpe_last_modified: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub matches: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SourcePage {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(default)]
    pub sources: Vec<NvdSource>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdSource {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "contactEmail")]
    pub contact_email: Option<String>,
    #[serde(default, rename = "sourceIdentifiers")]
    pub source_identifiers: Vec<String>,
    #[serde(default, rename = "lastModified")]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CollectedCves {
    pub items: Vec<CveRecord>,
    pub request_urls: Vec<String>,
    pub pages: u32,
    pub total: u64,
}

pub struct NvdApi<T: HttpTransport> {
    http: std::sync::Arc<HttpClient<T>>,
    base: String,
    page_size: u32,
}

impl<T: HttpTransport> NvdApi<T> {
    pub fn new(http: std::sync::Arc<HttpClient<T>>, base: &str, page_size: u32) -> Self {
        Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            page_size: page_size.clamp(1, 2000),
        }
    }

    pub async fn cves(&self, query: &CveQuery) -> Result<CvePage, SourceError> {
        let body = self.get("/cves/2.0", &cve_pairs(query)).await?;
        let page: CvePage = body.json()?;
        check_page(
            query.start_index.unwrap_or(0),
            query.results_per_page.unwrap_or(self.page_size),
            page.start_index,
            page.results_per_page,
            page.total_results,
            page.vulnerabilities.len() as u64,
        )?;
        Ok(page)
    }

    pub async fn cve_history(&self, query: &HistoryQuery) -> Result<HistoryPage, SourceError> {
        let body = self.get("/cvehistory/2.0", &history_pairs(query)).await?;
        let page: HistoryPage = body.json()?;
        check_page(
            query.start_index.unwrap_or(0),
            query.results_per_page.unwrap_or(self.page_size),
            page.start_index,
            page.results_per_page,
            page.total_results,
            page.cve_changes.len() as u64,
        )?;
        Ok(page)
    }

    pub async fn cpes(&self, query: &CpeQuery) -> Result<CpePage, SourceError> {
        let body = self.get("/cpes/2.0", &cpe_pairs(query)).await?;
        let page: CpePage = body.json()?;
        check_page(
            query.start_index.unwrap_or(0),
            query.results_per_page.unwrap_or(self.page_size),
            page.start_index,
            page.results_per_page,
            page.total_results,
            page.products.len() as u64,
        )?;
        Ok(page)
    }

    pub async fn cpe_match(&self, query: &CpeMatchQuery) -> Result<CpeMatchPage, SourceError> {
        let body = self.get("/cpematch/2.0", &match_pairs(query)).await?;
        let page: CpeMatchPage = body.json()?;
        check_page(
            query.start_index.unwrap_or(0),
            query.results_per_page.unwrap_or(self.page_size),
            page.start_index,
            page.results_per_page,
            page.total_results,
            page.match_strings.len() as u64,
        )?;
        Ok(page)
    }

    pub async fn sources(&self, query: &SourceQuery) -> Result<SourcePage, SourceError> {
        let body = self.get("/source/2.0", &source_pairs(query)).await?;
        let page: SourcePage = body.json()?;
        check_page(
            query.start_index.unwrap_or(0),
            query.results_per_page.unwrap_or(self.page_size),
            page.start_index,
            page.results_per_page,
            page.total_results,
            page.sources.len() as u64,
        )?;
        Ok(page)
    }

    pub async fn cves_in_window(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<CollectedCves, SourceError> {
        let mut query = CveQuery {
            last_mod_start: Some(start),
            last_mod_end: Some(end),
            results_per_page: Some(self.page_size),
            start_index: Some(0),
            ..CveQuery::default()
        };
        let mut items = Vec::new();
        let mut request_urls = Vec::new();
        let mut pages = 0;
        let mut total = None;
        loop {
            let request_url = self.endpoint("/cves/2.0", &cve_pairs(&query))?;
            let page = self.cves(&query).await?;
            pages += 1;
            match total {
                None => total = Some(page.total_results),
                Some(seen) if seen != page.total_results => return Err(SourceError::Incomplete),
                _ => {}
            }
            let count = page.vulnerabilities.len() as u64;
            request_urls.extend(std::iter::repeat_n(request_url, count as usize));
            items.extend(page.vulnerabilities.into_iter().map(|item| item.cve));
            if items.len() as u64 >= page.total_results {
                break;
            }
            query.start_index = Some(query.start_index.unwrap_or(0).saturating_add(count as u32));
            if pages > 100 {
                return Err(SourceError::Incomplete);
            }
        }
        if items.len() as u64 != total.unwrap_or(0) {
            return Err(SourceError::Incomplete);
        }
        Ok(CollectedCves {
            total: total.unwrap_or(0),
            pages,
            items,
            request_urls,
        })
    }

    fn endpoint(&self, path: &str, query: &[(String, String)]) -> Result<String, SourceError> {
        let mut url = format!("{}{path}", self.base);
        if !query.is_empty() {
            let parts = query
                .iter()
                .map(|(key, value)| {
                    format!("{}={}", urlencoding_encode(key), urlencoding_encode(value))
                })
                .collect::<Vec<_>>()
                .join("&");
            url.push('?');
            url.push_str(&parts);
        }
        let canonical = canonical_url(&url).map_err(|_| SourceError::Denied(url.clone()))?;
        if canonical.host_str() != url_host(&self.base)
            || !canonical.path().starts_with("/rest/json/")
        {
            return Err(SourceError::BadLink(canonical.to_string()));
        }
        Ok(canonical.to_string())
    }

    async fn get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<super::http::Inbound, SourceError> {
        let canonical = self.endpoint(path, query)?;
        let response = self
            .http
            .get(
                &canonical,
                ReqOpts::json(32 * 1024 * 1024, Duration::from_secs(30)),
            )
            .await?;
        interpret_status(response)
    }
}

pub fn nvd_timestamp(dt: DateTime<Utc>) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

pub fn excerpt_for(cve: &CveRecord) -> String {
    let mut lines = vec![
        format!("id: {}", cve.id),
        format!("status: {}", cve.vuln_status.as_deref().unwrap_or("")),
        format!("description: {}", english_description(cve)),
    ];
    let mut cpes = cve_cpes(cve)
        .into_iter()
        .map(|cpe| {
            format!(
                "cpe: {}:{}:{} start={} end_excl={} end_incl={}",
                cpe.vendor,
                cpe.product,
                cpe.version,
                cpe.version_start_including.unwrap_or_default(),
                cpe.version_end_excluding.unwrap_or_default(),
                cpe.version_end_including.unwrap_or_default()
            )
        })
        .collect::<Vec<_>>();
    cpes.sort();
    lines.extend(cpes);
    let mut refs = cve
        .references
        .iter()
        .map(|item| item.url.clone())
        .collect::<Vec<_>>();
    refs.sort();
    for reference in refs {
        lines.push(format!("ref: {reference}"));
    }
    lines.join("\n")
}

pub fn to_observation(cve: &CveRecord) -> Observation {
    Observation {
        cve_id: cve.id.clone(),
        vuln_status: cve.vuln_status.clone().unwrap_or_default(),
        description: english_description(cve),
        cpes: cve_cpes(cve),
        references: cve.references.iter().map(|item| item.url.clone()).collect(),
    }
}

fn english_description(cve: &CveRecord) -> String {
    cve.descriptions
        .iter()
        .find(|item| item.lang.eq_ignore_ascii_case("en"))
        .or_else(|| cve.descriptions.first())
        .map(|item| item.value.trim().to_string())
        .unwrap_or_default()
}

fn cve_cpes(cve: &CveRecord) -> Vec<CpeHit> {
    let mut hits = Vec::new();
    for config in &cve.configurations {
        for node in &config.nodes {
            collect_cpes(node, &mut hits);
        }
    }
    hits
}

fn collect_cpes(node: &NvdNode, hits: &mut Vec<CpeHit>) {
    for cpe in &node.cpe_match {
        if let Some((vendor, product, version)) = crate::domain::parse_cpe(&cpe.criteria) {
            hits.push(CpeHit {
                vendor,
                product,
                version,
                vulnerable: cpe.vulnerable,
                version_start_including: cpe.version_start_including.clone(),
                version_start_excluding: cpe.version_start_excluding.clone(),
                version_end_including: cpe.version_end_including.clone(),
                version_end_excluding: cpe.version_end_excluding.clone(),
            });
        }
    }
    for child in &node.children {
        collect_cpes(child, hits);
    }
}

pub fn check_page(
    requested_start: u32,
    requested_size: u32,
    start_index: u64,
    results_per_page: u64,
    total: u64,
    count: u64,
) -> Result<(), SourceError> {
    if start_index != u64::from(requested_start) || start_index > total {
        return Err(SourceError::Incomplete);
    }
    let expected = (total - start_index).min(u64::from(requested_size));
    if count != expected {
        return Err(SourceError::Incomplete);
    }
    if results_per_page != count && results_per_page != u64::from(requested_size) {
        return Err(SourceError::Incomplete);
    }
    Ok(())
}

fn cve_pairs(query: &CveQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    push_opt(&mut pairs, "cpeName", query.cpe_name.as_deref());
    push_opt(&mut pairs, "cveId", query.cve_id.as_deref());
    push_opt(
        &mut pairs,
        "cvssV2Metrics",
        query.cvss_v2_metrics.as_deref(),
    );
    push_opt(
        &mut pairs,
        "cvssV3Metrics",
        query.cvss_v3_metrics.as_deref(),
    );
    push_opt(
        &mut pairs,
        "cvssV4Metrics",
        query.cvss_v4_metrics.as_deref(),
    );
    push_opt(&mut pairs, "cweId", query.cwe_id.as_deref());
    push_bool(&mut pairs, "hasCertAlerts", query.has_cert_alerts);
    push_bool(&mut pairs, "hasCertNotes", query.has_cert_notes);
    push_bool(&mut pairs, "hasKev", query.has_kev);
    push_bool(&mut pairs, "hasOval", query.has_oval);
    push_bool(&mut pairs, "isVulnerable", query.is_vulnerable);
    push_bool(&mut pairs, "keywordExactMatch", query.keyword_exact_match);
    push_opt(&mut pairs, "keywordSearch", query.keyword_search.as_deref());
    push_time(&mut pairs, "lastModStartDate", query.last_mod_start);
    push_time(&mut pairs, "lastModEndDate", query.last_mod_end);
    push_bool(&mut pairs, "noRejected", query.no_rejected);
    push_time(&mut pairs, "pubStartDate", query.pub_start);
    push_time(&mut pairs, "pubEndDate", query.pub_end);
    push_u32(&mut pairs, "resultsPerPage", query.results_per_page);
    push_u32(&mut pairs, "startIndex", query.start_index);
    push_opt(
        &mut pairs,
        "sourceIdentifier",
        query.source_identifier.as_deref(),
    );
    push_opt(&mut pairs, "versionStart", query.version_start.as_deref());
    push_opt(
        &mut pairs,
        "versionStartType",
        query.version_start_type.as_deref(),
    );
    push_opt(&mut pairs, "versionEnd", query.version_end.as_deref());
    push_opt(
        &mut pairs,
        "versionEndType",
        query.version_end_type.as_deref(),
    );
    push_opt(
        &mut pairs,
        "virtualMatchString",
        query.virtual_match_string.as_deref(),
    );
    pairs
}

fn history_pairs(query: &HistoryQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    push_opt(&mut pairs, "cveId", query.cve_id.as_deref());
    if !query.cve_ids.is_empty() {
        pairs.push(("cveIds".into(), query.cve_ids.join(",")));
    }
    push_time(&mut pairs, "changeStartDate", query.change_start);
    push_time(&mut pairs, "changeEndDate", query.change_end);
    push_opt(&mut pairs, "eventName", query.event_name.as_deref());
    push_u32(&mut pairs, "resultsPerPage", query.results_per_page);
    push_u32(&mut pairs, "startIndex", query.start_index);
    pairs
}

fn cpe_pairs(query: &CpeQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    push_opt(&mut pairs, "cpeNameId", query.cpe_name_id.as_deref());
    push_opt(
        &mut pairs,
        "cpeMatchString",
        query.cpe_match_string.as_deref(),
    );
    push_bool(&mut pairs, "keywordExactMatch", query.keyword_exact_match);
    push_opt(&mut pairs, "keywordSearch", query.keyword_search.as_deref());
    push_time(&mut pairs, "lastModStartDate", query.last_mod_start);
    push_time(&mut pairs, "lastModEndDate", query.last_mod_end);
    push_opt(
        &mut pairs,
        "matchCriteriaId",
        query.match_criteria_id.as_deref(),
    );
    push_u32(&mut pairs, "resultsPerPage", query.results_per_page);
    push_u32(&mut pairs, "startIndex", query.start_index);
    pairs
}

fn match_pairs(query: &CpeMatchQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    push_opt(&mut pairs, "cveId", query.cve_id.as_deref());
    if !query.cve_ids.is_empty() {
        pairs.push(("cveIds".into(), query.cve_ids.join(",")));
    }
    push_opt(
        &mut pairs,
        "matchCriteriaId",
        query.match_criteria_id.as_deref(),
    );
    push_opt(
        &mut pairs,
        "matchStringSearch",
        query.match_string_search.as_deref(),
    );
    push_time(&mut pairs, "lastModStartDate", query.last_mod_start);
    push_time(&mut pairs, "lastModEndDate", query.last_mod_end);
    push_u32(&mut pairs, "resultsPerPage", query.results_per_page);
    push_u32(&mut pairs, "startIndex", query.start_index);
    pairs
}

fn source_pairs(query: &SourceQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    push_opt(
        &mut pairs,
        "sourceIdentifier",
        query.source_identifier.as_deref(),
    );
    push_time(&mut pairs, "lastModStartDate", query.last_mod_start);
    push_time(&mut pairs, "lastModEndDate", query.last_mod_end);
    push_u32(&mut pairs, "resultsPerPage", query.results_per_page);
    push_u32(&mut pairs, "startIndex", query.start_index);
    pairs
}

fn push_opt(pairs: &mut Vec<(String, String)>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        pairs.push((key.into(), value.into()));
    }
}

fn push_bool(pairs: &mut Vec<(String, String)>, key: &str, value: Option<bool>) {
    if let Some(value) = value {
        pairs.push((key.into(), value.to_string()));
    }
}

fn push_u32(pairs: &mut Vec<(String, String)>, key: &str, value: Option<u32>) {
    if let Some(value) = value {
        pairs.push((key.into(), value.to_string()));
    }
}

fn push_time(pairs: &mut Vec<(String, String)>, key: &str, value: Option<DateTime<Utc>>) {
    if let Some(value) = value {
        pairs.push((key.into(), nvd_timestamp(value)));
    }
}

fn urlencoding_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn url_host(base: &str) -> Option<&str> {
    base.trim_start_matches("https://").split('/').next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representative_cve_page_parses() {
        let raw = r#"{
            "resultsPerPage": 1,
            "startIndex": 0,
            "totalResults": 1,
            "format": "NVD_CVE",
            "version": "2.0",
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-10976",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "PostgreSQL row security"}],
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": true,
                                "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "16.0",
                                "versionEndExcluding": "16.5"
                            }]
                        }]
                    }],
                    "references": [{"url": "https://www.postgresql.org/support/security/CVE-2024-10976/"}]
                }
            }]
        }"#;
        let page: CvePage = serde_json::from_str(raw).unwrap();
        check_page(
            0,
            1,
            page.start_index,
            page.results_per_page,
            page.total_results,
            1,
        )
        .unwrap();
        let obs = to_observation(&page.vulnerabilities[0].cve);
        assert_eq!(obs.cpes[0].vendor, "postgresql");
        assert_eq!(obs.cpes[0].version_end_excluding.as_deref(), Some("16.5"));
        assert!(excerpt_for(&page.vulnerabilities[0].cve).contains("16.5"));
    }

    #[test]
    fn other_resources_parse() {
        let history: HistoryPage = serde_json::from_str(r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"cveChanges":[{"change":{"cveId":"CVE-2024-10976","eventName":"Initial Analysis","cveChangeId":"1","created":"2024-11-14T00:00:00.000","details":[]}}]}"#).unwrap();
        assert_eq!(history.cve_changes[0].change.event_name, "Initial Analysis");
        let cpe: CpePage = serde_json::from_str(r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"products":[{"cpe":{"cpeName":"cpe:2.3:a:postgresql:postgresql:16.5:*:*:*:*:*:*:*","cpeNameId":"id","deprecated":false,"lastModified":"2024-11-14T00:00:00.000","titles":[{"title":"PostgreSQL","lang":"en"}]}}]}"#).unwrap();
        assert!(cpe.products[0].cpe.cpe_name.contains("postgresql"));
        let matched: CpeMatchPage = serde_json::from_str(r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"matchStrings":[{"matchString":{"matchCriteriaId":"m","criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","lastModified":"2024-11-14T00:00:00.000","status":"Active","matches":[]}}]}"#).unwrap();
        assert_eq!(
            matched.match_strings[0].match_string.status.as_deref(),
            Some("Active")
        );
        let source: SourcePage = serde_json::from_str(r#"{"resultsPerPage":1,"startIndex":0,"totalResults":1,"sources":[{"name":"NIST","sourceIdentifiers":["nvd@nist.gov"],"lastModified":"2024-01-01T00:00:00.000"}]}"#).unwrap();
        assert_eq!(source.sources[0].name.as_deref(), Some("NIST"));
    }

    #[test]
    fn incomplete_page_is_rejected() {
        assert!(check_page(0, 2, 0, 2, 2, 1).is_err());
    }
}
