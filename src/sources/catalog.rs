use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::urlcanon::canonical_url;

use super::error::SourceError;
use super::http::{HttpClient, HttpTransport, Method, ReqOpts, interpret_status};

const CATEGORIES: &[&str] = &[
    "weather-climate",
    "space-astronomy",
    "earth-environment",
    "energy",
    "geography-maps",
    "life-sciences",
    "health-medicine",
    "economics-statistics",
    "finance-markets",
    "government-politics",
    "knowledge-reference",
    "news-social",
    "books-literature",
    "art-museums",
    "media-entertainment",
    "language",
    "food",
    "developer-tools",
    "security",
    "networking-internet",
    "transport-mobility",
    "sports",
    "time-calendar",
    "fun-games",
];
const AUTH: &[&str] = &["none", "api_key", "oauth2"];
const CORS: &[&str] = &["any", "reflect", "restricted", "none", "unknown"];
const FORMATS: &[&str] = &[
    "json", "geojson", "json-ld", "csv", "xml", "rss", "text", "html", "yaml", "protobuf",
    "parquet", "image", "other",
];
const STYLES: &[&str] = &[
    "rest",
    "graphql",
    "sparql",
    "odata",
    "sdmx",
    "static-file",
    "rpc",
];
const PROVIDERS: &[&str] = &[
    "government",
    "intergovernmental",
    "nonprofit",
    "academic",
    "community",
    "company",
    "individual",
];
const COMMERCIAL: &[&str] = &["allowed", "restricted", "prohibited", "unknown"];
const STATUS: &[&str] = &["active", "unstable", "deprecated"];
const SORTS: &[&str] = &["name", "-name", "added", "-added", "verified", "-verified"];
const FIELDS: &[&str] = &[
    "slug",
    "name",
    "provider",
    "summary",
    "description",
    "category",
    "tags",
    "links",
    "api",
    "endpoints",
    "example",
    "data",
    "agent_notes",
    "caveats",
    "status",
    "verification",
    "hn",
    "related",
    "added",
    "url",
    "html_url",
];

#[derive(Debug, Clone, Default)]
pub struct DatasetQuery {
    pub q: Option<String>,
    pub category: Vec<String>,
    pub tag: Vec<String>,
    pub auth: Vec<String>,
    pub cors: Vec<String>,
    pub format: Vec<String>,
    pub style: Vec<String>,
    pub provider_type: Vec<String>,
    pub commercial_use: Vec<String>,
    pub status: Vec<String>,
    pub keyless: Option<bool>,
    pub browser: Option<bool>,
    pub has_openapi: Option<bool>,
    pub sort: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FacetQuery {
    pub q: Option<String>,
    pub category: Vec<String>,
    pub tag: Vec<String>,
    pub auth: Vec<String>,
    pub cors: Vec<String>,
    pub format: Vec<String>,
    pub style: Vec<String>,
    pub provider_type: Vec<String>,
    pub commercial_use: Vec<String>,
    pub status: Vec<String>,
    pub keyless: Option<bool>,
    pub browser: Option<bool>,
    pub has_openapi: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PageMeta {
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub count: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PageLinks {
    #[serde(rename = "self")]
    pub self_link: String,
    pub first: String,
    #[serde(default)]
    pub prev: Option<String>,
    #[serde(default)]
    pub next: Option<String>,
    pub last: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatasetPage {
    pub data: Vec<Value>,
    pub meta: PageMeta,
    pub links: PageLinks,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResourceDocument {
    pub data: Value,
    pub links: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiRoot {
    pub name: String,
    pub description: String,
    pub version: String,
    pub counts: Value,
    pub links: Value,
}

#[derive(Debug, Clone)]
pub struct DatasetSummary {
    pub slug: String,
    pub name: Option<String>,
    pub provider_name: Option<String>,
    pub provider_type: Option<String>,
    pub category: Option<String>,
    pub api_base: Option<String>,
    pub summary: Option<String>,
    pub raw: Value,
}

pub struct CatalogApi<T: HttpTransport> {
    http: std::sync::Arc<HttpClient<T>>,
    base: Url,
}

impl<T: HttpTransport> CatalogApi<T> {
    pub fn new(http: std::sync::Arc<HttpClient<T>>, base: &str) -> Result<Self, SourceError> {
        let base = canonical_url(base.trim_end_matches('/'))
            .map_err(|_| SourceError::Denied(base.into()))?;
        Ok(Self { http, base })
    }

    pub async fn index(&self) -> Result<ApiRoot, SourceError> {
        self.get_json("/api/v1", &[]).await?.json()
    }

    pub async fn datasets(&self, query: &DatasetQuery) -> Result<DatasetPage, SourceError> {
        validate_dataset_query(query)?;
        self.get_json("/api/v1/datasets", &dataset_pairs(query))
            .await?
            .json()
    }

    pub async fn dataset(&self, slug: &str) -> Result<ResourceDocument, SourceError> {
        validate_slug(slug)?;
        self.get_json(&format!("/api/v1/datasets/{slug}"), &[])
            .await?
            .json()
    }

    pub async fn categories(&self) -> Result<Value, SourceError> {
        self.get_json("/api/v1/categories", &[]).await?.json()
    }

    pub async fn category(&self, id: &str) -> Result<ResourceDocument, SourceError> {
        validate_enum("category", id, CATEGORIES)?;
        self.get_json(&format!("/api/v1/categories/{id}"), &[])
            .await?
            .json()
    }

    pub async fn tags(&self) -> Result<Value, SourceError> {
        self.get_json("/api/v1/tags", &[]).await?.json()
    }

    pub async fn facets(&self, query: &FacetQuery) -> Result<Value, SourceError> {
        validate_filters(query)?;
        self.get_json("/api/v1/facets", &facet_pairs(query))
            .await?
            .json()
    }

    pub async fn schema(&self) -> Result<Value, SourceError> {
        let response = self
            .get_raw(
                "/api/v1/schema",
                &[],
                "application/schema+json, application/json",
            )
            .await?;
        let content_type = response.content_type.clone().unwrap_or_default();
        if !content_type.contains("json") && !content_type.contains("schema") {
            return Err(SourceError::Parse(format!(
                "unerwarteter Typ {content_type}"
            )));
        }
        response.json()
    }

    pub async fn openapi(&self) -> Result<Value, SourceError> {
        let response = self.get_json("/api/v1/openapi.json", &[]).await?;
        let value: Value = response.json()?;
        if value
            .get("openapi")
            .and_then(|item| item.as_str())
            .is_none()
        {
            return Err(SourceError::Parse("OpenAPI-Dokument ohne Version".into()));
        }
        Ok(value)
    }

    pub async fn llms_txt(&self) -> Result<String, SourceError> {
        let response = self.get_raw("/llms.txt", &[], "text/plain").await?;
        response.text()
    }

    pub async fn head(&self, path: &str) -> Result<super::http::Inbound, SourceError> {
        self.request(Method::Head, path, &[], None).await
    }

    pub async fn options(&self, path: &str) -> Result<super::http::Inbound, SourceError> {
        self.request(Method::Options, path, &[], None).await
    }

    pub async fn security_datasets(&self) -> Result<Vec<DatasetSummary>, SourceError> {
        let mut query = DatasetQuery {
            category: vec!["security".into()],
            limit: Some(200),
            fields: vec![
                "slug".into(),
                "name".into(),
                "provider".into(),
                "category".into(),
                "api".into(),
                "summary".into(),
            ],
            ..DatasetQuery::default()
        };
        let mut all = Vec::new();
        for _ in 0..20 {
            let page = self.datasets(&query).await?;
            for item in page.data {
                all.push(summarize(&item));
            }
            let Some(next) = page.links.next else {
                break;
            };
            let next_url = self.checked_link(&next)?;
            query = query_from_url(&next_url)?;
        }
        Ok(all)
    }

    pub fn summarize_dataset(value: &Value) -> DatasetSummary {
        summarize(value)
    }

    async fn get_json(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<super::http::Inbound, SourceError> {
        self.request(Method::Get, path, query, Some("application/json"))
            .await
    }

    async fn get_raw(
        &self,
        path: &str,
        query: &[(String, String)],
        accept: &str,
    ) -> Result<super::http::Inbound, SourceError> {
        self.request(Method::Get, path, query, Some(accept)).await
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        accept: Option<&str>,
    ) -> Result<super::http::Inbound, SourceError> {
        let url = self.url_for(path, query)?;
        let opts = ReqOpts {
            timeout: Duration::from_secs(20),
            max_body: 8 * 1024 * 1024,
            accept: accept.map(str::to_string),
        };
        let response = match method {
            Method::Get => self.http.get(url.as_str(), opts).await?,
            Method::Head => self.http.head(url.as_str(), opts).await?,
            Method::Options => self.http.options(url.as_str(), opts).await?,
        };
        interpret_status(response)
    }

    fn url_for(&self, path: &str, query: &[(String, String)]) -> Result<Url, SourceError> {
        if path.contains("..") || !path.starts_with('/') {
            return Err(SourceError::Denied(path.into()));
        }
        let mut url = self.base.clone();
        url.set_path(&format!(
            "{}{}",
            self.base.path().trim_end_matches('/'),
            path
        ));
        {
            let mut serializer = url.query_pairs_mut();
            serializer.clear();
            for (key, value) in query {
                serializer.append_pair(key, value);
            }
        }
        if query.is_empty() {
            url.set_query(None);
        }
        self.checked_link(url.as_str())
    }

    fn checked_link(&self, raw: &str) -> Result<Url, SourceError> {
        let url = canonical_url(raw).map_err(|_| SourceError::BadLink(raw.into()))?;
        if url.host_str() != self.base.host_str() {
            return Err(SourceError::BadLink(url.to_string()));
        }
        let path = url.path();
        let base_path = self.base.path().trim_end_matches('/');
        let api = format!("{base_path}/api/v1");
        let llms = format!("{base_path}/llms.txt");
        if !(path == api || path.starts_with(&format!("{api}/")) || path == llms) {
            return Err(SourceError::BadLink(url.to_string()));
        }
        Ok(url)
    }
}

fn summarize(value: &Value) -> DatasetSummary {
    DatasetSummary {
        slug: value
            .get("slug")
            .and_then(|item| item.as_str())
            .unwrap_or("")
            .to_string(),
        name: value
            .get("name")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        provider_name: value
            .pointer("/provider/name")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        provider_type: value
            .pointer("/provider/type")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        category: value
            .get("category")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        api_base: value
            .pointer("/api/base_url")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        summary: value
            .get("summary")
            .and_then(|item| item.as_str())
            .map(str::to_string),
        raw: value.clone(),
    }
}

pub fn validate_dataset_query(query: &DatasetQuery) -> Result<(), SourceError> {
    if let Some(q) = &query.q {
        if q.chars().count() > 200 {
            return invalid("q", "höchstens 200 Zeichen");
        }
    }
    validate_list("category", &query.category, CATEGORIES)?;
    for tag in &query.tag {
        if !is_slug(tag) {
            return invalid("tag", "kebab-case");
        }
    }
    validate_list("auth", &query.auth, AUTH)?;
    validate_list("cors", &query.cors, CORS)?;
    validate_list("format", &query.format, FORMATS)?;
    validate_list("style", &query.style, STYLES)?;
    validate_list("provider_type", &query.provider_type, PROVIDERS)?;
    validate_list("commercial_use", &query.commercial_use, COMMERCIAL)?;
    validate_list("status", &query.status, STATUS)?;
    if let Some(sort) = &query.sort {
        validate_enum("sort", sort, SORTS)?;
    }
    if let Some(limit) = query.limit {
        if !(1..=200).contains(&limit) {
            return invalid("limit", "ganze Zahl von 1 bis 200");
        }
    }
    if query.offset.is_some_and(|offset| offset > 100_000) {
        return invalid("offset", "zu gross");
    }
    validate_list("fields", &query.fields, FIELDS)?;
    Ok(())
}

fn validate_filters(query: &FacetQuery) -> Result<(), SourceError> {
    validate_dataset_query(&DatasetQuery {
        q: query.q.clone(),
        category: query.category.clone(),
        tag: query.tag.clone(),
        auth: query.auth.clone(),
        cors: query.cors.clone(),
        format: query.format.clone(),
        style: query.style.clone(),
        provider_type: query.provider_type.clone(),
        commercial_use: query.commercial_use.clone(),
        status: query.status.clone(),
        keyless: query.keyless,
        browser: query.browser,
        has_openapi: query.has_openapi,
        ..DatasetQuery::default()
    })
}

fn dataset_pairs(query: &DatasetQuery) -> Vec<(String, String)> {
    let mut pairs = facet_pairs(&FacetQuery {
        q: query.q.clone(),
        category: query.category.clone(),
        tag: query.tag.clone(),
        auth: query.auth.clone(),
        cors: query.cors.clone(),
        format: query.format.clone(),
        style: query.style.clone(),
        provider_type: query.provider_type.clone(),
        commercial_use: query.commercial_use.clone(),
        status: query.status.clone(),
        keyless: query.keyless,
        browser: query.browser,
        has_openapi: query.has_openapi,
    });
    if let Some(sort) = &query.sort {
        pairs.push(("sort".into(), sort.clone()));
    }
    if let Some(limit) = query.limit {
        pairs.push(("limit".into(), limit.to_string()));
    }
    if let Some(offset) = query.offset {
        pairs.push(("offset".into(), offset.to_string()));
    }
    if !query.fields.is_empty() {
        pairs.push(("fields".into(), query.fields.join(",")));
    }
    pairs
}

fn facet_pairs(query: &FacetQuery) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if let Some(q) = &query.q {
        pairs.push(("q".into(), q.clone()));
    }
    push_list(&mut pairs, "category", &query.category);
    push_list(&mut pairs, "tag", &query.tag);
    push_list(&mut pairs, "auth", &query.auth);
    push_list(&mut pairs, "cors", &query.cors);
    push_list(&mut pairs, "format", &query.format);
    push_list(&mut pairs, "style", &query.style);
    push_list(&mut pairs, "provider_type", &query.provider_type);
    push_list(&mut pairs, "commercial_use", &query.commercial_use);
    push_list(&mut pairs, "status", &query.status);
    if let Some(value) = query.keyless {
        pairs.push(("keyless".into(), value.to_string()));
    }
    if let Some(value) = query.browser {
        pairs.push(("browser".into(), value.to_string()));
    }
    if let Some(value) = query.has_openapi {
        pairs.push(("has_openapi".into(), value.to_string()));
    }
    pairs
}

fn push_list(pairs: &mut Vec<(String, String)>, key: &str, values: &[String]) {
    if !values.is_empty() {
        pairs.push((key.into(), values.join(",")));
    }
}

fn query_from_url(url: &Url) -> Result<DatasetQuery, SourceError> {
    let mut query = DatasetQuery::default();
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "q" => query.q = Some(value.into_owned()),
            "category" => query.category = split_list(&value),
            "tag" => query.tag = split_list(&value),
            "auth" => query.auth = split_list(&value),
            "cors" => query.cors = split_list(&value),
            "format" => query.format = split_list(&value),
            "style" => query.style = split_list(&value),
            "provider_type" => query.provider_type = split_list(&value),
            "commercial_use" => query.commercial_use = split_list(&value),
            "status" => query.status = split_list(&value),
            "keyless" => query.keyless = Some(value == "true"),
            "browser" => query.browser = Some(value == "true"),
            "has_openapi" => query.has_openapi = Some(value == "true"),
            "sort" => query.sort = Some(value.into_owned()),
            "limit" => {
                query.limit = Some(value.parse().map_err(|_| SourceError::InvalidParameter {
                    name: "limit".into(),
                    detail: "Zahl".into(),
                })?)
            }
            "offset" => {
                query.offset = Some(value.parse().map_err(|_| SourceError::InvalidParameter {
                    name: "offset".into(),
                    detail: "Zahl".into(),
                })?)
            }
            "fields" => query.fields = split_list(&value),
            other => {
                return Err(SourceError::BadLink(format!(
                    "unbekannter Parameter {other}"
                )));
            }
        }
    }
    validate_dataset_query(&query)?;
    Ok(query)
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn validate_list(name: &str, values: &[String], allowed: &[&str]) -> Result<(), SourceError> {
    for value in values {
        validate_enum(name, value, allowed)?;
    }
    Ok(())
}

fn validate_enum(name: &str, value: &str, allowed: &[&str]) -> Result<(), SourceError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        invalid(name, "Wert ist nicht im Schema")
    }
}

fn validate_slug(slug: &str) -> Result<(), SourceError> {
    if is_slug(slug) && (2..=60).contains(&slug.len()) {
        Ok(())
    } else {
        invalid("slug", "kebab-case")
    }
}

fn is_slug(value: &str) -> bool {
    !value.is_empty()
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        })
}

fn invalid(name: &str, detail: &str) -> Result<(), SourceError> {
    Err(SourceError::InvalidParameter {
        name: name.into(),
        detail: detail.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_limit_outside_schema() {
        let query = DatasetQuery {
            limit: Some(500),
            ..DatasetQuery::default()
        };
        assert!(validate_dataset_query(&query).is_err());
    }

    #[test]
    fn parses_dataset_page_and_problem() {
        let raw = r#"{"data":[{"slug":"nvd-cve-api","name":"NVD","provider":{"name":"NIST","type":"government"},"category":"security","api":{"base_url":"https://services.nvd.nist.gov/rest/json"}}],"meta":{"total":1,"limit":50,"offset":0,"count":1},"links":{"self":"https://endtime-instruments.org/free-datasets/api/v1/datasets?category=security","first":"https://endtime-instruments.org/free-datasets/api/v1/datasets?category=security","prev":null,"next":null,"last":"https://endtime-instruments.org/free-datasets/api/v1/datasets?category=security"}}"#;
        let page: DatasetPage = serde_json::from_str(raw).unwrap();
        let summary = summarize(&page.data[0]);
        assert_eq!(summary.slug, "nvd-cve-api");
        assert_eq!(summary.provider_name.as_deref(), Some("NIST"));
        assert_eq!(
            summary.api_base.as_deref(),
            Some("https://services.nvd.nist.gov/rest/json")
        );
    }
}
