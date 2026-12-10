use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Mutex;
use url::Url;

use crate::store::{CacheEntry, Store, cache_get, cache_put, extend_cache_freshness};
use crate::urlcanon::canonical_url;

use super::error::SourceError;
use super::gate::{Clock, FetchGate, parse_retry_after};
use super::policy::{Policy, is_globally_routable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Options,
}

#[derive(Debug, Clone)]
pub struct Outbound {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
    pub max_body: usize,
}

#[derive(Debug, Clone)]
pub struct Inbound {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub url: String,
    pub content_type: Option<String>,
    pub from_cache: bool,
}

impl Inbound {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self) -> Result<String, SourceError> {
        String::from_utf8(self.body.clone()).map_err(|err| SourceError::Parse(err.to_string()))
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, SourceError> {
        serde_json::from_slice(&self.body).map_err(|err| SourceError::Parse(err.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct ReqOpts {
    pub timeout: Duration,
    pub max_body: usize,
    pub accept: Option<String>,
}

impl ReqOpts {
    pub fn json(max_body: usize, timeout: Duration) -> Self {
        Self {
            timeout,
            max_body,
            accept: Some("application/json".into()),
        }
    }

    pub fn html() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            max_body: 2 * 1024 * 1024,
            accept: Some("text/html,application/xhtml+xml".into()),
        }
    }
}

#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: Outbound) -> Result<Inbound, SourceError>;
}

pub struct ScriptedTransport {
    pub calls: Arc<Mutex<Vec<Outbound>>>,
    handler: Arc<dyn Fn(Outbound) -> Result<Inbound, SourceError> + Send + Sync>,
}

impl ScriptedTransport {
    pub fn new<F>(handler: F) -> Self
    where
        F: Fn(Outbound) -> Result<Inbound, SourceError> + Send + Sync + 'static,
    {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Arc::new(handler),
        }
    }
}

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn send(&self, request: Outbound) -> Result<Inbound, SourceError> {
        self.calls.lock().await.push(request.clone());
        (self.handler)(request)
    }
}

#[async_trait]
pub trait HostLookup: Send + Sync {
    async fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>, SourceError>;
}

pub struct SystemLookup;

#[async_trait]
impl HostLookup for SystemLookup {
    async fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>, SourceError> {
        let mut addresses = Vec::new();
        let looked_up =
            tokio::net::lookup_host((host, 443))
                .await
                .map_err(|err| SourceError::Transport {
                    message: err.to_string(),
                    retry_after: None,
                })?;
        for address in looked_up {
            addresses.push(address);
        }
        if addresses.is_empty() {
            return Err(SourceError::Transport {
                message: format!("keine Adresse für {host}"),
                retry_after: None,
            });
        }
        Ok(addresses)
    }
}

pub struct GuardedClient {
    policy: Policy,
    lookup: Arc<dyn HostLookup>,
    connected: Arc<std::sync::atomic::AtomicUsize>,
}

impl GuardedClient {
    pub fn new(policy: Policy, lookup: Arc<dyn HostLookup>) -> Self {
        Self {
            policy,
            lookup,
            connected: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn connections(&self) -> usize {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpTransport for GuardedClient {
    async fn send(&self, request: Outbound) -> Result<Inbound, SourceError> {
        let url = Url::parse(&request.url).map_err(|err| SourceError::Denied(err.to_string()))?;
        self.policy.authorize(&url)?;
        let host = url
            .host_str()
            .ok_or_else(|| SourceError::Denied("Host fehlt".into()))?
            .to_string();
        let addresses = self.lookup.lookup(&host).await?;
        for address in &addresses {
            if !is_globally_routable(address.ip()) {
                return Err(SourceError::Denied(format!(
                    "nicht öffentliche Adresse {} für {host}",
                    address.ip()
                )));
            }
        }
        let chosen = addresses[0];
        self.connected
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("sicherheitsreport/1.0")
            .connect_timeout(Duration::from_secs(10))
            .timeout(request.timeout)
            .resolve(&host, chosen)
            .build()
            .map_err(|err| SourceError::Transport {
                message: err.to_string(),
                retry_after: None,
            })?;
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Head => reqwest::Method::HEAD,
            Method::Options => reqwest::Method::OPTIONS,
        };
        let mut builder = client.request(method, url.clone());
        for (name, value) in &request.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::try_from(name.as_str()),
                HeaderValue::try_from(value.as_str()),
            ) {
                builder = builder.header(name, value);
            }
        }
        let response = builder.send().await.map_err(map_reqwest_error)?;
        let status = response.status().as_u16();
        let headers = header_pairs(response.headers());
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = if request.method == Method::Head {
            Vec::new()
        } else {
            read_limited(response, request.max_body).await?
        };
        Ok(Inbound {
            status,
            headers,
            body,
            url: url.to_string(),
            content_type,
            from_cache: false,
        })
    }
}

fn map_reqwest_error(err: reqwest::Error) -> SourceError {
    if err.is_timeout() {
        SourceError::Timeout
    } else {
        SourceError::Transport {
            message: err.to_string(),
            retry_after: None,
        }
    }
}

async fn read_limited(
    response: reqwest::Response,
    max_body: usize,
) -> Result<Vec<u8>, SourceError> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| SourceError::Transport {
            message: err.to_string(),
            retry_after: None,
        })?;
        if body.len().saturating_add(chunk.len()) > max_body {
            return Err(SourceError::Transport {
                message: format!("Antwort grösser als {max_body} Bytes"),
                retry_after: None,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect()
}

pub struct HttpClient<T: HttpTransport> {
    pub transport: T,
    gate: Arc<FetchGate>,
    policy: Policy,
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
}

impl<T: HttpTransport> HttpClient<T> {
    pub fn new(
        transport: T,
        gate: Arc<FetchGate>,
        policy: Policy,
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            transport,
            gate,
            policy,
            store,
            clock,
        }
    }

    pub async fn get(&self, url: &str, opts: ReqOpts) -> Result<Inbound, SourceError> {
        self.request(Method::Get, url, opts).await
    }

    pub async fn head(&self, url: &str, opts: ReqOpts) -> Result<Inbound, SourceError> {
        self.request(Method::Head, url, opts).await
    }

    pub async fn options(&self, url: &str, opts: ReqOpts) -> Result<Inbound, SourceError> {
        self.request(Method::Options, url, opts).await
    }

    async fn request(
        &self,
        method: Method,
        raw_url: &str,
        opts: ReqOpts,
    ) -> Result<Inbound, SourceError> {
        let url = canonical_url(raw_url).map_err(|_| SourceError::Denied(raw_url.into()))?;
        self.policy.authorize(&url)?;
        let key = url.to_string();
        if method == Method::Get {
            if let Some(hit) = self.fresh_cache(&key).await? {
                return Ok(hit);
            }
        }
        let etag = if method == Method::Get {
            self.cache_etag(&key).await?
        } else {
            None
        };
        let mut headers = Vec::new();
        if let Some(accept) = &opts.accept {
            headers.push(("accept".into(), accept.clone()));
        }
        if let Some(etag) = &etag {
            headers.push(("if-none-match".into(), etag.clone()));
        }
        let outbound = Outbound {
            method,
            url: key.clone(),
            headers,
            timeout: opts.timeout,
            max_body: opts.max_body,
        };
        let response = self.send_with_retry(outbound).await?;
        if method == Method::Get && response.status == 304 {
            return self.use_not_modified(&key, &response).await;
        }
        if method == Method::Get && response.status == 200 {
            self.store_response(&key, &response).await?;
        }
        Ok(response)
    }

    async fn send_with_retry(&self, request: Outbound) -> Result<Inbound, SourceError> {
        let mut attempt = 0;
        loop {
            let source = host_key(&request.url);
            let next = request.clone();
            let transport = self.transport_send(next);
            let result = self.gate.execute(&source, || transport).await;
            let retry = match &result {
                Ok(response) if response.status == 429 || response.status >= 500 => true,
                Err(err) if err.is_retryable() => true,
                _ => false,
            };
            if retry {
                attempt += 1;
                if attempt <= 2 {
                    continue;
                }
            }
            return result;
        }
    }

    async fn transport_send(&self, request: Outbound) -> Result<Inbound, SourceError> {
        self.transport.send(request).await
    }

    async fn fresh_cache(&self, url: &str) -> Result<Option<Inbound>, SourceError> {
        let now = self.clock.wall_ms();
        let url = url.to_string();
        let entry = self
            .store
            .read_with(move |conn| cache_get(conn, &url))
            .await
            .map_err(|err| SourceError::Store(err.to_string()))?;
        Ok(entry.and_then(|entry| {
            if entry.fresh_until_ms > now {
                Some(entry_to_inbound(entry, true))
            } else {
                None
            }
        }))
    }

    async fn cache_etag(&self, url: &str) -> Result<Option<String>, SourceError> {
        let url = url.to_string();
        let entry = self
            .store
            .read_with(move |conn| cache_get(conn, &url))
            .await
            .map_err(|err| SourceError::Store(err.to_string()))?;
        Ok(entry.and_then(|entry| entry.etag))
    }

    async fn store_response(&self, url: &str, response: &Inbound) -> Result<(), SourceError> {
        let max_age = max_age_ms(response).unwrap_or(0);
        let now = self.clock.wall_ms();
        let entry = CacheEntry {
            url: url.to_string(),
            etag: response.header("etag").map(str::to_string),
            body: response.body.clone(),
            content_type: response.content_type.clone(),
            stored_at_ms: now,
            fresh_until_ms: now.saturating_add(max_age),
            status: i64::from(response.status),
        };
        self.store
            .write_with(move |conn| cache_put(conn, &entry))
            .await
            .map_err(|err| SourceError::Store(err.to_string()))
    }

    async fn use_not_modified(
        &self,
        url: &str,
        response: &Inbound,
    ) -> Result<Inbound, SourceError> {
        let url_owned = url.to_string();
        let cached = self
            .store
            .read_with(move |conn| cache_get(conn, &url_owned))
            .await
            .map_err(|err| SourceError::Store(err.to_string()))?
            .ok_or_else(|| SourceError::Parse("304 ohne gespeicherten Inhalt".into()))?;
        let extra = max_age_ms(response).unwrap_or(300_000);
        let fresh_until = self.clock.wall_ms().saturating_add(extra);
        let etag = response.header("etag").map(str::to_string);
        let url_owned = url.to_string();
        let etag_for_store = etag.clone();
        self.store
            .write_with(move |conn| {
                extend_cache_freshness(conn, &url_owned, fresh_until, etag_for_store.as_deref())
            })
            .await
            .map_err(|err| SourceError::Store(err.to_string()))?;
        let mut inbound = entry_to_inbound(cached, true);
        if let Some(etag) = etag {
            inbound.headers.push(("etag".into(), etag));
        }
        Ok(inbound)
    }
}

fn entry_to_inbound(entry: CacheEntry, from_cache: bool) -> Inbound {
    let mut headers = Vec::new();
    if let Some(etag) = entry.etag {
        headers.push(("etag".into(), etag));
    }
    Inbound {
        status: 200,
        headers,
        body: entry.body,
        url: entry.url,
        content_type: entry.content_type,
        from_cache,
    }
}

fn max_age_ms(response: &Inbound) -> Option<i64> {
    let header = response.header("cache-control")?;
    for part in header.split(',') {
        let part = part.trim();
        let Some(value) = part
            .strip_prefix("max-age=")
            .or_else(|| part.strip_prefix("s-maxage="))
        else {
            continue;
        };
        let seconds: i64 = value.trim().parse().ok()?;
        return Some(seconds.saturating_mul(1000));
    }
    None
}

fn host_key(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_ascii_lowercase()))
        .unwrap_or_else(|| "unbekannt".into())
}

pub fn interpret_status(inbound: Inbound) -> Result<Inbound, SourceError> {
    if inbound.status < 400 {
        return Ok(inbound);
    }
    let retry = parse_retry_after(&inbound.headers);
    let problem = problem_detail(&inbound);
    match inbound.status {
        400 => Err(SourceError::InvalidParameter {
            name: problem.parameter.unwrap_or_else(|| "query".into()),
            detail: problem.detail,
        }),
        404 => Err(SourceError::NotFound(problem.detail)),
        405 => Err(SourceError::MethodNotAllowed(problem.detail)),
        status => Err(SourceError::Http {
            status,
            detail: problem.detail,
            retry_after: retry,
        }),
    }
}

struct ProblemText {
    detail: String,
    parameter: Option<String>,
}

fn problem_detail(inbound: &Inbound) -> ProblemText {
    let is_problem = inbound
        .content_type
        .as_deref()
        .is_some_and(|value| value.contains("problem+json"));
    if is_problem {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&inbound.body) {
            let detail = value
                .get("detail")
                .and_then(|item| item.as_str())
                .unwrap_or("Fehler")
                .to_string();
            let parameter = value
                .get("errors")
                .and_then(|item| item.as_array())
                .and_then(|items| items.first())
                .and_then(|item| item.get("parameter"))
                .and_then(|item| item.as_str())
                .map(str::to_string);
            return ProblemText { detail, parameter };
        }
    }
    let text = String::from_utf8_lossy(&inbound.body);
    ProblemText {
        detail: text.chars().take(240).collect(),
        parameter: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::gate::{FetchGate, MemoryCooldowns, StartMode, VirtualClock};
    use crate::sources::policy::AllowedTarget;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn policy() -> Policy {
        Policy {
            targets: vec![
                AllowedTarget {
                    host: "endtime-instruments.org".into(),
                    path_prefix: "/free-datasets/api/v1".into(),
                },
                AllowedTarget {
                    host: "endtime-instruments.org".into(),
                    path_prefix: "/free-datasets/llms.txt".into(),
                },
            ],
        }
    }

    async fn client(
        handler: impl Fn(Outbound) -> Result<Inbound, SourceError> + Send + Sync + 'static,
    ) -> (
        HttpClient<ScriptedTransport>,
        Arc<VirtualClock>,
        ScriptedTransport,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "sr-http-{}-{}",
            std::process::id(),
            AtomicUsize::new(0).fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.toml");
        std::fs::write(&config, crate::app::Config::default_text()).unwrap();
        let store = Arc::new(Store::open(&dir, &config).unwrap());
        let clock = VirtualClock::new(0, 1_000_000);
        let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
        let transport = ScriptedTransport::new(handler);
        let calls = transport.calls.clone();
        let http = HttpClient::new(transport, gate, policy(), store, clock.clone());
        let probe = ScriptedTransport {
            calls,
            handler: Arc::new(|_| unreachable!()),
        };
        (http, clock, probe)
    }

    #[tokio::test]
    async fn fresh_cache_skips_network_and_304_extends_it() {
        let (http, clock, probe) = client(|request| {
            if request
                .headers
                .iter()
                .any(|(name, _)| name == "if-none-match")
            {
                return Ok(Inbound {
                    status: 304,
                    headers: vec![
                        ("etag".into(), "\"v1\"".into()),
                        ("cache-control".into(), "public, max-age=300".into()),
                    ],
                    body: Vec::new(),
                    url: request.url,
                    content_type: Some("application/json".into()),
                    from_cache: false,
                });
            }
            Ok(Inbound {
                status: 200,
                headers: vec![
                    ("etag".into(), "\"v1\"".into()),
                    ("cache-control".into(), "public, max-age=300".into()),
                ],
                body: br#"{"ok":true}"#.to_vec(),
                url: request.url,
                content_type: Some("application/json".into()),
                from_cache: false,
            })
        })
        .await;
        let url = "https://endtime-instruments.org/free-datasets/api/v1";
        let opts = ReqOpts::json(1024, Duration::from_secs(5));
        let first = http.get(url, opts.clone()).await.unwrap();
        assert!(!first.from_cache);
        let second = http.get(url, opts.clone()).await.unwrap();
        assert!(second.from_cache);
        assert_eq!(probe.calls.lock().await.len(), 1);
        clock.sleep_ms(301_000).await;
        let third = http.get(url, opts.clone()).await.unwrap();
        assert!(third.from_cache);
        assert_eq!(third.body, br#"{"ok":true}"#);
        let fourth = http.get(url, opts).await.unwrap();
        assert!(fourth.from_cache);
        assert_eq!(probe.calls.lock().await.len(), 2);
    }

    struct RecordingLookup {
        hits: AtomicUsize,
        addresses: Vec<SocketAddr>,
    }

    #[async_trait]
    impl HostLookup for RecordingLookup {
        async fn lookup(&self, _host: &str) -> Result<Vec<SocketAddr>, SourceError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(self.addresses.clone())
        }
    }

    #[tokio::test]
    async fn disallowed_target_does_not_resolve_or_connect() {
        let lookup = Arc::new(RecordingLookup {
            hits: AtomicUsize::new(0),
            addresses: vec![
                "8.8.8.8:443".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            ],
        });
        let client = GuardedClient::new(policy(), lookup.clone());
        let error = client
            .send(Outbound {
                method: Method::Get,
                url: "https://evil.example/secret".into(),
                headers: vec![],
                timeout: Duration::from_secs(1),
                max_body: 100,
            })
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::Denied(_)));
        assert_eq!(lookup.hits.load(Ordering::SeqCst), 0);
        assert_eq!(client.connections(), 0);

        let error = client
            .send(Outbound {
                method: Method::Get,
                url: "https://endtime-instruments.org/free-datasets/api/v1".into(),
                headers: vec![],
                timeout: Duration::from_secs(1),
                max_body: 100,
            })
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::Denied(_)));
        assert_eq!(lookup.hits.load(Ordering::SeqCst), 1);
        assert_eq!(client.connections(), 0);
    }
}
