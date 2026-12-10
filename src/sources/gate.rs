use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::Mutex;

use super::error::SourceError;
use super::http::Inbound;

pub const GAP_MS: i64 = 6_000;

#[async_trait]
pub trait Clock: Send + Sync {
    fn mono_ms(&self) -> i64;
    fn wall_ms(&self) -> i64;
    async fn sleep_ms(&self, ms: i64);
}

pub struct TokioClock {
    origin: tokio::time::Instant,
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl TokioClock {
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

#[async_trait]
impl Clock for TokioClock {
    fn mono_ms(&self) -> i64 {
        self.origin.elapsed().as_millis() as i64
    }

    fn wall_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    async fn sleep_ms(&self, ms: i64) {
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms as u64)).await;
        }
    }
}

#[derive(Debug)]
pub struct VirtualClock {
    mono: AtomicI64,
    wall: AtomicI64,
}

impl VirtualClock {
    pub fn new(mono: i64, wall: i64) -> Arc<Self> {
        Arc::new(Self {
            mono: AtomicI64::new(mono),
            wall: AtomicI64::new(wall),
        })
    }

    pub fn wall(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Clock for VirtualClock {
    fn mono_ms(&self) -> i64 {
        self.mono.load(Ordering::SeqCst)
    }

    fn wall_ms(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    async fn sleep_ms(&self, ms: i64) {
        if ms > 0 {
            self.mono.fetch_add(ms, Ordering::SeqCst);
            self.wall.fetch_add(ms, Ordering::SeqCst);
        }
    }
}

#[async_trait]
pub trait CooldownPersist: Send + Sync {
    async fn load(&self) -> HashMap<String, i64>;
    async fn save(&self, source: &str, until_wall_ms: i64);
}

pub struct MemoryCooldowns {
    inner: Mutex<HashMap<String, i64>>,
}

impl MemoryCooldowns {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
        })
    }
}

#[async_trait]
impl CooldownPersist for MemoryCooldowns {
    async fn load(&self) -> HashMap<String, i64> {
        self.inner.lock().await.clone()
    }

    async fn save(&self, source: &str, until_wall_ms: i64) {
        self.inner
            .lock()
            .await
            .insert(source.to_string(), until_wall_ms);
    }
}

#[derive(Clone, Copy, Debug)]
pub enum StartMode {
    Cold,
    Ready,
}

struct Inner {
    last_finished_ms: i64,
    cooldowns: HashMap<String, i64>,
    starts: Vec<i64>,
}

pub struct FetchGate {
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
    persist: Arc<dyn CooldownPersist>,
}

impl FetchGate {
    pub async fn start(
        clock: Arc<dyn Clock>,
        mode: StartMode,
        persist: Arc<dyn CooldownPersist>,
    ) -> Arc<Self> {
        let now = clock.mono_ms();
        let last_finished_ms = match mode {
            StartMode::Cold => now,
            StartMode::Ready => now - GAP_MS,
        };
        Arc::new(Self {
            clock,
            inner: Mutex::new(Inner {
                last_finished_ms,
                cooldowns: persist.load().await,
                starts: Vec::new(),
            }),
            persist,
        })
    }

    pub async fn starts(&self) -> Vec<i64> {
        self.inner.lock().await.starts.clone()
    }

    pub async fn execute<F, Fut>(&self, source: &str, op: F) -> Result<Inbound, SourceError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Inbound, SourceError>>,
    {
        let mut guard = self.inner.lock().await;
        let now = self.clock.mono_ms();
        let global_ready = guard.last_finished_ms.saturating_add(GAP_MS);
        let source_ready = match guard.cooldowns.get(source).copied() {
            Some(until_wall) => {
                let remain = until_wall.saturating_sub(self.clock.wall_ms());
                if remain > 0 {
                    now.saturating_add(remain)
                } else {
                    now
                }
            }
            None => now,
        };
        let start_at = global_ready.max(source_ready);
        if start_at > now {
            let wait = start_at - now;
            self.clock.sleep_ms(wait).await;
        }
        let started = self.clock.mono_ms();
        guard.starts.push(started);
        let result = op().await;
        let finished = self.clock.mono_ms();
        guard.last_finished_ms = finished;
        let retry = match &result {
            Ok(response) if response.status == 429 || response.status == 503 => {
                parse_retry_after(&response.headers)
            }
            Err(err) => err.retry_after_secs(),
            _ => None,
        };
        if let Some(seconds) = retry {
            if seconds > 6 {
                let until = self
                    .clock
                    .wall_ms()
                    .saturating_add((seconds as i64).saturating_mul(1000));
                guard.cooldowns.insert(source.to_string(), until);
                drop(guard);
                self.persist.save(source, until).await;
                return result;
            }
        }
        result
    }
}

pub fn parse_retry_after(headers: &[(String, String)]) -> Option<u64> {
    let value = headers.iter().find_map(|(name, value)| {
        name.eq_ignore_ascii_case("retry-after")
            .then_some(value.as_str())
    })?;
    value.trim().parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::http::Inbound;

    fn response(status: u16, retry: Option<&str>) -> Result<Inbound, SourceError> {
        let mut headers = vec![];
        if let Some(retry) = retry {
            headers.push(("retry-after".into(), retry.into()));
        }
        Ok(Inbound {
            status,
            headers,
            body: Vec::new(),
            url: "https://services.nvd.nist.gov/rest/json/cves/2.0".into(),
            content_type: None,
            from_cache: false,
        })
    }

    #[tokio::test]
    async fn gap_is_six_seconds_and_retry_after_sticks_to_source() {
        let clock = VirtualClock::new(0, 0);
        let gate = FetchGate::start(clock.clone(), StartMode::Ready, MemoryCooldowns::new()).await;
        let clock_for_body = clock.clone();
        gate.execute("nvd", || async {
            clock_for_body.sleep_ms(2_000).await;
            response(429, Some("20"))
        })
        .await
        .unwrap();
        let clock_for_other = clock.clone();
        gate.execute("catalog", || async {
            let _ = clock_for_other;
            response(200, None)
        })
        .await
        .unwrap();
        gate.execute("nvd", || async { response(200, None) })
            .await
            .unwrap();
        let starts = gate.starts().await;
        assert_eq!(starts[0], 0, "erster Abruf startet sofort");
        assert!(starts[1] >= 8_000, "andere Quelle {}", starts[1]);
        assert!(starts[2] >= 22_000, "gleiche Quelle {}", starts[2]);
    }

    #[tokio::test]
    async fn cold_start_and_timeout_and_restart() {
        let clock = VirtualClock::new(0, 0);
        let memory = MemoryCooldowns::new();
        let gate = FetchGate::start(clock.clone(), StartMode::Cold, memory.clone()).await;
        gate.execute("nvd", || async { Err::<Inbound, _>(SourceError::Timeout) })
            .await
            .unwrap_err();
        let starts = gate.starts().await;
        assert!(starts[0] >= 6_000, "Kaltstart {}", starts[0]);

        let clock2 = VirtualClock::new(10_000, 10_000);
        let warm = FetchGate::start(clock2.clone(), StartMode::Ready, memory.clone()).await;
        warm.execute("nvd", || async {
            clock2.sleep_ms(2_000).await;
            response(429, Some("20"))
        })
        .await
        .unwrap();
        let restarted_clock = VirtualClock::new(0, clock2.wall());
        let restarted = FetchGate::start(restarted_clock, StartMode::Cold, memory).await;
        restarted
            .execute("catalog", || async { response(200, None) })
            .await
            .unwrap();
        restarted
            .execute("nvd", || async { response(200, None) })
            .await
            .unwrap();
        let again = restarted.starts().await;
        assert!(again[0] >= 6_000, "Neustart andere Quelle {}", again[0]);
        assert!(again[1] >= 20_000, "Neustart Retry-After {}", again[1]);
    }
}
