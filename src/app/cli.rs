use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use tokio::net::TcpListener;

use crate::VERSION;
use crate::agent::{Harness, OllamaModel};
use crate::sources::gate::{Clock, FetchGate, StartMode, TokioClock};
use crate::sources::http::{GuardedClient, HttpClient, SystemLookup};
use crate::sources::{CatalogApi, NvdApi};
use crate::store::Store;
use crate::web::{AppState, router};

use super::config::Config;
use super::lock::lock_dir;
use super::pipeline::Services;
use super::schedule::run_due;

pub async fn execute() -> anyhow::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let data_dir = arg_value(&args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    let command = args
        .iter()
        .find(|arg| {
            !arg.starts_with('-')
                && args
                    .windows(2)
                    .all(|pair| pair[0] != "--data-dir" || &pair[1] != *arg)
        })
        .cloned();
    match command.as_deref() {
        Some("restore") => {
            let snapshot = required(&args, "--snapshot")?;
            let config = required(&args, "--config")?;
            let into = required(&args, "--into")?;
            let report = crate::store::restore_into(
                Path::new(&snapshot),
                Path::new(&config),
                Path::new(&into),
            )?;
            println!(
                "Wiederhergestellt: {} Reports, Integrität {}",
                report.reports, report.integrity
            );
            Ok(())
        }
        other => {
            std::fs::create_dir_all(&data_dir)?;
            let _lock = lock_dir(&data_dir).map_err(anyhow::Error::msg)?;
            let config_path = data_dir.join("config.toml");
            let config = Config::load_or_create(&config_path).map_err(anyhow::Error::msg)?;
            init_logs(&data_dir)?;
            let store = Arc::new(Store::open(&data_dir, &config_path)?);
            match other {
                Some("backup") => {
                    let dest = required(&args, "--to")?;
                    store.backup_file(Path::new(&dest))?;
                    println!("Sicherung geschrieben: {dest}");
                    println!("Zugehörige Konfiguration: {}", config_path.display());
                    Ok(())
                }
                Some("run-once") => {
                    let services = build(store, config).await?;
                    let outcome = services.run_daily(Utc::now()).await?;
                    println!(
                        "{}: {} (Modellaufrufe {})",
                        outcome.result, outcome.detail, outcome.model_calls
                    );
                    Ok(())
                }
                Some("ingest-cve") => {
                    let cve = args
                        .iter()
                        .skip_while(|arg| *arg != "ingest-cve")
                        .nth(1)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("CVE-ID fehlt"))?;
                    let services = build(store, config).await?;
                    let outcome = services.ingest_cve(&cve, Utc::now()).await?;
                    for id in &outcome.published {
                        println!("http://{}/reports/{id}", services.config.bind);
                    }
                    if outcome.published.is_empty() {
                        println!("Kein neuer Report für {cve}");
                    }
                    Ok(())
                }
                None => serve(store, config).await,
                Some(other) => anyhow::bail!("unbekannter Befehl {other}"),
            }
        }
    }
}

async fn build(store: Arc<Store>, config: Config) -> anyhow::Result<Services<GuardedClient>> {
    let policy = config.fetch_policy();
    let clock: Arc<dyn Clock> = Arc::new(TokioClock::new());
    let persist = Arc::new(StoreCooldowns {
        store: Arc::clone(&store),
    });
    let gate = FetchGate::start(clock.clone(), StartMode::Cold, persist).await;
    let http = Arc::new(HttpClient::new(
        GuardedClient::new(policy.clone(), Arc::new(SystemLookup)),
        gate,
        policy,
        Arc::clone(&store),
        clock,
    ));
    let catalog = CatalogApi::new(Arc::clone(&http), &config.catalog.base)?;
    let nvd = NvdApi::new(
        Arc::clone(&http),
        &config.nvd.base,
        config.nvd.results_per_page,
    );
    let model = Arc::new(OllamaModel::new(&config.ollama.base, &config.ollama.model)?);
    let harness = Harness::new(model, config.ollama.model.clone());
    Ok(Services {
        http,
        catalog,
        nvd,
        store,
        harness,
        config,
    })
}

async fn serve(store: Arc<Store>, config: Config) -> anyhow::Result<()> {
    let bind = config.bind.clone();
    let services = Arc::new(build(store.clone(), config.clone()).await?);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let scheduler = {
        let services = Arc::clone(&services);
        let mut shutdown_rx = shutdown_rx;
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let schedule = services.config.schedule.clone();
                let due = services
                    .store
                    .read_with(move |conn| {
                        let board = crate::store::dashboard(conn)?;
                        let due = match board.run {
                            None => true,
                            Some(run) if run.result == "interrupted" || run.result == "failed" => {
                                true
                            }
                            Some(run) => {
                                run_due(parse_stamp(&run.started_at), Utc::now(), &schedule)
                            }
                        };
                        Ok(due)
                    })
                    .await
                    .unwrap_or(false);
                if due {
                    match services.run_daily(Utc::now()).await {
                        Ok(outcome) => tracing::info!(result = %outcome.result, "Tageslauf"),
                        Err(err) => tracing::error!(error_class = "run", "{err}"),
                    }
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
            }
        })
    };
    let state = AppState {
        store,
        expected_host: bind.clone(),
        links: services.config.link_policy(),
    };
    let listener = TcpListener::bind(&bind).await?;
    println!("Sicherheitsreport {VERSION} hört auf http://{bind}/");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;
    let _ = scheduler.await;
    Ok(())
}

fn parse_stamp(value: &str) -> Option<chrono::DateTime<Utc>> {
    chrono::DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

struct StoreCooldowns {
    store: Arc<Store>,
}

#[async_trait::async_trait]
impl crate::sources::gate::CooldownPersist for StoreCooldowns {
    async fn load(&self) -> std::collections::HashMap<String, i64> {
        self.store
            .read_with(crate::store::load_cooldowns)
            .await
            .unwrap_or_default()
    }

    async fn save(&self, source: &str, until_wall_ms: i64) {
        let source = source.to_string();
        let _ = self
            .store
            .write_with(move |conn| crate::store::save_cooldown(conn, &source, until_wall_ms))
            .await;
    }
}

fn init_logs(data_dir: &Path) -> anyhow::Result<()> {
    let dir = data_dir.join("logs");
    std::fs::create_dir_all(&dir)?;
    let cutoff = SystemTime::now() - Duration::from_secs(14 * 24 * 60 * 60);
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let old = entry
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .is_some_and(|time| time < cutoff);
            if old {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let file = tracing_appender::rolling::daily(dir, "diagnose");
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(file)
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .try_init()
        .ok();
    Ok(())
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Sicherheitsreport")
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn required(args: &[String], name: &str) -> anyhow::Result<String> {
    arg_value(args, name).ok_or_else(|| anyhow::anyhow!("{name} fehlt"))
}
