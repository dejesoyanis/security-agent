use serde::Deserialize;

use crate::domain::{Profile, VendorAllow};
use crate::sources::policy::{AllowedTarget, Policy};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub ollama: OllamaConfig,
    #[serde(default)]
    pub schedule: ScheduleConfig,
    #[serde(default)]
    pub catalog: CatalogConfig,
    #[serde(default)]
    pub nvd: NvdConfig,
    #[serde(default = "default_vendors")]
    pub vendors: Vec<VendorConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OllamaConfig {
    #[serde(default = "default_ollama_base")]
    pub base: String,
    #[serde(default = "default_model")]
    pub model: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScheduleConfig {
    #[serde(default = "default_tz")]
    pub timezone: String,
    #[serde(default = "default_hour")]
    pub hour: u32,
    #[serde(default = "default_minute")]
    pub minute: u32,
    #[serde(default = "default_lookback")]
    pub lookback_days: i64,
    #[serde(default = "default_overlap")]
    pub overlap_hours: i64,
    #[serde(default = "default_offset")]
    pub end_offset_minutes: i64,
    #[serde(default = "default_window")]
    pub max_window_hours: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogConfig {
    #[serde(default = "default_catalog_base")]
    pub base: String,
    #[serde(default = "default_slug")]
    pub slug: String,
    #[serde(default = "default_category")]
    pub category: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdConfig {
    #[serde(default = "default_nvd_base")]
    pub base: String,
    #[serde(default = "default_page")]
    pub results_per_page: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VendorConfig {
    pub host: String,
    pub path_prefix: String,
    pub display_name: String,
    pub profile: String,
}

impl Default for OllamaConfig {
    fn default() -> Self {
        Self {
            base: default_ollama_base(),
            model: default_model(),
        }
    }
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            timezone: default_tz(),
            hour: default_hour(),
            minute: default_minute(),
            lookback_days: default_lookback(),
            overlap_hours: default_overlap(),
            end_offset_minutes: default_offset(),
            max_window_hours: default_window(),
        }
    }
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            base: default_catalog_base(),
            slug: default_slug(),
            category: default_category(),
        }
    }
}

impl Default for NvdConfig {
    fn default() -> Self {
        Self {
            base: default_nvd_base(),
            results_per_page: default_page(),
        }
    }
}

impl Config {
    pub fn default_text() -> &'static str {
        r#"bind = "127.0.0.1:8787"

[ollama]
base = "http://127.0.0.1:11434"
model = "lca-coder"

[schedule]
timezone = "Europe/Zurich"
hour = 18
minute = 0
lookback_days = 7
overlap_hours = 2
end_offset_minutes = 10
max_window_hours = 24

[catalog]
base = "https://endtime-instruments.org/free-datasets"
slug = "nvd-cve-api"
category = "security"

[nvd]
base = "https://services.nvd.nist.gov/rest/json"
results_per_page = 2000

[[vendors]]
host = "www.postgresql.org"
path_prefix = "/support/security"
display_name = "PostgreSQL Global Development Group"
profile = "postgresql"

[[vendors]]
host = "docs.docker.com"
path_prefix = "/security"
display_name = "Docker Inc."
profile = "docker"

[[vendors]]
host = "openjdk.org"
path_prefix = "/groups/vulnerability"
display_name = "OpenJDK Vulnerability Group"
profile = "java"

[[vendors]]
host = "adoptium.net"
path_prefix = "/temurin"
display_name = "Eclipse Temurin"
profile = "java"
"#
    }

    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    pub fn load_or_create(path: &std::path::Path) -> Result<Self, String> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            std::fs::write(path, Self::default_text()).map_err(|err| err.to_string())?;
        }
        let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
        Self::parse(&text).map_err(|err| err.to_string())
    }

    pub fn fetch_policy(&self) -> Policy {
        let mut targets = vec![
            AllowedTarget {
                host: host_of(&self.catalog.base),
                path_prefix: format!("{}/api/v1", path_of(&self.catalog.base)),
            },
            AllowedTarget {
                host: host_of(&self.catalog.base),
                path_prefix: format!("{}/llms.txt", path_of(&self.catalog.base)),
            },
            AllowedTarget {
                host: host_of(&self.nvd.base),
                path_prefix: "/rest/json".into(),
            },
        ];
        for vendor in &self.vendors {
            targets.push(AllowedTarget {
                host: vendor.host.clone(),
                path_prefix: vendor.path_prefix.clone(),
            });
        }
        Policy { targets }
    }

    pub fn link_policy(&self) -> Policy {
        let mut policy = self.fetch_policy();
        policy.targets.push(AllowedTarget {
            host: "nvd.nist.gov".into(),
            path_prefix: "/vuln/detail".into(),
        });
        policy
    }

    pub fn vendor_rules(&self) -> Vec<VendorAllow> {
        self.vendors
            .iter()
            .filter_map(|vendor| {
                Some(VendorAllow {
                    host: vendor.host.clone(),
                    path_prefix: vendor.path_prefix.clone(),
                    display_name: vendor.display_name.clone(),
                    profile: profile_of(&vendor.profile)?,
                })
            })
            .collect()
    }
}

fn profile_of(value: &str) -> Option<Profile> {
    match value {
        "java" => Some(Profile::Java),
        "docker" => Some(Profile::Docker),
        "postgresql" => Some(Profile::Postgresql),
        _ => None,
    }
}

fn host_of(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn path_of(raw: &str) -> String {
    url::Url::parse(raw)
        .map(|url| url.path().trim_end_matches('/').to_string())
        .unwrap_or_default()
}

fn default_bind() -> String {
    "127.0.0.1:8787".into()
}
fn default_ollama_base() -> String {
    "http://127.0.0.1:11434".into()
}
fn default_model() -> String {
    "lca-coder".into()
}
fn default_tz() -> String {
    "Europe/Zurich".into()
}
fn default_hour() -> u32 {
    18
}
fn default_minute() -> u32 {
    0
}
fn default_lookback() -> i64 {
    7
}
fn default_overlap() -> i64 {
    2
}
fn default_offset() -> i64 {
    10
}
fn default_window() -> i64 {
    24
}
fn default_catalog_base() -> String {
    "https://endtime-instruments.org/free-datasets".into()
}
fn default_slug() -> String {
    "nvd-cve-api".into()
}
fn default_category() -> String {
    "security".into()
}
fn default_nvd_base() -> String {
    "https://services.nvd.nist.gov/rest/json".into()
}
fn default_page() -> u32 {
    2000
}
fn default_vendors() -> Vec<VendorConfig> {
    Config::parse(Config::default_text()).unwrap().vendors
}
