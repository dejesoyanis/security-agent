#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Java,
    Docker,
    Postgresql,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Docker => "docker",
            Self::Postgresql => "postgresql",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Java => "Java-Laufzeit",
            Self::Docker => "Docker Desktop",
            Self::Postgresql => "PostgreSQL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpeHit {
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub vulnerable: bool,
    pub version_start_including: Option<String>,
    pub version_start_excluding: Option<String>,
    pub version_end_including: Option<String>,
    pub version_end_excluding: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Observation {
    pub cve_id: String,
    pub vuln_status: String,
    pub description: String,
    pub cpes: Vec<CpeHit>,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assignment {
    Match {
        profile: Profile,
        reason: String,
        explicit_temurin: bool,
    },
    Open {
        reason: String,
    },
    Out,
}

impl Assignment {
    pub fn profile(&self) -> Option<Profile> {
        match self {
            Self::Match { profile, .. } => Some(*profile),
            _ => None,
        }
    }

    pub fn status_label(&self) -> &'static str {
        match self {
            Self::Match { .. } => "zugeordnet",
            Self::Open { .. } => "offen",
            Self::Out => "ausserhalb",
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::Match { reason, .. } | Self::Open { reason } => reason,
            Self::Out => "kein beobachtetes Produkt",
        }
    }

    pub fn explicit_temurin(&self) -> bool {
        matches!(
            self,
            Self::Match {
                explicit_temurin: true,
                ..
            }
        )
    }
}

#[derive(Debug, Clone)]
pub struct VendorAllow {
    pub host: String,
    pub path_prefix: String,
    pub display_name: String,
    pub profile: Profile,
}

pub fn assign(obs: &Observation) -> Assignment {
    let text = obs.description.to_ascii_lowercase();
    let java = java_signal(obs, &text);
    let docker = docker_signal(obs, &text);
    let postgres = postgres_signal(obs, &text);

    let hits = [java.is_some(), docker.is_some(), postgres.is_some()]
        .into_iter()
        .filter(|v| *v)
        .count();
    if hits > 1 {
        return Assignment::Open {
            reason: "Mehrere Produktprofile gleichzeitig belegt".into(),
        };
    }
    if let Some(kind) = java {
        return kind;
    }
    if let Some(kind) = docker {
        return kind;
    }
    if let Some(kind) = postgres {
        return kind;
    }
    if excluded_postgres(obs, &text) {
        return Assignment::Out;
    }
    if contains_word(&text, "postgresql") {
        return Assignment::Open {
            reason: "PostgreSQL ist genannt, der Produktbezug bleibt unklar".into(),
        };
    }
    Assignment::Out
}

fn java_signal(obs: &Observation, text: &str) -> Option<Assignment> {
    let openjdk = contains_word(text, "openjdk")
        || obs.cpes.iter().any(|c| {
            c.vulnerable
                && c.product == "openjdk"
                && matches!(c.vendor.as_str(), "oracle" | "sun" | "openjdk")
        });
    let temurin = contains_word(text, "temurin")
        || obs
            .cpes
            .iter()
            .any(|c| c.vulnerable && c.product == "temurin");
    if openjdk || temurin {
        let reason = if temurin {
            "Eclipse Temurin ist ausdrücklich genannt".to_string()
        } else {
            "OpenJDK ist belegt. Ein Temurin-Fix ist daraus nicht abgeleitet.".to_string()
        };
        return Some(Assignment::Match {
            profile: Profile::Java,
            reason,
            explicit_temurin: temurin,
        });
    }
    None
}

fn docker_signal(obs: &Observation, text: &str) -> Option<Assignment> {
    let desktop_phrase = text.contains("docker desktop");
    let desktop_cpe = obs
        .cpes
        .iter()
        .any(|c| c.vulnerable && c.vendor == "docker" && c.product == "docker_desktop");
    let engine = obs.cpes.iter().any(|c| {
        c.vulnerable
            && ((c.vendor == "docker" && matches!(c.product.as_str(), "docker" | "docker_engine"))
                || (c.vendor == "mobyproject" && c.product == "moby"))
    }) || contains_word(text, "moby");
    if desktop_phrase || desktop_cpe {
        let reason = if engine && !desktop_cpe {
            "Engine- oder Moby-Bezug mit belegtem Docker-Desktop-Hinweis".to_string()
        } else {
            "Docker Desktop ist belegt".to_string()
        };
        return Some(Assignment::Match {
            profile: Profile::Docker,
            reason,
            explicit_temurin: false,
        });
    }
    let _ = engine;
    None
}

fn postgres_signal(obs: &Observation, text: &str) -> Option<Assignment> {
    let server = obs
        .cpes
        .iter()
        .any(|c| c.vulnerable && c.vendor == "postgresql" && c.product == "postgresql");
    let excluded = excluded_postgres(obs, text);
    if server && !excluded {
        return Some(Assignment::Match {
            profile: Profile::Postgresql,
            reason: "CPE postgresql:postgresql bezeichnet den PostgreSQL-Server".into(),
            explicit_temurin: false,
        });
    }
    if server && excluded {
        return Some(Assignment::Open {
            reason: "Server-CPE und ausgeschlossenes Produkt stehen nebeneinander".into(),
        });
    }
    if excluded {
        return None;
    }
    if contains_word(text, "postgresql") && looks_like_server_text(text) {
        return Some(Assignment::Match {
            profile: Profile::Postgresql,
            reason: "Der Text benennt den PostgreSQL-Server ohne entgegenstehendes Produkt".into(),
            explicit_temurin: false,
        });
    }
    None
}

fn excluded_postgres(obs: &Observation, text: &str) -> bool {
    let excluded_product = obs.cpes.iter().any(|c| {
        let p = c.product.as_str();
        matches!(
            p,
            "postgresql_jdbc" | "pgjdbc" | "psycopg2" | "npgsql" | "pgbouncer" | "citus"
        ) || p.contains("jdbc")
    });
    let cloud = text.contains("amazon rds")
        || text.contains("cloud sql")
        || text.contains("azure database for postgresql")
        || obs.cpes.iter().any(|c| {
            matches!(c.vendor.as_str(), "amazon" | "google" | "microsoft")
                && (c.product.contains("rds")
                    || c.product.contains("cloud_sql")
                    || c.product.contains("azure"))
        });
    let driver = text.contains("jdbc driver")
        || text.contains("psycopg")
        || contains_word(text, "pgbouncer");
    excluded_product || cloud || driver
}

fn looks_like_server_text(text: &str) -> bool {
    text.contains("postgresql server")
        || text.contains("core server")
        || text.contains("versions before postgresql")
        || text.contains("in postgresql before")
}

fn contains_word(hay: &str, word: &str) -> bool {
    hay.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == word)
}

pub fn choose_vendor_url<'a>(
    cve_id: &str,
    references: &'a [String],
    allow: &[VendorAllow],
) -> Option<&'a str> {
    let mut best: Option<(u8, String, &'a str)> = None;
    for reference in references {
        let Ok(url) = crate::urlcanon::canonical_url(reference) else {
            continue;
        };
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let path = url.path().to_string();
        let allowed = allow.iter().any(|rule| {
            host == rule.host.to_ascii_lowercase() && path_allowed(&path, &rule.path_prefix)
        });
        if !allowed {
            continue;
        }
        let tier = if path
            .to_ascii_lowercase()
            .contains(&cve_id.to_ascii_lowercase())
        {
            0
        } else {
            1
        };
        let canonical = url.to_string();
        let replace = match &best {
            None => true,
            Some((best_tier, best_url, _)) => {
                tier < *best_tier || (tier == *best_tier && canonical < *best_url)
            }
        };
        if replace {
            best = Some((tier, canonical, reference.as_str()));
        }
    }
    best.map(|(_, _, original)| original)
}

pub fn path_allowed(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

pub fn parse_cpe(criteria: &str) -> Option<(String, String, String)> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = criteria.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            }
        } else if ch == ':' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    if parts.len() >= 6 && parts[0] == "cpe" && parts[1] == "2.3" {
        Some((
            parts[3].to_ascii_lowercase(),
            parts[4].to_ascii_lowercase(),
            parts[5].clone(),
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(description: &str, cpes: Vec<CpeHit>) -> Observation {
        Observation {
            cve_id: "CVE-2024-0001".into(),
            vuln_status: "Analyzed".into(),
            description: description.into(),
            cpes,
            references: vec![],
        }
    }

    fn cpe(vendor: &str, product: &str) -> CpeHit {
        CpeHit {
            vendor: vendor.into(),
            product: product.into(),
            version: "*".into(),
            vulnerable: true,
            version_start_including: None,
            version_start_excluding: None,
            version_end_including: None,
            version_end_excluding: None,
        }
    }

    #[test]
    fn javascript_and_maven_are_out() {
        assert!(matches!(
            assign(&obs(
                "Remote code execution in the JavaScript runtime",
                vec![]
            )),
            Assignment::Out
        ));
        assert!(matches!(
            assign(&obs(
                "Apache Maven dependency confusion",
                vec![cpe("apache", "maven")]
            )),
            Assignment::Out
        ));
    }

    #[test]
    fn openjdk_does_not_imply_temurin() {
        let found = assign(&obs(
            "Vulnerability in OpenJDK",
            vec![cpe("oracle", "openjdk")],
        ));
        match found {
            Assignment::Match {
                profile: Profile::Java,
                explicit_temurin: false,
                ..
            } => {}
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn temurin_is_explicit() {
        let found = assign(&obs("Eclipse Temurin 17.0.13 is affected", vec![]));
        assert!(found.explicit_temurin());
    }

    #[test]
    fn moby_needs_desktop() {
        assert!(matches!(
            assign(&obs(
                "Moby engine authorization bypass",
                vec![cpe("mobyproject", "moby")]
            )),
            Assignment::Out
        ));
        assert!(matches!(
            assign(&obs(
                "Moby issue affects Docker Desktop on Windows",
                vec![cpe("mobyproject", "moby")]
            )),
            Assignment::Match {
                profile: Profile::Docker,
                ..
            }
        ));
    }

    #[test]
    fn postgres_server_matches_and_jdbc_does_not() {
        assert!(matches!(
            assign(&obs("core server", vec![cpe("postgresql", "postgresql")])),
            Assignment::Match {
                profile: Profile::Postgresql,
                ..
            }
        ));
        assert!(matches!(
            assign(&obs(
                "JDBC driver flaw",
                vec![cpe("postgresql", "postgresql_jdbc")]
            )),
            Assignment::Out
        ));
        assert!(matches!(
            assign(&obs("Amazon RDS for PostgreSQL encryption gap", vec![])),
            Assignment::Out
        ));
    }

    #[test]
    fn unclear_postgres_stays_open() {
        assert!(matches!(
            assign(&obs(
                "ExampleApp may mis-handle PostgreSQL error text",
                vec![]
            )),
            Assignment::Open { .. }
        ));
    }
}
