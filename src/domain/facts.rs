use serde::{Deserialize, Serialize};

use super::watchlist::{Assignment, CpeHit, Observation, Profile};

pub const OWN_INSTALLATION: &str = "Offen. Installierte Version und Konfiguration sind unbekannt.";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VendorLine {
    pub affected: String,
    pub fixed_in: String,
    pub published: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorExtract {
    pub excerpt: String,
    pub title: String,
    pub lines: Vec<VendorLine>,
    pub mentions_row_security: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductLine {
    pub name: String,
    pub affected: String,
    pub fixed_in: String,
    pub fix_published: Option<String>,
    pub origin: String,
    pub vendor_fix: Option<String>,
    pub nvd_fix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeField {
    pub field: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Facts {
    pub cve_id: String,
    pub vuln_status: String,
    pub profile: String,
    pub profile_label: String,
    pub assignment_status: String,
    pub assignment_reason: String,
    pub product_lines: Vec<ProductLine>,
    pub conditions: Vec<String>,
    pub own_installation: String,
    pub withdrawn: bool,
    pub contradictions: Vec<String>,
    pub vendor_name: Option<String>,
    pub vendor_url: Option<String>,
    pub nvd_detail_url: String,
    pub references: Vec<String>,
    pub description_en: String,
    pub vendor_check: String,
}

pub struct FactInput<'a> {
    pub observation: &'a Observation,
    pub assignment: &'a Assignment,
    pub vendor: Option<&'a VendorExtract>,
    pub vendor_name: Option<String>,
    pub vendor_url: Option<String>,
    pub vendor_failed: bool,
}

pub fn build_facts(input: FactInput<'_>) -> Facts {
    let assignment = input.assignment;
    let withdrawn = input
        .observation
        .vuln_status
        .eq_ignore_ascii_case("rejected");
    let profile = assignment.profile();
    let mut conditions = Vec::new();
    if let Some(vendor) = input.vendor {
        if vendor.mentions_row_security {
            conditions.push("bei eingesetzten Richtlinien für Zeilensicherheit".to_string());
        }
    } else if input
        .observation
        .description
        .to_ascii_lowercase()
        .contains("row security")
        || input
            .observation
            .description
            .to_ascii_lowercase()
            .contains("row-level security")
    {
        conditions.push("bei eingesetzten Richtlinien für Zeilensicherheit".to_string());
    }
    let vendor_check = if input.vendor_failed {
        conditions.push("Herstellerabgleich offen".to_string());
        "offen".to_string()
    } else if input.vendor.is_some() {
        "belegt".to_string()
    } else {
        "nicht vorhanden".to_string()
    };

    let product_lines =
        if let (Some(profile), false) = (profile, matches!(assignment, Assignment::Open { .. })) {
            merge_lines(
                profile,
                assignment.explicit_temurin(),
                input.vendor.map(|v| v.lines.as_slice()).unwrap_or(&[]),
                &input.observation.cpes,
            )
        } else {
            vec![ProductLine {
                name: profile
                    .map(Profile::label)
                    .unwrap_or("Zuordnung offen")
                    .to_string(),
                affected: "offen".into(),
                fixed_in: "offen".into(),
                fix_published: None,
                origin: "offen".into(),
                vendor_fix: None,
                nvd_fix: None,
            }]
        };

    let contradictions = product_lines
        .iter()
        .filter(|line| line.origin == "widersprüchlich")
        .map(|line| {
            format!(
                "{}: Hersteller {}, NVD {}",
                line.name,
                line.vendor_fix.as_deref().unwrap_or("nicht angegeben"),
                line.nvd_fix.as_deref().unwrap_or("nicht angegeben")
            )
        })
        .collect::<Vec<_>>();

    let mut references = input.observation.references.clone();
    references.sort();
    references.dedup();

    Facts {
        cve_id: input.observation.cve_id.clone(),
        vuln_status: input.observation.vuln_status.clone(),
        profile: profile.map(Profile::as_str).unwrap_or("offen").to_string(),
        profile_label: profile
            .map(Profile::label)
            .unwrap_or("Zuordnung offen")
            .to_string(),
        assignment_status: assignment.status_label().to_string(),
        assignment_reason: assignment.reason().to_string(),
        product_lines,
        conditions,
        own_installation: OWN_INSTALLATION.to_string(),
        withdrawn,
        contradictions,
        vendor_name: input.vendor_name,
        vendor_url: input.vendor_url,
        nvd_detail_url: format!(
            "https://nvd.nist.gov/vuln/detail/{}",
            input.observation.cve_id
        ),
        references,
        description_en: input.observation.description.clone(),
        vendor_check,
    }
}

fn merge_lines(
    profile: Profile,
    explicit_temurin: bool,
    vendor_lines: &[VendorLine],
    cpes: &[CpeHit],
) -> Vec<ProductLine> {
    let mut lines: Vec<ProductLine> = vendor_lines
        .iter()
        .map(|line| vendor_to_line(profile, explicit_temurin, line))
        .collect();
    for cpe in cpes
        .iter()
        .filter(|c| c.vulnerable && cpe_matches_profile(profile, c))
    {
        let Some(nvd_fix) = cpe
            .version_end_excluding
            .clone()
            .or_else(|| cpe.version_end_including.clone())
        else {
            continue;
        };
        let major = major_of(cpe.version_start_including.as_deref().unwrap_or(&nvd_fix));
        if let Some(existing) = lines
            .iter_mut()
            .find(|line| same_line(&line.name, &major, &nvd_fix))
        {
            existing.nvd_fix = Some(nvd_fix.clone());
            if let Some(vendor_fix) = &existing.vendor_fix {
                if !same_fix(vendor_fix, &nvd_fix) {
                    existing.origin = "widersprüchlich".into();
                    existing.fixed_in = "widersprüchlich".into();
                }
            }
        } else {
            lines.push(nvd_line(profile, explicit_temurin, &major, &nvd_fix));
        }
    }
    if profile == Profile::Java
        && !explicit_temurin
        && !lines.iter().any(|l| l.name.contains("Temurin"))
    {
        lines.push(ProductLine {
            name: "Eclipse Temurin".into(),
            affected: "nicht angegeben".into(),
            fixed_in: "nicht angegeben".into(),
            fix_published: None,
            origin: "nicht belegt".into(),
            vendor_fix: None,
            nvd_fix: None,
        });
    }
    if lines.is_empty() {
        lines.push(ProductLine {
            name: profile.label().to_string(),
            affected: "nicht angegeben".into(),
            fixed_in: "nicht angegeben".into(),
            fix_published: None,
            origin: "nicht angegeben".into(),
            vendor_fix: None,
            nvd_fix: None,
        });
    }
    lines
}

fn vendor_to_line(profile: Profile, explicit_temurin: bool, line: &VendorLine) -> ProductLine {
    let (name, affected) = if is_major(&line.affected) {
        let product = product_stem(profile, explicit_temurin);
        (
            format!("{product} {}", line.affected),
            format!("{}.x vor {}", line.affected, line.fixed_in),
        )
    } else {
        (line.affected.clone(), format!("vor {}", line.fixed_in))
    };
    ProductLine {
        name,
        affected,
        fixed_in: line.fixed_in.clone(),
        fix_published: line.published.clone(),
        origin: "Hersteller".into(),
        vendor_fix: Some(line.fixed_in.clone()),
        nvd_fix: None,
    }
}

fn nvd_line(profile: Profile, explicit_temurin: bool, major: &str, fix: &str) -> ProductLine {
    let name = if is_major(major) {
        format!("{} {major}", product_stem(profile, explicit_temurin))
    } else {
        profile.label().to_string()
    };
    let affected = if is_major(major) {
        format!("{major}.x vor {fix}")
    } else {
        format!("vor {fix}")
    };
    ProductLine {
        name,
        affected,
        fixed_in: fix.to_string(),
        fix_published: None,
        origin: "NVD".into(),
        vendor_fix: None,
        nvd_fix: Some(fix.to_string()),
    }
}

fn product_stem(profile: Profile, explicit_temurin: bool) -> &'static str {
    match profile {
        Profile::Postgresql => "PostgreSQL",
        Profile::Docker => "Docker Desktop",
        Profile::Java if explicit_temurin => "Eclipse Temurin",
        Profile::Java => "OpenJDK",
    }
}

fn cpe_matches_profile(profile: Profile, cpe: &CpeHit) -> bool {
    match profile {
        Profile::Postgresql => cpe.vendor == "postgresql" && cpe.product == "postgresql",
        Profile::Docker => {
            (cpe.vendor == "docker" && cpe.product == "docker_desktop")
                || (cpe.vendor == "docker"
                    && matches!(cpe.product.as_str(), "docker" | "docker_engine"))
                || (cpe.vendor == "mobyproject" && cpe.product == "moby")
        }
        Profile::Java => cpe.product == "openjdk" || cpe.product == "temurin",
    }
}

fn is_major(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit())
}

fn major_of(version: &str) -> String {
    let head = version
        .split(['.', 'u', '+', '-'])
        .next()
        .unwrap_or(version);
    if is_major(head) {
        head.to_string()
    } else {
        version.to_string()
    }
}

fn same_line(name: &str, major: &str, fix: &str) -> bool {
    name.ends_with(&format!(" {major}"))
        || name.contains(major) && fix.starts_with(&format!("{major}."))
        || name.contains(major) && fix.starts_with(&format!("{major}u"))
}

fn same_fix(left: &str, right: &str) -> bool {
    normalize_fix(left) == normalize_fix(right)
}

fn normalize_fix(value: &str) -> String {
    value.trim().trim_start_matches('v').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{CpeHit, Observation, Profile};

    #[test]
    fn postgres_vendor_line_16_matches_example() {
        let observation = Observation {
            cve_id: "CVE-2024-10976".into(),
            vuln_status: "Analyzed".into(),
            description: "row security policy".into(),
            cpes: vec![CpeHit {
                vendor: "postgresql".into(),
                product: "postgresql".into(),
                version: "*".into(),
                vulnerable: true,
                version_start_including: Some("16.0".into()),
                version_start_excluding: None,
                version_end_including: None,
                version_end_excluding: Some("16.5".into()),
            }],
            references: vec![],
        };
        let assignment = Assignment::Match {
            profile: Profile::Postgresql,
            reason: "test".into(),
            explicit_temurin: false,
        };
        let vendor = VendorExtract {
            excerpt: "row security".into(),
            title: "CVE-2024-10976".into(),
            lines: vec![VendorLine {
                affected: "16".into(),
                fixed_in: "16.5".into(),
                published: Some("2024-11-14".into()),
            }],
            mentions_row_security: true,
        };
        let facts = build_facts(FactInput {
            observation: &observation,
            assignment: &assignment,
            vendor: Some(&vendor),
            vendor_name: Some("PostgreSQL Global Development Group".into()),
            vendor_url: Some("https://www.postgresql.org/support/security/CVE-2024-10976/".into()),
            vendor_failed: false,
        });
        assert_eq!(facts.product_lines[0].name, "PostgreSQL 16");
        assert_eq!(facts.product_lines[0].affected, "16.x vor 16.5");
        assert_eq!(facts.product_lines[0].fixed_in, "16.5");
        assert_eq!(
            facts.product_lines[0].fix_published.as_deref(),
            Some("2024-11-14")
        );
        assert!(
            facts
                .conditions
                .iter()
                .any(|c| c.contains("Zeilensicherheit"))
        );
        assert!(facts.contradictions.is_empty());
        assert_eq!(facts.own_installation, OWN_INSTALLATION);
    }

    #[test]
    fn conflicting_fix_is_visible() {
        let observation = Observation {
            cve_id: "CVE-2099-0001".into(),
            vuln_status: "Analyzed".into(),
            description: "postgresql server".into(),
            cpes: vec![CpeHit {
                vendor: "postgresql".into(),
                product: "postgresql".into(),
                version: "*".into(),
                vulnerable: true,
                version_start_including: Some("16.0".into()),
                version_start_excluding: None,
                version_end_including: None,
                version_end_excluding: Some("16.4".into()),
            }],
            references: vec![],
        };
        let assignment = Assignment::Match {
            profile: Profile::Postgresql,
            reason: "test".into(),
            explicit_temurin: false,
        };
        let vendor = VendorExtract {
            excerpt: "x".into(),
            title: "t".into(),
            lines: vec![VendorLine {
                affected: "16".into(),
                fixed_in: "16.5".into(),
                published: Some("2024-11-14".into()),
            }],
            mentions_row_security: false,
        };
        let facts = build_facts(FactInput {
            observation: &observation,
            assignment: &assignment,
            vendor: Some(&vendor),
            vendor_name: None,
            vendor_url: None,
            vendor_failed: false,
        });
        assert_eq!(facts.product_lines[0].fixed_in, "widersprüchlich");
        assert_eq!(facts.contradictions.len(), 1);
    }
}
