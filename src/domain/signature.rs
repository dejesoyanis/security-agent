use serde_json::{Value, json};

use super::facts::{ChangeField, Facts};
use crate::hash::sha256_hex;

pub fn content_signature(facts: &Facts, nvd_hash: &str, vendor_hash: Option<&str>) -> String {
    sha256_hex(canonical_material(facts, nvd_hash, vendor_hash).as_bytes())
}

pub fn diff_facts(
    previous: &Facts,
    next: &Facts,
    previous_nvd: &str,
    next_nvd: &str,
    previous_vendor: Option<&str>,
    next_vendor: Option<&str>,
) -> Vec<ChangeField> {
    let mut changes = Vec::new();
    if previous.withdrawn != next.withdrawn && next.withdrawn {
        changes.push(ChangeField {
            field: "Zurückgezogen".into(),
            old_value: previous.vuln_status.clone(),
            new_value: next.vuln_status.clone(),
        });
    }
    if previous.vuln_status != next.vuln_status && !next.withdrawn {
        changes.push(ChangeField {
            field: "Status".into(),
            old_value: previous.vuln_status.clone(),
            new_value: next.vuln_status.clone(),
        });
    }
    if previous.assignment_status != next.assignment_status {
        changes.push(ChangeField {
            field: "Zuordnung".into(),
            old_value: previous.assignment_status.clone(),
            new_value: next.assignment_status.clone(),
        });
    }
    let mut names: Vec<&str> = previous
        .product_lines
        .iter()
        .map(|line| line.name.as_str())
        .chain(next.product_lines.iter().map(|line| line.name.as_str()))
        .collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        let old = previous.product_lines.iter().find(|line| line.name == name);
        let new = next.product_lines.iter().find(|line| line.name == name);
        let old_fix = old
            .map(|line| line.fixed_in.as_str())
            .unwrap_or("nicht angegeben");
        let new_fix = new
            .map(|line| line.fixed_in.as_str())
            .unwrap_or("nicht angegeben");
        if old_fix != new_fix {
            changes.push(ChangeField {
                field: format!("Fixstand {name}"),
                old_value: old_fix.to_string(),
                new_value: new_fix.to_string(),
            });
        }
        let old_affected = old
            .map(|line| line.affected.as_str())
            .unwrap_or("nicht angegeben");
        let new_affected = new
            .map(|line| line.affected.as_str())
            .unwrap_or("nicht angegeben");
        if old_affected != new_affected {
            changes.push(ChangeField {
                field: format!("Betroffener Bereich {name}"),
                old_value: old_affected.to_string(),
                new_value: new_affected.to_string(),
            });
        }
    }
    if previous.conditions != next.conditions {
        changes.push(ChangeField {
            field: "Bedingungen".into(),
            old_value: previous.conditions.join("; "),
            new_value: next.conditions.join("; "),
        });
    }
    if previous_nvd != next_nvd || previous_vendor != next_vendor {
        let only_text = changes.is_empty();
        changes.push(ChangeField {
            field: if only_text {
                "Fundstelle".into()
            } else {
                "Belegtext".into()
            },
            old_value: "vorheriger Beleg".into(),
            new_value: "aktualisierte Fundstelle".into(),
        });
    }
    changes
}

fn canonical_material(facts: &Facts, nvd_hash: &str, vendor_hash: Option<&str>) -> String {
    let mut lines: Vec<Value> = facts
        .product_lines
        .iter()
        .map(|line| {
            json!({
                "affected": line.affected,
                "fixed_in": line.fixed_in,
                "name": line.name,
                "nvd_fix": line.nvd_fix,
                "origin": line.origin,
                "vendor_fix": line.vendor_fix,
            })
        })
        .collect();
    lines.sort_by_key(|value| value.to_string());
    let mut conditions = facts.conditions.clone();
    conditions.sort();
    let mut references = facts.references.clone();
    references.sort();
    let mut contradictions = facts.contradictions.clone();
    contradictions.sort();
    let value = json!({
        "assignment_status": facts.assignment_status,
        "conditions": conditions,
        "contradictions": contradictions,
        "cve_id": facts.cve_id,
        "nvd_hash": nvd_hash,
        "product_lines": lines,
        "profile": facts.profile,
        "references": references,
        "vendor_hash": vendor_hash,
        "vuln_status": facts.vuln_status,
        "withdrawn": facts.withdrawn,
    });
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::facts::ProductLine;

    fn facts(fix: &str) -> Facts {
        Facts {
            cve_id: "CVE-1".into(),
            vuln_status: "Analyzed".into(),
            profile: "postgresql".into(),
            profile_label: "PostgreSQL".into(),
            assignment_status: "zugeordnet".into(),
            assignment_reason: "x".into(),
            product_lines: vec![ProductLine {
                name: "PostgreSQL 16".into(),
                affected: format!("16.x vor {fix}"),
                fixed_in: fix.into(),
                fix_published: None,
                origin: "Hersteller".into(),
                vendor_fix: Some(fix.into()),
                nvd_fix: Some(fix.into()),
            }],
            conditions: vec![],
            own_installation: "offen".into(),
            withdrawn: false,
            contradictions: vec![],
            vendor_name: None,
            vendor_url: None,
            nvd_detail_url: "https://nvd.nist.gov/vuln/detail/CVE-1".into(),
            references: vec![],
            description_en: "a".into(),
            vendor_check: "belegt".into(),
        }
    }

    #[test]
    fn same_content_keeps_signature_and_return_creates_three() {
        let a = facts("16.5");
        let b = facts("16.6");
        let sig_a = content_signature(&a, "n", Some("v"));
        let sig_b = content_signature(&b, "n", Some("v"));
        let sig_a2 = content_signature(&a, "n", Some("v"));
        assert_eq!(sig_a, sig_a2);
        assert_ne!(sig_a, sig_b);
        assert!(!diff_facts(&a, &b, "n", "n", Some("v"), Some("v")).is_empty());
        assert!(diff_facts(&a, &a, "n", "n", Some("v"), Some("v")).is_empty());
    }
}
