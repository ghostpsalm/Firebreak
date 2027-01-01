//! #93: what `export_csv` writes for each kind of rule. Kept beside
//! `pipeline.rs` rather than inline so a mutation of the export never lands
//! in the test's own file.

use super::*;

fn csv_row(name: &str, hits: ui::Hits) -> ui::RuleRow {
    let rule: crate::model::RuleInfo = serde_json::from_str(&format!(
        r#"{{"Name":"{name}","DisplayName":"{name}","Enabled":"True","Direction":"Inbound",
            "Action":"Allow","Profile":"Private","Protocol":"TCP","LocalPort":"22"}}"#
    ))
    .unwrap();
    ui::RuleRow {
        target_enabled: true,
        target_scopes: crate::model::ScopeSet::default(),
        rule,
        hits,
        flags: Vec::new(),
        seen_apps: Vec::new(),
        listening: Vec::new(),
        reviewed: ui::ReviewState::No,
    }
}

/// What `export_csv` writes for `rows`.
fn exported(tag: &str, rows: &[ui::RuleRow]) -> String {
    let path = std::env::temp_dir().join(format!("fb-csv-{tag}-{}.csv", std::process::id()));
    export_csv(rows, &path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    text
}

/// The count cells of the exported row named `name`, keyed by header.
fn csv_counts(text: &str, name: &str) -> Vec<(String, String)> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split(',').collect();
    let line = lines
        .find(|l| l.starts_with(&format!("{name},")))
        .unwrap_or_else(|| panic!("{name} not exported"));
    let cells: Vec<&str> = line.split(',').collect();
    assert_eq!(cells.len(), header.len(), "{line}");
    const COUNTS: [&str; 6] = [
        "Allow",
        "Block",
        "Domain(A/B)",
        "Private(A/B)",
        "Public(A/B)",
        "DistinctPeers",
    ];
    header
        .iter()
        .zip(cells)
        .filter(|(h, _)| COUNTS.contains(h))
        .map(|(h, c)| (h.to_string(), c.to_string()))
        .collect()
}

fn counts(cells: [&str; 6]) -> Vec<(String, String)> {
    [
        "Allow",
        "Block",
        "Domain(A/B)",
        "Private(A/B)",
        "Public(A/B)",
        "DistinctPeers",
    ]
    .iter()
    .zip(cells)
    .map(|(h, c)| (h.to_string(), c.to_string()))
    .collect()
}

/// #93: a 0 in the export reads as "measured, never matched" — the list
/// rules get deleted from. A rule nobody measured leaves every count
/// cell blank, profiles and peers included.
#[test]
fn an_unmeasured_rule_exports_blank_counts_not_zero() {
    let r = csv_row("uncounted", ui::Hits::Unmeasured);
    assert!(!r.is_zero_hit(), "unknown is not a disable candidate");
    let text = exported("uncounted", &[r]);
    assert_eq!(csv_counts(&text, "uncounted"), counts([""; 6]));
}

/// Measured and found idle: zeros, and still a disable candidate.
#[test]
fn a_rule_measured_at_zero_exports_zeros() {
    let r = csv_row("idle", ui::Hits::Measured(None));
    assert!(r.is_zero_hit());
    let text = exported("idle", &[r]);
    assert_eq!(
        csv_counts(&text, "idle"),
        counts(["0", "0", "0/0", "0/0", "0/0", "0"])
    );
}

/// A rule with traffic exports its real numbers; a profile it saw no
/// traffic on is 0/0.
#[test]
fn a_rule_with_hits_exports_its_numbers() {
    let r = csv_row(
        "busy",
        ui::Hits::Measured(Some(RuleUsage {
            rule_id: "busy".into(),
            allow_count: 40,
            block_count: 2,
            distinct_peers: 5,
            by_profile: vec![("Domain".into(), 30, 2), ("Public".into(), 10, 0)],
            ..RuleUsage::default()
        })),
    );
    assert!(!r.is_zero_hit());
    let text = exported("busy", &[r]);
    assert_eq!(
        csv_counts(&text, "busy"),
        counts(["40", "2", "30/2", "0/0", "10/0", "5"])
    );
}
