//! The scriptable command surface (#32): `status`, `rules` and the `--json`
//! forms of `status`, `rules` and `report`. The other commands (`enable`,
//! `restore`, `report`, `collect`, `review`) are names for the long-standing
//! flags, and `main` maps them onto those flags as it parses.
//!
//! Everything here formats data it is handed and does no I/O, so both
//! platforms' output is assertable from either host. Two rules carried over
//! from the GUI hold here too:
//!
//! * **Unknown is not zero.** A rule nobody could count prints `?` and
//!   serialises as `null`. Zero is the list someone works through deleting
//!   rules from.
//! * **The default-policy row is not a rule.** It is left out of every
//!   listing. `report --json` states it once, as `default_inbound`.

use crate::pipeline::AnalysisResult;
use crate::ui::{Hits, RuleRow};
use serde::Serialize;
use serde_json::{json, Value};

/// Exit status of `status` and `report` on a host that is not collecting, so
/// a script can tell "here is the answer" from "this answer cannot grow".
pub const EXIT_NOT_COLLECTING: i32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "in" | "inbound" => Some(Self::In),
            "out" | "outbound" => Some(Self::Out),
            _ => None,
        }
    }

    fn matches(self, direction: &str) -> bool {
        let d = direction.to_ascii_lowercase();
        match self {
            Self::In => d.starts_with("in"),
            Self::Out => d.starts_with("out"),
        }
    }
}

/// `rules` filters. Each one narrows the list, and they combine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesFilter {
    /// The disable candidates only: enabled, measured, never matched. This is
    /// the same predicate the report's zero-hit list uses.
    pub unused: bool,
    pub direction: Option<Direction>,
    pub enabled: bool,
}

impl RulesFilter {
    fn keeps(&self, r: &RuleRow) -> bool {
        (!self.unused || (r.is_zero_hit() && r.rule.is_enabled()))
            && self.direction.is_none_or(|d| d.matches(&r.rule.direction))
            && (!self.enabled || r.rule.is_enabled())
    }
}

/// The rows a listing may show, in a stable order: most hits first, then
/// unknown, then by name. The synthetic default-policy row never appears.
fn listed<'a>(rows: &'a [RuleRow], filter: &RulesFilter) -> Vec<&'a RuleRow> {
    let mut out: Vec<&RuleRow> = rows
        .iter()
        .filter(|r| !r.is_default_policy() && filter.keeps(r))
        .collect();
    out.sort_by(|a, b| {
        b.total_hits()
            .cmp(&a.total_hits())
            .then_with(|| a.rule.display_name.cmp(&b.rule.display_name))
    });
    out
}

/// One rule per line, columns separated by two spaces and padded, so the
/// output reads in a terminal and splits on whitespace in a script. The name
/// is last because it is the only column that can contain spaces.
pub fn rules_text(rows: &[RuleRow], filter: &RulesFilter) -> String {
    use std::fmt::Write as _;
    let rows = listed(rows, filter);
    let mut out = format!(
        "{:>9}  {:<8}  {:<9}  {:<6}  {:<14}  NAME\n",
        "HITS", "ENABLED", "DIRECTION", "ACTION", "SOURCE"
    );
    for r in &rows {
        let _ = writeln!(
            out,
            "{:>9}  {:<8}  {:<9}  {:<6}  {:<14}  {}",
            r.total_hits()
                .map_or_else(|| "?".to_string(), |h| h.to_string()),
            if r.rule.is_enabled() { "yes" } else { "no" },
            r.rule.direction,
            r.rule.action,
            r.rule.source_label(),
            r.rule.display_name
        );
    }
    let _ = writeln!(out, "{} rules", rows.len());
    out
}

/// One rule as JSON. The field set is pinned by a test. Adding to it is
/// fine, but renaming or removing a field breaks every script that reads it.
#[derive(Serialize)]
struct RuleJson<'a> {
    name: &'a str,
    display_name: &'a str,
    direction: &'a str,
    action: &'a str,
    enabled: bool,
    scope: &'a str,
    source: String,
    /// `null` when the rule could not be measured, never `0`.
    hits: Option<i64>,
    allow: Option<i64>,
    block: Option<i64>,
    last_seen: Option<&'a str>,
}

fn rule_json(r: &RuleRow) -> RuleJson<'_> {
    let (allow, block, last_seen) = match &r.hits {
        Hits::Unmeasured => (None, None, None),
        Hits::Measured(None) => (Some(0), Some(0), None),
        Hits::Measured(Some(u)) => (
            Some(u.allow_count),
            Some(u.block_count),
            u.last_seen.as_deref(),
        ),
    };
    RuleJson {
        name: &r.rule.name,
        display_name: &r.rule.display_name,
        direction: &r.rule.direction,
        action: &r.rule.action,
        enabled: r.rule.is_enabled(),
        scope: &r.rule.profile,
        source: r.rule.source_label(),
        hits: r.total_hits(),
        allow,
        block,
        last_seen,
    }
}

pub fn rules_json(rows: &[RuleRow], filter: &RulesFilter) -> Value {
    json!(listed(rows, filter)
        .into_iter()
        .map(rule_json)
        .collect::<Vec<_>>())
}

/// `report --json`: the whole analysis as one document.
pub fn report_json(result: &AnalysisResult, collecting: bool) -> Value {
    let ctx = &result.ctx;
    json!({
        "host": ctx.hostname,
        "backend": ctx.backend,
        "collecting": collecting,
        "collection_started": ctx.collection_started,
        "last_ingest": ctx.last_ingest,
        "default_inbound": ctx.default_inbound.as_ref().map(|d| json!({
            "verdict": d.headline,
            "detail": d.detail,
        })),
        "events_processed": ctx.events_processed,
        "unattributed_events": ctx.unmatched_events,
        "rules": rules_json(&result.rows, &RulesFilter::default()),
    })
}

/// What `status` reports. Assembled by `main` from the platform's own
/// sources. Every field is something a script can act on.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub platform: &'static str,
    pub backend: String,
    /// `Some(false)` is a definite "not collecting". `None` means the state
    /// could not be read. That is reported as unknown, never as off: off
    /// tells someone to enable something that may already be on.
    pub collecting: Option<bool>,
    pub collection_started: Option<String>,
    pub last_ingest: Option<String>,
    pub db_path: String,
    /// Firebreak enabled collection and has not restored it. On Windows,
    /// that together with `collecting == Some(false)` means something else
    /// turned auditing off, most likely Group Policy on refresh.
    pub enabled_by_firebreak: bool,
}

impl Status {
    /// The explanation a reader needs when the state is surprising, if any.
    pub fn warning(&self) -> Option<&'static str> {
        match (self.collecting, self.enabled_by_firebreak) {
            (Some(false), true) => Some(
                "Firebreak enabled collection here and it has not been restored, but it is \
                 off now. On a domain-joined Windows host, Group Policy most likely reset \
                 the audit policy on refresh: check the Advanced Audit Policy in the \
                 applicable GPO, or run `firebreak enable` again.",
            ),
            (Some(false), false) => Some("Not collecting. Start with: firebreak enable"),
            (None, _) => Some("Could not read the collection state on this host."),
            _ => None,
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.collecting == Some(true) {
            0
        } else {
            EXIT_NOT_COLLECTING
        }
    }

    pub fn text(&self) -> String {
        let yes_no = |b: Option<bool>| match b {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let or_dash = |s: &Option<String>| s.clone().unwrap_or_else(|| "—".into());
        let mut out = format!(
            "Firebreak {} ({})\n\
             backend:            {}\n\
             collecting:         {}\n\
             collection started: {}\n\
             last ingest:        {}\n\
             database:           {}\n",
            self.version,
            self.platform,
            self.backend,
            yes_no(self.collecting),
            or_dash(&self.collection_started),
            or_dash(&self.last_ingest),
            self.db_path,
        );
        if let Some(w) = self.warning() {
            out.push_str(&format!("\n{w}\n"));
        }
        out
    }

    pub fn json(&self) -> Value {
        let mut v = serde_json::to_value(self).expect("Status serialises");
        v["warning"] = json!(self.warning());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RuleInfo, RuleUsage};

    fn rule(name: &str, direction: &str, enabled: bool, source_type: Option<&str>) -> RuleInfo {
        RuleInfo {
            name: format!("id-{name}"),
            display_name: name.into(),
            description: None,
            enabled: if enabled { "True" } else { "False" }.into(),
            direction: direction.into(),
            action: "Allow".into(),
            profile: "Any".into(),
            group: None,
            program: None,
            protocol: None,
            local_port: None,
            remote_port: None,
            service: None,
            remote_address: None,
            policy_source: None,
            policy_source_type: source_type.map(str::to_string),
        }
    }

    /// `hits`: `None` = could not be measured, `Some(n)` = n allows.
    fn row(rule: RuleInfo, hits: Option<i64>) -> RuleRow {
        RuleRow {
            target_enabled: rule.is_enabled(),
            target_scopes: crate::model::ScopeSet::default(),
            hits: match hits {
                None => Hits::Unmeasured,
                Some(h) => Hits::Measured((h > 0).then(|| RuleUsage {
                    rule_id: rule.name.clone(),
                    allow_count: h,
                    last_seen: Some("2026-12-01T00:00:00Z".into()),
                    ..Default::default()
                })),
            },
            rule,
            flags: Vec::new(),
            seen_apps: Vec::new(),
            listening: Vec::new(),
            reviewed: crate::ui::ReviewState::No,
        }
    }

    fn fixture() -> Vec<RuleRow> {
        vec![
            row(rule("ssh", "Inbound", true, None), Some(40)),
            row(rule("rdp", "Inbound", true, None), Some(0)),
            row(rule("old-thing", "Inbound", false, None), Some(0)),
            row(rule("dns-out", "Outbound", true, None), Some(7)),
            row(rule("rich-rule", "Inbound", true, None), None),
            row(
                rule(
                    "everything else",
                    "Inbound",
                    true,
                    Some(RuleInfo::SOURCE_TYPE_DEFAULT),
                ),
                None,
            ),
        ]
    }

    fn names(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|r| r["display_name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn listing_sorts_by_hits_puts_unknown_last_and_never_lists_the_default_row() {
        assert_eq!(
            names(&rules_json(&fixture(), &RulesFilter::default())),
            ["ssh", "dns-out", "old-thing", "rdp", "rich-rule"]
        );
    }

    #[test]
    fn unknown_hits_are_null_and_question_marks_never_zero() {
        let v = rules_json(&fixture(), &RulesFilter::default());
        let rich = v
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["display_name"] == "rich-rule")
            .unwrap();
        assert!(rich["hits"].is_null() && rich["allow"].is_null() && rich["block"].is_null());
        let rdp = v
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["display_name"] == "rdp")
            .unwrap();
        assert_eq!(rdp["hits"], 0, "measured and never matched is a real zero");

        let text = rules_text(&fixture(), &RulesFilter::default());
        let line = text.lines().find(|l| l.ends_with("rich-rule")).unwrap();
        assert_eq!(line.split_whitespace().next(), Some("?"), "{line}");
    }

    #[test]
    fn unused_is_the_reports_disable_candidate_list() {
        let f = RulesFilter {
            unused: true,
            ..Default::default()
        };
        // not old-thing (already disabled), not rich-rule (unknown), not
        // the default row (not a rule)
        assert_eq!(names(&rules_json(&fixture(), &f)), ["rdp"]);
    }

    #[test]
    fn direction_and_enabled_filters_combine() {
        let f = RulesFilter {
            direction: Some(Direction::In),
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            names(&rules_json(&fixture(), &f)),
            ["ssh", "rdp", "rich-rule"]
        );
        let out = RulesFilter {
            direction: Some(Direction::Out),
            ..Default::default()
        };
        assert_eq!(names(&rules_json(&fixture(), &out)), ["dns-out"]);
    }

    #[test]
    fn direction_parses_short_and_long_forms() {
        assert_eq!(Direction::parse("in"), Some(Direction::In));
        assert_eq!(Direction::parse("Outbound"), Some(Direction::Out));
        assert_eq!(Direction::parse("sideways"), None);
    }

    #[test]
    fn text_listing_has_a_header_a_row_per_rule_and_a_count() {
        let text = rules_text(&fixture(), &RulesFilter::default());
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].trim_start().starts_with("HITS"));
        assert_eq!(lines.len(), 1 + 5 + 1);
        assert_eq!(lines.last(), Some(&"5 rules"));
        let ssh: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(ssh, ["40", "yes", "Inbound", "Allow", "Local", "ssh"]);
    }

    /// Scripts read these names. A failure here means a field was renamed or
    /// dropped: update the README's CLI section along with the assertion.
    #[test]
    fn rule_json_shape_is_pinned() {
        let v = rules_json(&fixture(), &RulesFilter::default());
        let mut keys: Vec<&str> = v[0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "action",
                "allow",
                "block",
                "direction",
                "display_name",
                "enabled",
                "hits",
                "last_seen",
                "name",
                "scope",
                "source"
            ]
        );
    }

    #[test]
    fn report_json_states_the_default_verdict_once_and_lists_only_rules() {
        let result = AnalysisResult {
            rows: fixture(),
            ctx: crate::ui::AuditContext {
                hostname: "scutl01".into(),
                backend: "wfp".into(),
                default_inbound: Some(crate::ui::DefaultInbound {
                    headline: "Blocked".into(),
                    detail: "Domain: DefaultInboundAction is Block".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            unmatched: Vec::new(),
            listeners: Vec::new(),
        };
        let v = report_json(&result, false);
        assert_eq!(v["collecting"], false);
        assert_eq!(v["default_inbound"]["verdict"], "Blocked");
        assert_eq!(v["rules"].as_array().unwrap().len(), 5);
        assert!(!names(&v["rules"]).contains(&"everything else".to_string()));
    }

    fn status(collecting: Option<bool>, by_us: bool) -> Status {
        Status {
            version: "0.0.0",
            platform: "windows",
            backend: "wfp".into(),
            collecting,
            enabled_by_firebreak: by_us,
            db_path: "fb.db".into(),
            ..Default::default()
        }
    }

    #[test]
    fn status_exit_code_is_zero_only_when_definitely_collecting() {
        assert_eq!(status(Some(true), true).exit_code(), 0);
        assert_eq!(status(Some(false), false).exit_code(), EXIT_NOT_COLLECTING);
        assert_eq!(status(None, false).exit_code(), EXIT_NOT_COLLECTING);
    }

    #[test]
    fn status_names_group_policy_when_our_enable_was_undone() {
        let s = status(Some(false), true);
        assert!(s.warning().unwrap().contains("Group Policy"));
        assert!(s.text().contains("collecting:         no"));
        assert_eq!(
            s.json()["warning"].as_str(),
            s.warning(),
            "json and text say the same thing"
        );
        assert_eq!(status(Some(true), true).warning(), None);
        assert!(status(None, false).text().contains("unknown"));
    }
}
