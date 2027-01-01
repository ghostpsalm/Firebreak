//! #67: the header's collection state and the drawer's evidence count come
//! from one answer and cannot contradict each other. Kept beside `paint.rs`
//! rather than inline so a mutation of the painting never lands in the
//! test's own file.

use super::review_tests::painted;
use super::*;
use crate::model::RuleUsage;
use crate::ui::review_tests::row;
use crate::ui::AuditContext;

/// A live window, auditing off, with the first rule open in the drawer.
fn stopped_app(usage: Option<RuleUsage>, events_processed: u64) -> App {
    let mut r = row("Rule-mDNS");
    r.hits = crate::ui::Hits::Measured(usage);
    let mut app = App::new_ready(
        vec![r],
        AuditContext {
            auditing_active: false,
            events_processed,
            ..AuditContext::default()
        },
        Vec::new(),
        Vec::new(),
    );
    app.selected = Some(0);
    app
}

fn allowed(n: i64) -> Option<RuleUsage> {
    Some(RuleUsage {
        allow_count: n,
        ..RuleUsage::default()
    })
}

const NEVER: &str = "No usage data has ever been collected";
const KEPT: &str = "Evidence from an earlier collection is kept";
const NO_EVIDENCE: &str = "No usage evidence collected yet.";

#[test]
fn stored_evidence_with_auditing_off_is_named_in_the_header() {
    // the reported case: nothing read this run, 153 hits in the store
    let mut app = stopped_app(allowed(153), 0);
    let texts = painted(&mut app, header);
    assert!(
        !texts.iter().any(|t| t == NEVER),
        "header denies evidence the drawer shows: {texts:?}"
    );
    assert!(texts.iter().any(|t| t == KEPT), "header: {texts:?}");
    let texts = painted(&mut app, detail_panel);
    assert!(
        texts.iter().any(|t| t == "Evidence — 153 connections"),
        "drawer: {texts:?}"
    );
}

#[test]
fn nothing_ingested_shows_no_count_in_the_drawer() {
    // the acceptance case: auditing off, nothing ingested
    let mut app = stopped_app(None, 0);
    let texts = painted(&mut app, header);
    assert!(texts.iter().any(|t| t == NEVER), "header: {texts:?}");
    let texts = painted(&mut app, detail_panel);
    assert!(
        !texts.iter().any(|t| t.starts_with("Evidence —")),
        "drawer shows a count with nothing collected: {texts:?}"
    );
    assert!(texts.iter().any(|t| t == NO_EVIDENCE), "drawer: {texts:?}");
}

#[test]
fn a_zero_with_nothing_measured_is_not_shown_as_a_count() {
    // Linux and bundle rows carry Some(0) for a measured rule
    let mut app = stopped_app(allowed(0), 0);
    let texts = painted(&mut app, header);
    assert!(texts.iter().any(|t| t == NEVER), "header: {texts:?}");
    let texts = painted(&mut app, detail_panel);
    assert!(
        !texts.iter().any(|t| t.starts_with("Evidence —")),
        "drawer shows a measured zero with nothing measured: {texts:?}"
    );
    assert!(texts.iter().any(|t| t == NO_EVIDENCE), "drawer: {texts:?}");

    // control: while collecting, the same zero is a real measurement
    app.ctx_info.auditing_active = true;
    let texts = painted(&mut app, detail_panel);
    assert!(
        texts.iter().any(|t| t == "Evidence — 0 connections"),
        "control lacks the count: {texts:?}"
    );
}

#[test]
fn a_run_total_is_still_stated_after_stopping() {
    let mut app = stopped_app(None, 12);
    let texts = painted(&mut app, header);
    let want = format!("12 {} collected before it stopped", measured_noun());
    assert!(texts.contains(&want), "header: {texts:?}");
    assert!(!texts.iter().any(|t| t == NEVER), "header: {texts:?}");
}
