//! #61: a review window cannot stage, plan, apply, stop or mark anything.
//! Kept beside `ui.rs` rather than inline so a mutation of the guards under
//! test never lands in the test's own file.

use super::*;

/// An enabled, editable inbound rule that the LLMNR quick action matches.
pub(super) fn row(name: &str) -> RuleRow {
    let rule: RuleInfo = serde_json::from_str(&format!(
        r#"{{"Name":"{name}","DisplayName":"{name} (LLMNR-UDP-In)","Enabled":"True",
            "Direction":"Inbound","Action":"Allow","Profile":"Private","Protocol":"UDP",
            "LocalPort":"5355"}}"#
    ))
    .unwrap();
    // named outright: the host's vocabulary is empty on Linux, which would
    // leave no scope chip to click
    let vocab = crate::model::ScopeVocabulary::windows_profiles();
    RuleRow {
        target_enabled: rule.is_enabled(),
        target_scopes: crate::model::ScopeSet::from_rule(&rule, &vocab),
        rule,
        usage: None,
        flags: Vec::new(),
        seen_apps: Vec::new(),
        listening: Vec::new(),
        reviewed: ReviewState::No,
        hits_known: true,
    }
}

/// What `run_review` builds: a ready window over a bundle from elsewhere.
pub(super) fn review_app() -> App {
    let mut app = App::new_ready(
        vec![row("Rule-A")],
        AuditContext {
            auditing_active: true,
            ..AuditContext::default()
        },
        Vec::new(),
        Vec::new(),
    );
    app.review_source = Some("SVSPRB-WS (imported) collected 2026-12-25".into());
    assert!(app.read_only(), "fixture must be a review window");
    app
}

#[test]
fn start_apply_in_a_review_window_plans_and_runs_nothing() {
    let mut app = review_app();
    // as if a staged change had slipped past the row controls
    app.rows[0].target_enabled = false;
    assert!(
        app.planned_changes().is_empty(),
        "a review window produced an apply plan"
    );
    app.start_apply(&egui::Context::default());
    assert!(app.apply.is_none(), "a review window started an apply");
    assert!(
        app.status_error && !app.status.is_empty(),
        "the refusal must be said out loud, got {:?}",
        app.status
    );

    // control: the same staged row in a live window is a real plan
    app.review_source = None;
    assert_eq!(app.planned_changes().len(), 1, "control row must plan");
}

#[test]
fn row_controls_in_a_review_window_stage_nothing() {
    let mut app = review_app();
    let scopes_before = app.rows[0].target_scopes.clone();

    app.toggle_target_enabled(0);
    app.toggle_target_scope(0, "Private");
    assert!(app.rows[0].target_enabled, "checkbox staged a disable");
    assert!(
        app.rows[0].target_scopes == scopes_before,
        "scope chip staged a scope change"
    );

    // control: the same clicks stage in a live window
    app.review_source = None;
    app.toggle_target_enabled(0);
    app.toggle_target_scope(0, "Private");
    assert!(!app.rows[0].target_enabled, "control checkbox must stage");
    assert!(
        app.rows[0].target_scopes != scopes_before,
        "control chip must stage"
    );
}

#[test]
fn stop_and_reviewed_marks_do_nothing_in_a_review_window() {
    let mut app = review_app();
    app.stop_auditing(&egui::Context::default());
    assert!(
        app.status.is_empty(),
        "stop acted in a review window: {:?}",
        app.status
    );
    assert!(app.phase == Phase::Ready, "stop changed the phase");

    app.toggle_reviewed(0);
    assert!(
        matches!(app.rows[0].reviewed, ReviewState::No),
        "a review window wrote a reviewed mark"
    );
}

#[test]
fn quick_actions_stage_nothing_in_a_review_window() {
    let mut app = review_app();
    assert_eq!(app.applicable_action_count(), 0);
    for a in actions_catalog() {
        app.stage_action(a);
    }
    assert!(
        app.rows[0].target_enabled,
        "a quick action staged a disable"
    );

    // control: the LLMNR action does match this row in a live window
    app.review_source = None;
    assert!(app.applicable_action_count() > 0, "control row must match");
}
