//! #89: the zero-hits quick action selects only rules that were measured.
//! Kept beside `ui.rs` rather than inline so a mutation of the matcher never
//! lands in the test's own file.

use super::review_tests::row;
use super::*;

/// A live window with auditing on over one LLMNR-matching inbound allow row.
fn live_app(measured: bool) -> App {
    let mut r = row("Rule-A");
    if !measured {
        r.hits = Hits::Unmeasured;
    }
    App::new_ready(
        vec![r],
        AuditContext {
            auditing_active: true,
            ..AuditContext::default()
        },
        Vec::new(),
        Vec::new(),
    )
}

fn zero_hit_action() -> &'static QuickAction {
    let a = &actions_catalog()[0];
    assert!(
        a.title.starts_with("Disable inbound allow rules with zero"),
        "catalog reordered: [0] is {:?}",
        a.title
    );
    a
}

#[test]
fn zero_hit_action_skips_rules_whose_hits_are_unknown() {
    let a = zero_hit_action();

    let mut app = live_app(false);
    assert!(!app.read_only(), "fixture must be a live window");
    assert!(
        app.action_pending(a).is_empty(),
        "an uncounted rule was offered as zero-hit"
    );
    app.stage_action(a);
    assert!(app.rows[0].target_enabled, "an uncounted rule was staged");

    // control: the same rule measured at zero is still selected
    let mut app = live_app(true);
    assert_eq!(app.action_pending(a), vec![0]);
    app.stage_action(a);
    assert!(
        !app.rows[0].target_enabled,
        "a measured zero-hit rule was not staged"
    );
}
