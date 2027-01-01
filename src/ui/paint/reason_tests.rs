//! #89: the disable reason states a hit count only for a rule that was
//! counted. Kept beside `paint.rs` rather than inline so a mutation of the
//! reason never lands in the test's own file.

use super::*;
use crate::ui::review_tests::row;

#[test]
fn unknown_hits_reason_states_no_count() {
    let mut r = row("Rule-A");
    r.hits = crate::ui::Hits::Unmeasured;
    let reason = disable_reason(&r);
    assert_eq!(reason, "hits not measured · not listening");
    assert!(!reason.contains("0 hits") && !reason.contains("audit window"));

    // control: a measured rule still states its count
    r.hits = crate::ui::Hits::Measured(None);
    assert_eq!(
        disable_reason(&r),
        "0 hits in the audit window · not listening"
    );
}
