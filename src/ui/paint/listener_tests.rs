//! #73: a disable candidate is "not listening" only when listener presence
//! can say anything about it. Kept beside `paint.rs` rather than inline so a
//! mutation of the reason never lands in the test's own file.

use super::*;
use crate::ui::review_tests::row;

#[test]
fn a_port_rule_with_nothing_behind_it_is_not_listening() {
    let r = row("Rule-mDNS");
    assert_eq!(
        disable_reason(&r),
        "0 hits in the audit window · not listening"
    );
}

#[test]
fn a_rule_with_no_port_is_not_described_by_listeners() {
    let mut r = row("Rule-lo");
    r.rule.protocol = None;
    r.rule.local_port = None;
    assert_eq!(disable_reason(&r), "0 hits in the audit window");
}
