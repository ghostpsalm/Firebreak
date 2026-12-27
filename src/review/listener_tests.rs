//! #73: the review report describes a never-matched rule by listener
//! presence only when listener presence can say anything about it. Kept
//! beside `review.rs` rather than inline so a mutation of the report never
//! lands in the test's own file.

use super::tests::{bundle, rule};
use super::*;

/// A never-matched rule with no port is not "nothing listening" (#73):
/// listener presence says nothing about it. Bundles from before the
/// nftables backend read ports carry every nft rule this way.
#[test]
fn a_never_matched_rule_with_no_port_is_not_reported_as_nothing_listening() {
    let mut b = bundle();
    b.rules.push(
        serde_json::from_str(
            r#"{"Name":"loopback","DisplayName":"iif lo accept","Enabled":"True",
                "Direction":"Inbound","Action":"Allow","Profile":"Home"}"#,
        )
        .unwrap(),
    );
    b.rules.push(rule("idle-ssh", "Home"));
    for id in ["loopback", "idle-ssh"] {
        b.totals.push(RuleTotals {
            rule_id: id.into(),
            hits: Some(0),
            listening: Vec::new(),
        });
    }

    let text = report_text(&to_result(b), "collector");

    let nothing = text
        .split("\n\n")
        .find(|s| s.starts_with("=== Never matched, nothing listening"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        nothing.starts_with("=== Never matched, nothing listening (1)"),
        "{text}"
    );
    assert!(nothing.contains("idle-ssh"), "{text}");
    assert!(!nothing.contains("iif lo"), "{text}");
    assert!(
        text.contains(
            "=== Never matched, listener presence does not apply (1) ===\n\
             (listener presence says nothing about an outbound rule, a rule with no port, or one whose \
             ports Firebreak cannot resolve)\n  iif lo accept  [Inbound Allow]\n"
        ),
        "{text}"
    );
}
