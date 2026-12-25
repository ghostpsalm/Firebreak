//! Rule-level fields through a counter edit (#48).
//!
//! A `replace` swaps the whole rule, and nft keeps `comment` beside `expr`
//! rather than inside it, so a counter edit that sends back only the
//! expression deletes the comment — and a verifier that compares only the
//! expression passes it. These pin both halves. They sit in their own file,
//! not `nftables.rs`'s inline module, so the code they cover can be mutated
//! without touching the tests.

use super::nftables::{parse_ruleset, replace_payload, verify, with_counter, NftRule};
use serde_json::{json, Value};

/// A counter-less rule carrying a comment, as nft returns it: the
/// comment is a sibling of `expr`, not part of it.
const COMMENTED_JSON: &str = r#"{"nftables": [
  {"rule": {"family": "inet", "table": "myfw", "chain": "input", "handle": 12,
    "comment": "mdns no counter",
    "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 5353}},
             {"accept": null}]}}
]}"#;

fn commented_rule() -> NftRule {
    let json: Value = serde_json::from_str(COMMENTED_JSON).unwrap();
    let rs = parse_ruleset(
        &json,
        "udp dport 5353 accept comment \"mdns no counter\" # handle 12",
    );
    assert_eq!(rs.len(), 1);
    rs.into_iter().next().unwrap()
}

#[test]
fn the_replace_payload_keeps_the_rules_comment() {
    // replace swaps the whole rule: a comment not sent back is deleted
    let r = commented_rule();
    let payload = replace_payload(&[(&r, with_counter(&r.expr).unwrap())]);
    let cmd = &payload["nftables"][0]["replace"]["rule"];
    assert_eq!(cmd["comment"], "mdns no counter");
    assert_eq!(cmd["handle"], 12);
    assert!(cmd["expr"][1].get("counter").is_some());
}

#[test]
fn the_replace_payload_drops_a_positional_index() {
    let mut r = commented_rule();
    r.attrs.insert("index".into(), json!(0));
    let payload = replace_payload(&[(&r, with_counter(&r.expr).unwrap())]);
    let cmd = &payload["nftables"][0]["replace"]["rule"];
    assert!(cmd.get("index").is_none(), "{cmd}");
    assert_eq!(cmd["comment"], "mdns no counter");
}

#[test]
fn verification_accepts_a_correct_edit_of_a_commented_rule() {
    let original = commented_rule();
    let counted = with_counter(&original.expr).unwrap();
    let edits: Vec<(&NftRule, Value)> = vec![(&original, counted.clone())];
    let mut after = original.clone();
    after.expr = counted;
    assert_eq!(verify(&edits, &[after]), None);
}

#[test]
fn verification_rejects_a_rule_that_lost_its_comment() {
    // the expression is intact, so only the rule-level check sees this
    let original = commented_rule();
    let counted = with_counter(&original.expr).unwrap();
    let edits: Vec<(&NftRule, Value)> = vec![(&original, counted.clone())];
    let mut after = original.clone();
    after.expr = counted;
    after.attrs.remove("comment");
    let problem = verify(&edits, &[after]).expect("must be rejected");
    assert!(problem.contains("properties"), "{problem}");
}

/// A rule-level field this build has never heard of, as a later nft might
/// return it. The verifier compares the whole rule object, not a list of
/// known keys, so it must notice this going missing or changing too.
fn rule_with_a_future_field() -> NftRule {
    let mut r = commented_rule();
    r.attrs.insert("userdata".into(), json!("future-nft"));
    r
}

#[test]
fn verification_rejects_a_rule_that_lost_a_field_it_does_not_know() {
    let original = rule_with_a_future_field();
    let counted = with_counter(&original.expr).unwrap();
    let edits: Vec<(&NftRule, Value)> = vec![(&original, counted.clone())];
    let mut after = original.clone();
    after.expr = counted;
    after.attrs.remove("userdata");
    let problem = verify(&edits, &[after]).expect("must be rejected");
    assert!(problem.contains("properties"), "{problem}");
}

#[test]
fn verification_rejects_a_rule_whose_unknown_field_changed() {
    let original = rule_with_a_future_field();
    let counted = with_counter(&original.expr).unwrap();
    let edits: Vec<(&NftRule, Value)> = vec![(&original, counted.clone())];
    let mut after = original.clone();
    after.expr = counted;
    after.attrs.insert("userdata".into(), json!("rewritten"));
    let problem = verify(&edits, &[after]).expect("must be rejected");
    assert!(problem.contains("properties"), "{problem}");
}

#[test]
fn the_replace_payload_keeps_a_field_it_does_not_know() {
    let r = rule_with_a_future_field();
    let payload = replace_payload(&[(&r, with_counter(&r.expr).unwrap())]);
    assert_eq!(
        payload["nftables"][0]["replace"]["rule"]["userdata"],
        "future-nft"
    );
}
