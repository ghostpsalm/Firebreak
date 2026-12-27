//! #74: what counts as collecting on raw nftables. Kept beside
//! `nftables.rs` rather than inline so a mutation of the code under test
//! never lands in the test's own file.

use super::fully_counted;
use super::tests::rules;
use crate::linux::{collection_active_with, Backend};

/// Give every rule an anonymous counter, as `--enable-only` does.
fn enabled(mut rs: Vec<super::NftRule>) -> Vec<super::NftRule> {
    for r in &mut rs {
        if let Some(next) = super::with_counter(&r.expr) {
            r.expr = next;
            r.counter.get_or_insert(0);
        }
    }
    rs
}

/// #74: the fixture is a ruleset as `--restore-audit` leaves it — the
/// admin's own counters on handles 6 and 11, none on 8 and 10 — and that
/// is not collecting, however many counters the admin wrote.
#[test]
fn a_restored_ruleset_is_not_fully_counted() {
    let rs = rules();
    assert!(rs.iter().any(|r| r.counter.is_some()));
    assert!(!fully_counted(&rs));
    assert!(
        fully_counted(&enabled(rs)),
        "every rule counted is collecting"
    );
    assert!(!fully_counted(&[]), "an empty ruleset counts nothing");
}

/// #74: `status`, `report` and the GUI band all ask `collection_active`.
/// After a restore it must say no; after an enable, yes; and an unreadable
/// ruleset is not evidence of collecting.
#[test]
fn collection_active_reads_a_restored_ruleset_as_not_collecting() {
    assert!(!collection_active_with(Backend::Nftables, || Ok(rules())));
    assert!(collection_active_with(Backend::Nftables, || Ok(enabled(
        rules()
    ))));
    assert!(!collection_active_with(
        Backend::Nftables,
        || anyhow::bail!("nft not found")
    ));
}

/// A named counter (`counter name "x"`) has no packet count of its own,
/// but it is a counter: `enable` will not add another, so reading it as
/// uncounted would leave "not collecting" up for good.
#[test]
fn a_named_counter_counts_as_counted() {
    let mut rs = enabled(rules());
    let named = &mut rs[0];
    named.expr = serde_json::json!([{"counter": "web"}, {"accept": null}]);
    named.counter = None;
    assert!(super::with_counter(&named.expr).is_none());
    assert!(fully_counted(&rs));
}
