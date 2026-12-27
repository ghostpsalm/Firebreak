//! #85: after an off/on cycle the header's "Since" names the current
//! stretch of collection and says older evidence is kept, never the first
//! start alone. Kept beside `paint.rs` rather than inline so a mutation of
//! the painting never lands in the test's own file.

use super::review_tests::painted;
use super::*;
use crate::ui::review_tests::row;
use crate::ui::AuditContext;

const DEC24: &str = "2026-12-24T13:10:00Z";
const DEC27: &str = "2026-12-27T09:00:00Z";

/// A live window with auditing on.
fn collecting_app(started: Option<&str>, resumed: Option<&str>) -> App {
    App::new_ready(
        vec![row("Rule-mDNS")],
        AuditContext {
            auditing_active: true,
            collection_started: started.map(str::to_owned),
            collection_resumed: resumed.map(str::to_owned),
            ..AuditContext::default()
        },
        Vec::new(),
        Vec::new(),
    )
}

fn assert_gap_named(texts: &[String]) {
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Since Sun Dec 27, 09:00")
                && t.ends_with("earlier evidence from Thu Dec 24 kept")),
        "header: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t.starts_with("Since Thu Dec 24")),
        "header claims coverage across the gap: {texts:?}"
    );
}

#[test]
fn a_resumed_collection_names_the_gap() {
    let mut app = collecting_app(Some(DEC24), Some(DEC27));
    assert_gap_named(&painted(&mut app, header));
}

#[test]
fn an_unbroken_collection_reads_since_the_first_start() {
    let mut app = collecting_app(Some(DEC24), None);
    let texts = painted(&mut app, header);
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Since Thu Dec 24, 13:10 (")),
        "header: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t.contains("earlier evidence")),
        "header: {texts:?}"
    );
}

/// The store's own stamping, through an off/on cycle, into the header.
#[test]
fn an_off_on_cycle_through_the_store_reaches_the_header() {
    let dir = std::env::temp_dir().join(format!("fb-since-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = crate::store::Store::open(&dir.join("t.db")).unwrap();
    crate::pipeline::stamp_collection_start(&store, false, DEC24).unwrap();
    // auditing turned off (Stop, --restore-audit, policy), then enabled again
    crate::pipeline::stamp_collection_start(&store, false, DEC27).unwrap();
    let started = store.get_meta("collection_started").unwrap();
    let resumed = store.get_meta("collection_resumed").unwrap();
    let mut app = collecting_app(started.as_deref(), resumed.as_deref());
    assert_gap_named(&painted(&mut app, header));
}
