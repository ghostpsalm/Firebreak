//! #74: Linux records when collection started. Kept beside `mod.rs` rather
//! than inline so a mutation of the code under test never lands in the
//! test's own file.

use super::{bank_pass, enable_collection, note_collection_started, Backend, PriorState};

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fb-started-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// #74: `status` showed `collection started: —` throughout, because
/// nothing on Linux recorded it. The first enable sets it; later ones
/// must not move it, or the clock would restart on every re-enable.
#[test]
fn collection_started_is_stamped_once() {
    let dir = scratch("once");
    let store = crate::store::Store::open(&dir.join("t.db")).unwrap();
    assert_eq!(store.get_meta("collection_started").unwrap(), None);
    note_collection_started(&store).unwrap();
    let first = store.get_meta("collection_started").unwrap();
    assert!(first.is_some());
    std::thread::sleep(std::time::Duration::from_millis(5));
    note_collection_started(&store).unwrap();
    assert_eq!(store.get_meta("collection_started").unwrap(), first);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// #74: every enable — `--enable-only` and the GUI's — goes through
/// `enable_collection`, which stamps on success. ufw is the one backend
/// whose enable touches no firewall, so it is the one a test can drive.
#[test]
fn a_successful_enable_stamps_collection_started() {
    let dir = scratch("enable");
    let db = dir.join("t.db");
    enable_collection(Backend::Ufw, &db).unwrap();
    let store = crate::store::Store::open(&db).unwrap();
    assert!(store.get_meta("collection_started").unwrap().is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// #74: on ufw nothing enables collection, so the first banked full pass
/// is when it started. On a backend that needs instrumenting a full pass
/// is not an enable and must not claim one.
#[test]
fn a_banked_pass_stamps_only_where_nothing_needs_enabling() {
    let dir = scratch("bank");
    let store = crate::store::Store::open(&dir.join("t.db")).unwrap();
    for backend in [Backend::Nftables, Backend::Firewalld] {
        bank_pass(&store, backend, &PriorState::default()).unwrap();
        assert_eq!(store.get_meta("collection_started").unwrap(), None);
    }
    bank_pass(&store, Backend::Ufw, &PriorState::default()).unwrap();
    assert!(store.get_meta("collection_started").unwrap().is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
