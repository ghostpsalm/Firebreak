//! #74: Linux `--help` and `status`. Kept beside `main.rs` rather than
//! inline so a mutation of the code under test never lands in the test's
//! own file.

use super::help_text;
#[cfg(target_os = "linux")]
use super::linux_status;

/// #74: after `--restore-audit` an nftables host said `collecting: yes`
/// and `collection started: —`. The live reading decides the first; the
/// stamp the enable left behind, which a restore keeps, the second.
#[cfg(target_os = "linux")]
#[test]
fn linux_status_reports_the_live_state_and_the_stamp() {
    let dir = std::env::temp_dir().join(format!("fb-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = dir.join("t.db");
    let unstamped = linux_status(crate::linux::Backend::Nftables, false, &db);
    assert!(unstamped.text().contains("collection started: —"));
    crate::store::Store::open(&db)
        .unwrap()
        .set_meta("collection_started", "2026-12-26T10:00:00.000Z")
        .unwrap();
    let s = linux_status(crate::linux::Backend::Nftables, false, &db);
    let text = s.text();
    assert!(text.contains("backend:            nftables"), "{text}");
    assert!(text.contains("collecting:         no"), "{text}");
    assert!(
        text.contains("collection started: 2026-12-26T10:00:00.000Z"),
        "{text}"
    );
    assert_eq!(s.exit_code(), crate::cli::EXIT_NOT_COLLECTING);
    let on = linux_status(crate::linux::Backend::Nftables, true, &db);
    assert!(on.text().contains("collecting:         yes"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Words that describe Windows' evidence or elevation and mean nothing
/// on a Linux host (#74).
const WINDOWS_ONLY_TERMS: [&str; 8] = [
    "Security log",
    "audit policy",
    "5156",
    "WFP",
    "UAC",
    "%ProgramData%",
    "PowerShell",
    "Windows-only",
];

/// #74: Linux `--help` said --enable-only and --restore-audit touch the
/// "audit policy and Security log size". There they add or remove
/// counters (nftables) or the shadow table (firewalld).
#[test]
fn linux_help_names_no_windows_only_terms() {
    let linux = help_text(true);
    for term in WINDOWS_ONLY_TERMS {
        assert!(!linux.contains(term), "Linux help mentions {term:?}");
    }
    for what in [
        "counter",
        "shadow counter",
        "--enable-only",
        "--restore-audit",
    ] {
        assert!(linux.contains(what), "Linux help omits {what:?}");
    }
    // Windows keeps its own wording.
    let windows = help_text(false);
    assert!(windows.contains("audit policy and Security log size"));
    assert!(windows.contains("--dump-filters"));
}

/// The help a Linux user actually gets is the Linux text.
#[cfg(target_os = "linux")]
#[test]
fn help_on_linux_prints_the_linux_text() {
    let (code, stdout, _) = crate::tests::parse_in_child(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("removes the shadow table"), "{stdout}");
    for term in WINDOWS_ONLY_TERMS {
        assert!(!stdout.contains(term), "Linux --help mentions {term:?}");
    }
}
