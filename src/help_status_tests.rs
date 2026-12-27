//! #74: Linux `--help` and `status`; #68: the review help and the refusal
//! of a Windows bundle off Windows. Kept beside `main.rs` rather than
//! inline so a mutation of the code under test never lands in the test's
//! own file.

#[cfg(target_os = "linux")]
use super::linux_status;
use super::{help, refusal};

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
    let linux = help(true);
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
    let windows = help(false);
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

/// #68: the Windows help headed its review section "both platforms" while a
/// Windows bundle opens only on Windows. Neither text may promise that.
#[test]
fn review_help_does_not_overpromise() {
    for linux in [true, false] {
        let text = help(linux);
        assert!(!text.contains("REVIEW (both"), "linux={linux}");
        assert!(text.contains("REVIEW:\n"), "linux={linux}");
        assert!(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains("opens only on Windows"),
            "linux={linux}"
        );
    }
}

/// #68: off Windows a refused Windows bundle used to exit 1 with its one
/// line on stderr only — a silent exit from a desktop launch. It is shown
/// in a window exactly when nobody could read stderr and a window was not
/// declined; the error, and so stderr and the exit code, are unchanged.
#[test]
fn windows_bundle_refusal_is_shown_only_without_a_terminal() {
    let m: crate::collect::Manifest = serde_json::from_str(
        r#"{"schema":1,"hostname":"WIN-PC","os":"Windows","collected_at":"2026-12-24T00:00:00Z","firebreak_version":"0.7.90","collector":"exe"}"#,
    )
    .unwrap();
    let msg = crate::review::windows_bundle_refusal(std::path::Path::new("b.zip"), &m);
    for (no_ui, tty, shown) in [
        (false, false, true),
        (false, true, false),
        (true, false, false),
        (true, true, false),
    ] {
        let mut seen = Vec::new();
        let err = refusal(msg.clone(), no_ui, tty, |m| seen.push(m.to_owned()));
        assert_eq!(err.to_string(), msg, "no_ui={no_ui} tty={tty}");
        let want: Vec<String> = if shown { vec![msg.clone()] } else { vec![] };
        assert_eq!(seen, want, "no_ui={no_ui} tty={tty}");
    }
}
