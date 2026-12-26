//! #68: what `--help` says about review, and where the refusal of a Windows
//! bundle off Windows is shown. Kept beside `main.rs` rather than inline so a
//! mutation of `main.rs` never lands in the test's own file.

/// A Windows bundle opens only on Windows, so the review section must not be
/// headed as if every bundle opened on both.
#[test]
fn help_review_header_does_not_promise_both_platforms() {
    let help = super::help();
    assert!(!help.contains("REVIEW (both platforms)"), "{help}");
    assert!(
        help.contains("REVIEW (which bundle opens where):"),
        "{help}"
    );
    assert!(help.contains("so it opens only on Windows"), "{help}");
}

/// With no terminal attached, the refusal of a Windows bundle is shown in a
/// window too, word for word what stderr gets.
#[cfg(not(windows))]
#[test]
fn a_refused_windows_bundle_without_a_console_is_shown() {
    let mut shown = Vec::new();
    let err = super::refusal("open it on Windows".into(), false, false, |m| {
        shown.push(m.to_owned())
    });
    assert_eq!(shown, ["open it on Windows"]);
    assert_eq!(err.to_string(), "open it on Windows");
}

/// Controls: a terminal reads stderr, and `--no-ui` asked for no window.
#[cfg(not(windows))]
#[test]
fn a_refused_windows_bundle_with_a_console_or_no_ui_is_not_shown() {
    for (no_ui, console) in [(false, true), (true, false), (true, true)] {
        let mut shown = 0;
        let err = super::refusal("open it on Windows".into(), no_ui, console, |_| shown += 1);
        assert_eq!(shown, 0, "no_ui={no_ui} console={console}");
        assert_eq!(err.to_string(), "open it on Windows");
    }
}

#[cfg(not(windows))]
thread_local! {
    static SHOWN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// `run_with` on a Windows bundle via `--review` (the command form `review`
/// implies `--no-ui`), with the console
/// answer and the notice window replaced by recorders. Returns the error and
/// whatever the notice was asked to show.
#[cfg(not(windows))]
fn review_windows_bundle(console: fn() -> bool, tag: &str) -> (String, Vec<String>) {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("fb-notice-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("b.zip");
    {
        let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let opt = zip::write::SimpleFileOptions::default();
        z.start_file("manifest.json", opt).unwrap();
        z.write_all(
            br#"{"schema":1,"hostname":"WIN-PC","os":"Windows","collected_at":"2026-12-24T00:00:00Z","firebreak_version":"0.7.90","collector":"exe"}"#,
        )
        .unwrap();
        z.start_file("events.evtx", opt).unwrap();
        z.write_all(b"ElfFile\0fake").unwrap();
        z.finish().unwrap();
    }
    let mut args =
        super::parse_args_from(["--review".to_owned(), path.display().to_string()].into_iter());
    args.db_path = dir.join("unused.db");
    args.notice = super::Notice {
        console,
        show: |m| SHOWN.with(|s| s.borrow_mut().push(m.to_owned())),
    };
    SHOWN.with(|s| s.borrow_mut().clear());
    let err = super::run_with(args).expect_err("a Windows bundle cannot be replayed here");
    let _ = std::fs::remove_dir_all(&dir);
    (err.to_string(), SHOWN.with(|s| s.take()))
}

/// Through `run_with` itself: launched with no terminal, the refusal reaches
/// the notice, word for word; with one, stderr alone carries it.
#[cfg(not(windows))]
#[test]
fn run_with_shows_a_refused_windows_bundle_only_without_a_console() {
    let (msg, shown) = review_windows_bundle(|| false, "bare");
    assert!(msg.contains("open it with Firebreak on Windows"), "{msg}");
    assert_eq!(shown, [msg]);

    let (msg, shown) = review_windows_bundle(|| true, "tty");
    assert!(msg.contains("open it with Firebreak on Windows"), "{msg}");
    assert!(shown.is_empty(), "{shown:?}");
}
