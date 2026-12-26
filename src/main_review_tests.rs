//! #68: what a review refused before any window opens tells someone who has
//! no terminal, and what `--help` promises about where a bundle opens. Kept
//! beside `main.rs` rather than inline so a mutation of `run_with` or
//! `parse_args_from` never lands in the test's own file.

use super::*;

/// What `run_with`'s show seam prints under test in place of the window.
#[cfg(not(windows))]
pub(super) const SHOWN: &str = "[shown in a window] ";

/// The header must not promise that every bundle opens everywhere.
#[test]
fn help_review_header_says_which_bundles_open_where() {
    let (code, stdout, _) = tests::parse_in_child(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(!stdout.contains("REVIEW (both platforms)"), "{stdout}");
    assert!(
        stdout.contains("REVIEW (a Linux bundle opens anywhere, a Windows bundle only on Windows)"),
        "{stdout}"
    );
}

/// Off Windows the refusal also goes to a window, but only when nobody is at
/// a terminal to read stderr and a window was not declined.
#[cfg(not(windows))]
#[test]
fn a_refusal_is_shown_only_when_unattended_and_windowed() {
    let msg = "this is a Windows audit bundle from WIN-PC".to_string();
    let mut shown = None;
    let err = refuse_visibly(msg.clone(), false, false, |m| shown = Some(m.to_owned()));
    assert_eq!(shown.as_deref(), Some(msg.as_str()));
    assert_eq!(err.to_string(), msg);

    for (no_ui, attended) in [(false, true), (true, false), (true, true)] {
        let mut called = false;
        let err = refuse_visibly(msg.clone(), no_ui, attended, |_| called = true);
        assert!(!called, "no_ui={no_ui} attended={attended}");
        assert_eq!(err.to_string(), msg);
    }
}

/// Runs `run_with` over `FB_REVIEW_ARGS` (one argument per line) in a
/// process of its own, whose stderr is a pipe — no terminal, as from a file
/// manager. Inert unless a test below started it.
#[cfg(not(windows))]
#[test]
#[ignore = "run as a child by the refusal-window test"]
fn review_refusal_child() {
    let Ok(argv) = std::env::var("FB_REVIEW_ARGS") else {
        return;
    };
    let mut args = parse_args_from(argv.lines().map(String::from));
    args.db_path = std::env::temp_dir().join(format!("fb-unused-{}.db", std::process::id()));
    let err = run_with(args).expect_err("a Windows bundle cannot be replayed here");
    errln!("{err}");
    std::process::exit(1);
}

/// The whole path through `run_with`: a Windows bundle opened on Linux with
/// no terminal shows its one-line refusal in a window, and still exits 1
/// with it on stderr. `--no-ui` keeps it to stderr.
#[cfg(not(windows))]
#[test]
fn a_windows_bundle_refused_here_without_a_terminal_is_shown() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("fb-refuse-shown-{}", std::process::id()));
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
    let run = |extra: &[&str]| {
        let mut argv = vec!["--review", path.to_str().unwrap()];
        argv.extend_from_slice(extra);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "main_review_tests::review_refusal_child",
            ])
            .env("FB_REVIEW_ARGS", argv.join("\n"))
            .stdin(std::process::Stdio::null())
            .output()
            .expect("re-running this test binary as a child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let windowed = run(&[]);
    let headless = run(&["--no-ui"]);
    let _ = std::fs::remove_dir_all(&dir);

    let (code, stdout, stderr) = windowed;
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let refusal = stderr
        .lines()
        .find(|l| l.contains("Windows audit bundle from WIN-PC"))
        .unwrap_or_else(|| panic!("no refusal on stderr: {stderr}"));
    assert!(
        // libtest's own "test … " shares the line
        stdout
            .lines()
            .any(|l| l.ends_with(&format!("{SHOWN}{refusal}"))),
        "the refusal was not shown: {stdout}{stderr}"
    );

    let (code, stdout, stderr) = headless;
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Windows audit bundle from WIN-PC"),
        "{stderr}"
    );
    assert!(!stdout.contains(SHOWN), "--no-ui opened a window: {stdout}");
}
