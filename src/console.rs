//! Firebreak is a console-subsystem binary, so a CLI run behaves like any
//! other command: the shell waits for it, its exit code reaches
//! `$LASTEXITCODE` / `%errorlevel%`, and `>`, pipes and remote shells capture
//! its output through the std handles they passed in (#28).
//!
//! It used to be GUI-subsystem and re-attach to the parent console, which
//! wrote to the screen and nowhere else: no shell waited for it, no exit
//! code arrived, and every redirect came back empty. On a server that made
//! scripted and remote use impossible.
//!
//! The price of the console subsystem is that a launch from Explorer or the
//! Start Menu gets a fresh console window nobody is reading. The window
//! paths call [`release_owned_console`] just before they open, which detaches
//! from that console if this process is its only user. A console shared with
//! a shell is kept, so a window opened from a terminal still prints its
//! errors there.
//!
//! An unelevated run hands itself to an elevated copy, which Windows always
//! gives a console of its own. That copy's stdout and stderr are pointed at
//! pipes back to the caller (`elevation::attach_relay`), so its output takes
//! the pipe path below and is folded like any redirect.

/// Whether this process is the only one attached to its console, which
/// means Windows created the console for it (an Explorer or Start Menu
/// launch, or a UAC re-launch) rather than it inheriting a shell's.
/// `attached` is `GetConsoleProcessList`'s count: 0 is no console at all.
#[cfg(any(windows, test))]
fn owns_console(attached: u32) -> bool {
    attached == 1
}

/// Detach from the console if this process owns it. Call only on the way
/// into the window: on a CLI path the console is where the output goes.
#[cfg(windows)]
pub fn release_owned_console() {
    use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};

    // Two slots are enough to tell "only us" from "shared".
    let mut pids = [0u32; 2];
    let attached = unsafe { GetConsoleProcessList(&mut pids) };
    if owns_console(attached) {
        let _ = unsafe { FreeConsole() };
    }
}

#[cfg(not(windows))]
pub fn release_owned_console() {}

// Output encoding (#47). Windows std writes a console through WriteConsoleW,
// so the console renders any glyph. To a pipe, a redirect or a captured
// `2>&1` it writes the UTF-8 bytes as they are, and PowerShell decodes a
// native command's output with the OEM code page: `—` arrives as `ΓÇö`. Every
// CLI line therefore goes through the macros below, which swap Firebreak's
// own punctuation for ASCII on exactly that path and nowhere else.
// `SetConsoleOutputCP(65001)` is not the fix: it outlives the process (#29).

use std::borrow::Cow;
use std::io::IsTerminal;

/// Firebreak's own punctuation, as ASCII. Anything not in the table is left
/// alone: it is user data, such as a localized rule name.
fn fold_char(c: char) -> Option<&'static str> {
    Some(match c {
        '—' | '–' | '−' | '─' | '·' => "-",
        '…' => "...",
        '→' => "->",
        '“' | '”' => "\"",
        '‘' | '’' => "'",
        '✓' => "+",
        '×' | '✕' => "x",
        '▲' => "^",
        '▾' => "v",
        _ => return None,
    })
}

pub fn fold_ascii(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| fold_char(c).is_some()) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match fold_char(c) {
            Some(a) => out.push_str(a),
            None => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Whether a stream's text is folded: on Windows, and only when it is not a
/// console. The console path already renders correctly and stays as it is.
fn should_fold(windows: bool, terminal: bool) -> bool {
    windows && !terminal
}

/// The text as it should reach a stream with these properties.
pub fn for_stream(s: &str, windows: bool, terminal: bool) -> Cow<'_, str> {
    if should_fold(windows, terminal) {
        fold_ascii(s)
    } else {
        Cow::Borrowed(s)
    }
}

/// Whether this is the platform that folds. A test build lets the child
/// process of `both_sinks_fold_on_a_pipe` claim to be it, so the real sinks
/// are exercised on a real pipe from either host.
fn fold_platform() -> bool {
    #[cfg(test)]
    if std::env::var_os(tests::SINK_CHILD).is_some() {
        return true;
    }
    cfg!(windows)
}

/// Human-facing text to stdout. Use through [`outln!`] and [`out!`].
pub fn out(s: &str) {
    print!(
        "{}",
        for_stream(s, fold_platform(), std::io::stdout().is_terminal())
    );
}

/// Human-facing text to stderr. Use through [`errln!`] and [`err!`].
pub fn err(s: &str) {
    eprint!(
        "{}",
        for_stream(s, fold_platform(), std::io::stderr().is_terminal())
    );
}

/// Machine-readable output, written as it is. JSON consumers expect UTF-8.
pub fn out_raw(s: &str) {
    print!("{s}");
}

macro_rules! out {
    ($($t:tt)*) => { $crate::console::out(&format!($($t)*)) };
}

macro_rules! outln {
    () => { $crate::console::out("\n") };
    ($($t:tt)*) => { $crate::console::out(&format!("{}\n", format_args!($($t)*))) };
}

macro_rules! err {
    ($($t:tt)*) => { $crate::console::err(&format!($($t)*)) };
}

macro_rules! errln {
    () => { $crate::console::err("\n") };
    ($($t:tt)*) => { $crate::console::err(&format!("{}\n", format_args!($($t)*))) };
}

#[cfg(test)]
mod tests {
    use super::{err, fold_ascii, for_stream, out, owns_console, should_fold};
    use std::borrow::Cow;

    #[test]
    fn only_a_console_created_for_us_is_released() {
        assert!(
            owns_console(1),
            "sole user: Windows made it for this launch"
        );
        assert!(!owns_console(2), "shared with the shell that started us");
        assert!(!owns_console(5), "shared with a pipeline");
        assert!(!owns_console(0), "no console at all: nothing to free");
    }

    #[test]
    fn every_glyph_in_the_table_folds_to_its_ascii() {
        for (glyph, ascii) in [
            ("—", "-"),
            ("–", "-"),
            ("−", "-"),
            ("─", "-"),
            ("…", "..."),
            ("→", "->"),
            ("·", "-"),
            ("“", "\""),
            ("”", "\""),
            ("‘", "'"),
            ("’", "'"),
            ("✓", "+"),
            ("×", "x"),
            ("✕", "x"),
            ("▲", "^"),
            ("▾", "v"),
        ] {
            assert_eq!(fold_ascii(glyph), ascii, "{glyph}");
        }
        assert_eq!(
            fold_ascii("Firebreak — Observe first… a → b"),
            "Firebreak - Observe first... a -> b"
        );
    }

    #[test]
    fn ascii_is_borrowed_and_user_data_passes_through() {
        assert!(matches!(fold_ascii("plain ascii"), Cow::Borrowed(_)));
        // A localized rule name is the user's, not ours to rewrite.
        assert_eq!(fold_ascii("Règle — Fähre"), "Règle - Fähre");
        assert!(matches!(fold_ascii("Règle"), Cow::Borrowed(_)));
    }

    #[test]
    fn only_a_windows_non_console_stream_is_folded() {
        assert!(should_fold(true, false), "Windows pipe or redirect");
        assert!(!should_fold(true, true), "Windows console: WriteConsoleW");
        assert!(!should_fold(false, false), "Linux pipe: UTF-8");
        assert!(!should_fold(false, true), "Linux terminal");
    }

    #[test]
    fn a_windows_pipe_gets_ascii_and_everything_else_the_text() {
        let s = "Firebreak — Observe first…";
        assert_eq!(for_stream(s, true, false), "Firebreak - Observe first...");
        assert_eq!(for_stream(s, true, true), s);
        assert_eq!(for_stream(s, false, false), s);
        assert_eq!(for_stream(s, false, true), s);
    }

    /// Set in the child process `both_sinks_fold_on_a_pipe` starts.
    pub(super) const SINK_CHILD: &str = "FIREBREAK_TEST_SINK_CHILD";

    /// The child half of `both_sinks_fold_on_a_pipe`: writes through the
    /// shipped sinks and lets the parent read what reached the pipes. A plain
    /// test run has no `SINK_CHILD` and this does nothing.
    #[test]
    fn sink_child() {
        if std::env::var_os(SINK_CHILD).is_none() {
            return;
        }
        out("out:— … →\n");
        err("err:— … →\n");
    }

    /// The wiring, not just the helper: both sinks, on a handle that is not a
    /// console, on the folding platform, must write ASCII (#51). Runs the
    /// real `out`/`err` in a copy of this test binary whose stdout and stderr
    /// are pipes, since libtest captures in-process output and whether this
    /// process has a terminal depends on how the tests were started.
    #[test]
    fn both_sinks_fold_on_a_pipe() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "console::tests::sink_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SINK_CHILD, "1")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(stdout.contains("out:- ... ->"), "stdout: {stdout}");
        assert!(stderr.contains("err:- ... ->"), "stderr: {stderr}");
        for glyph in ["—", "…", "→"] {
            assert!(!stdout.contains(glyph), "stdout kept {glyph}: {stdout}");
            assert!(!stderr.contains(glyph), "stderr kept {glyph}: {stderr}");
        }
    }

    /// The modules that print, plus those that build the text they print.
    /// Comments and the `mod tests` tail are not output.
    const SOURCES: [(&str, &str); 9] = [
        ("main.rs", include_str!("main.rs")),
        ("review.rs", include_str!("review.rs")),
        ("pipeline.rs", include_str!("pipeline.rs")),
        ("audit_control.rs", include_str!("audit_control.rs")),
        ("update.rs", include_str!("update.rs")),
        ("cli.rs", include_str!("cli.rs")),
        ("collect.rs", include_str!("collect.rs")),
        ("telemetry.rs", include_str!("telemetry.rs")),
        ("default_policy.rs", include_str!("default_policy.rs")),
    ];

    fn code_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
        let end = src.find("#[cfg(test)]\nmod tests").unwrap_or(src.len());
        src[..end]
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
    }

    #[test]
    fn cli_output_goes_through_the_console_sink() {
        // A bare std print skips the fold and is mojibake in PowerShell (#47).
        let bare = ["println!", "eprintln!", "print!(", "eprint!("];
        for (name, src) in &SOURCES[..5] {
            for (n, line) in code_lines(src) {
                for m in bare {
                    let hit = line.match_indices(m).any(|(i, _)| {
                        !line[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                    });
                    assert!(!hit, "{name}:{}: bare {m}: {line}", n + 1);
                }
            }
        }
    }

    #[test]
    fn every_glyph_in_cli_text_has_an_ascii_fold() {
        // A new glyph goes into the table, never into an exemption here.
        for (name, src) in SOURCES {
            for (n, line) in code_lines(src) {
                assert!(
                    fold_ascii(line).is_ascii(),
                    "{name}:{}: no ASCII fold for a glyph in: {line}",
                    n + 1
                );
            }
        }
    }
}
