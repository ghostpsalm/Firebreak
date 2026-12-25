//! Elevation check via TokenElevation — everything this tool does (audit
//! policy, Security log, WFP enumeration, rule mutation) needs admin, except
//! answering `--version`.

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// Linux: root, checked by effective UID. Every read in the evidence loop
/// needs it — ufw's rule files are root-only, iptables counters come from a
/// privileged netlink socket, and `/proc/<pid>/exe` only resolves for other
/// users' processes as root. Read from /proc rather than linking libc for
/// one call; the effective UID is the second field of the `Uid:` line.
#[cfg(target_os = "linux")]
pub fn is_elevated() -> bool {
    effective_uid() == Some(0)
}

/// This process's effective UID. `None` if /proc is unreadable, which
/// callers must treat as "unknown", never as "root".
#[cfg(unix)]
pub fn effective_uid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|euid| euid.parse().ok())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn is_elevated() -> bool {
    false
}

/// Relaunch this executable elevated via the UAC prompt (ShellExecuteEx
/// "runas"), wait for it, and return its exit code. `None` if the prompt
/// was declined or the relaunch could not start.
///
/// The binary is manifested `asInvoker` so that `--version` can answer
/// without a prompt (#42); this is what keeps everything else elevated.
/// The child gets the user's own command line, verbatim, rather than one
/// rebuilt from `std::env::args()`: re-quoting is a second parser that can
/// disagree with the first, and then the elevated run acts on arguments
/// nobody typed. It also starts in this directory, so a relative `--db` or
/// bundle path names the same file.
#[cfg(windows)]
pub fn relaunch_elevated() -> Option<i32> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Environment::GetCommandLineW;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let exe = std::env::current_exe().ok()?;
    let dir = std::env::current_dir().ok()?;
    let exe_w = to_wide(exe.as_os_str());
    let dir_w = to_wide(dir.as_os_str());
    let verb = to_wide("runas".as_ref());
    let params: Vec<u16> = unsafe {
        let cmdline = GetCommandLineW();
        args_tail(cmdline.as_wide())
            .iter()
            .copied()
            .chain(std::iter::once(0))
            .collect()
    };

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR(dir_w.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut info).ok()?;
        if info.hProcess.is_invalid() {
            return None;
        }
        // A console Windows made for this launch (double-click, Start Menu)
        // would otherwise sit empty beside the elevated window until it
        // exits; a shell's console is kept, and the shell waits on us.
        crate::console::release_owned_console();
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        let ok = GetExitCodeProcess(info.hProcess, &mut code).is_ok();
        let _ = CloseHandle(info.hProcess);
        Some(if ok { code as i32 } else { 1 })
    }
}

/// The arguments part of a Windows command line: everything after argv[0]
/// and the whitespace that follows it, untouched. argv[0] is skipped by the
/// rule Rust's std (and the CRT) uses for it, which is not the rule for the
/// other arguments: a `"` anywhere in it toggles quoting, with no escapes,
/// and it ends at the first space or tab outside quotes. Matching that rule
/// exactly is what makes the child's `std::env::args()` equal this
/// process's.
#[cfg(any(windows, test))]
pub(crate) fn args_tail(cmdline: &[u16]) -> &[u16] {
    const QUOTE: u16 = b'"' as u16;
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    let mut i = 0;
    let mut in_quotes = false;
    while i < cmdline.len() {
        match cmdline[i] {
            QUOTE => in_quotes = !in_quotes,
            SPACE | TAB if !in_quotes => break,
            _ => {}
        }
        i += 1;
    }
    while i < cmdline.len() && (cmdline[i] == SPACE || cmdline[i] == TAB) {
        i += 1;
    }
    &cmdline[i..]
}

/// No Linux equivalent of the UAC prompt: a GUI process cannot ask the
/// kernel for privilege mid-run, and re-execing under pkexec/sudo from
/// inside the app would be a worse trust story than telling the user to
/// start it as root.
#[cfg(not(windows))]
pub fn relaunch_elevated() -> Option<i32> {
    None
}

#[cfg(test)]
mod tests {
    use super::args_tail;

    fn tail(cmdline: &str) -> String {
        let wide: Vec<u16> = cmdline.encode_utf16().collect();
        String::from_utf16(args_tail(&wide)).unwrap()
    }

    #[test]
    fn a_quoted_exe_path_with_spaces_is_skipped_whole() {
        assert_eq!(
            tail(r#""C:\Program Files\Firebreak\firebreak.exe" status --db "a b.db""#),
            r#"status --db "a b.db""#
        );
    }

    /// A quote opens or closes anywhere in the program name, not only at its
    /// start, and the name runs on past a closing quote until whitespace.
    #[test]
    fn a_quote_mid_token_in_the_exe_toggles_quoting() {
        assert_eq!(tail(r#""C:\a b"\fb.exe status"#), "status");
        assert_eq!(tail(r#"C:\"a b"\fb.exe status --no-ui"#), "status --no-ui");
        assert_eq!(tail(r#""C:\a b\fb".exe status"#), "status");
        assert_eq!(tail(r#"C:\"a b"\"c d"\fb.exe status"#), "status");
    }

    #[test]
    fn an_unquoted_exe_ends_at_the_first_space_or_tab() {
        assert_eq!(tail("firebreak.exe --no-ui"), "--no-ui");
        assert_eq!(tail("firebreak.exe\t--no-ui"), "--no-ui");
    }

    /// Only the whitespace after argv[0] goes; inside the tail, tabs, runs
    /// of spaces, escaped quotes and trailing backslashes are the user's and
    /// reach the child exactly as typed, for it to parse the same way.
    #[test]
    fn the_tail_is_passed_on_verbatim() {
        let rest = "--db \t \"x \\\"y\\\" z\\\\\"  --collect C:\\out\\ ";
        assert_eq!(tail(&format!("\"C:\\a b\\fb.exe\" \t {rest}")), rest);
        assert_eq!(tail(&format!("fb.exe {rest}")), rest);
    }

    #[test]
    fn no_arguments_is_an_empty_tail() {
        assert_eq!(tail(r#""C:\a b\fb.exe""#), "");
        assert_eq!(tail(r#""C:\a b\fb.exe"   "#), "");
        assert_eq!(tail("fb.exe"), "");
        assert_eq!(tail(""), "");
        // an unterminated quote swallows the line as the program name
        assert_eq!(tail(r#""C:\a b\fb.exe --no-ui"#), "");
    }
}
