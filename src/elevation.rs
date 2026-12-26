//! Elevation check via TokenElevation — everything this tool does (audit
//! policy, Security log, WFP enumeration, rule mutation) needs admin, except
//! answering `--version` and `--help`.
//!
//! On Windows the binary is manifested `asInvoker` so those two can answer
//! without a UAC prompt (#42). Every other run, the window included, is
//! handed to an elevated copy of itself ([`run_elevated_relay`]) and the
//! unelevated process does nothing but relay: it reads no evidence and
//! writes none. The copy's stdout and stderr come back over two named pipes
//! and its exit code becomes this process's, so a shell, a redirect or
//! `| Out-String` sees what an elevated run would have printed. Under
//! `requireAdministrator` none of that arrived: the elevated process had a
//! console of its own that closed with it.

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

/// What an unelevated run says when it cannot get an elevated copy going.
#[cfg(windows)]
pub const DECLINED: &str =
    "firebreak must run elevated (audit policy, Security log and WFP access \
     all require it). The elevation prompt was declined or unavailable.";

/// The internal argument an elevated copy is started with: `--elevated-relay
/// <name>` ahead of the user's own arguments. Honoured only as `argv[1]`, so
/// no user argument can be read as one, and never listed in `--help`.
#[cfg(any(windows, test))]
pub const RELAY_FLAG: &str = "--elevated-relay";

#[cfg(any(windows, test))]
const RELAY_PREFIX: &str = "firebreak-relay-";

/// A relay name is exactly what [`relay_name`] makes: the prefix, the
/// parent's pid and a 16-digit hex nonce. Anything else is refused, so the
/// argument cannot point an elevated process at some other pipe.
#[cfg(any(windows, test))]
fn valid_relay_name(name: &str) -> bool {
    let Some((pid, nonce)) = name
        .strip_prefix(RELAY_PREFIX)
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    (1..=10).contains(&pid.len())
        && pid.bytes().all(|b| b.is_ascii_digit())
        && nonce.len() == 16
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Split a leading `--elevated-relay <name>` off the arguments (program
/// name already removed). `None` when there is none, or when the name is
/// not one this binary would have made — the parser then refuses the flag as
/// an unknown argument.
#[cfg(any(windows, test))]
pub fn split_relay_arg(argv: &[std::ffi::OsString]) -> Option<(&str, &[std::ffi::OsString])> {
    match argv {
        [flag, name, rest @ ..] if flag == RELAY_FLAG => {
            let name = name.to_str().filter(|n| valid_relay_name(n))?;
            Some((name, rest))
        }
        _ => None,
    }
}

/// Join arguments into a command line that `CommandLineToArgvW`, the CRT
/// and Rust's std all split back into exactly these arguments (#42). The
/// relaunch used to quote only arguments containing a space, so an empty
/// argument vanished, and a quote or a trailing backslash (`"C:\\out dir\\"`)
/// reached the elevated run as something nobody typed.
///
/// UTF-16 in and out, so an argument that is not valid Unicode survives too.
#[cfg(any(windows, test))]
pub fn quote_command_line(args: &[Vec<u16>]) -> Vec<u16> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let needs_quotes = |a: &[u16]| {
        a.is_empty()
            || a.iter()
                .any(|&c| matches!(c, 0x20 | 0x09 | 0x0A | 0x0B) || c == QUOTE)
    };
    let mut line = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            line.push(b' ' as u16);
        }
        if !needs_quotes(arg) {
            line.extend_from_slice(arg);
            continue;
        }
        line.push(QUOTE);
        let mut backslashes = 0;
        for &c in arg {
            match c {
                BACKSLASH => backslashes += 1,
                // Backslashes are literal unless they precede a quote, so
                // only then are they doubled — plus one to escape the quote.
                QUOTE => {
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                    line.push(QUOTE);
                    backslashes = 0;
                }
                _ => {
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                    line.push(c);
                    backslashes = 0;
                }
            }
        }
        // ...and before the closing quote, which they would otherwise escape.
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
        line.push(QUOTE);
    }
    line
}

/// Hand this run to an elevated copy of the executable and relay it: its
/// stdout and stderr to this process's, its exit code returned for the
/// caller to exit with. Errors with [`DECLINED`] when the UAC prompt is
/// declined or the copy cannot start — never a degraded unelevated run.
///
/// `opens_window` runs show the copy normally (the window's first
/// `ShowWindow` may follow the start-up show state) and let go of a console
/// Windows made for this launch, so a double-click leaves no empty console
/// behind the app. Every other run starts the copy hidden: its output comes
/// here, not to a console of its own.
#[cfg(windows)]
pub fn run_elevated_relay(opens_window: bool) -> anyhow::Result<i32> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    let exe = std::env::current_exe()?;
    // A relative `--db` or bundle path must name the same file up there.
    let dir = std::env::current_dir()?;
    let user_args: Vec<Vec<u16>> = std::env::args_os()
        .skip(1)
        .map(|a| a.encode_wide().collect())
        .collect();
    let show = if opens_window { SW_SHOWNORMAL } else { SW_HIDE };
    if opens_window {
        crate::console::release_owned_console();
    }
    relay(
        |name| launch_elevated(&exe, &dir, name, &user_args, show.0),
        std::io::stdout(),
        std::io::stderr(),
    )
}

/// A started child, as the relay needs it: the pid its pipes must be
/// connected from, and a way to wait for its exit code.
#[cfg(windows)]
pub struct Spawned {
    pub pid: u32,
    pub wait: Box<dyn FnOnce() -> anyhow::Result<i32>>,
}

/// How long a pipe may go on draining after the child has exited. It ends at
/// once unless something the child started still holds the write end.
#[cfg(windows)]
const DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// The relay itself, with the launch and the sinks injectable so a test can
/// run it end to end without a UAC prompt. `spawn` gets the relay name to
/// pass on; the pipes exist before it runs, so the child cannot race them.
/// Returns the child's exit code.
#[cfg(windows)]
pub fn relay<O, E>(
    spawn: impl FnOnce(&str) -> anyhow::Result<Spawned>,
    out: O,
    err: E,
) -> anyhow::Result<i32>
where
    O: std::io::Write + Send + 'static,
    E: std::io::Write + Send + 'static,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let name = relay_name();
    let out_pipe = Pipe::create(&pipe_path(&name, "out"))?;
    let err_pipe = Pipe::create(&pipe_path(&name, "err"))?;
    let child = spawn(&name)?;
    let done = Arc::new(AtomicBool::new(false));
    let t_out = out_pipe.serve(child.pid, done.clone(), out);
    let t_err = err_pipe.serve(child.pid, done.clone(), err);
    let code = (child.wait)();

    // A pipe the child never opened is still waiting for a client. Connect
    // to it from here: the server sees `done` and a pid that is not the
    // child's, and returns instead of waiting for ever.
    done.store(true, Ordering::SeqCst);
    for (t, which) in [(t_out.is_finished(), "out"), (t_err.is_finished(), "err")] {
        if !t {
            poke(&pipe_path(&name, which));
        }
    }
    let deadline = std::time::Instant::now() + DRAIN;
    while !(t_out.is_finished() && t_err.is_finished()) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A pipe still held open past the deadline is abandoned, not waited on.
    let _ = joined(t_out);
    // The child failed before its stderr reached us — it could not open the
    // pipes, say — so whatever it printed went to a console nobody sees.
    // Say so rather than hand back a bare exit code.
    if let Some((false, mut err)) = joined(t_err) {
        let _ = writeln!(err, "{NOT_ATTACHED}").and_then(|()| err.flush());
    }
    code
}

#[cfg(windows)]
fn joined<T>(t: std::thread::JoinHandle<T>) -> Option<T> {
    t.is_finished().then(|| t.join().ok()).flatten()
}

/// What the caller sees when the elevated copy never attached its stderr.
/// ASCII: it goes straight to the stream, past the console folding.
#[cfg(windows)]
pub const NOT_ATTACHED: &str =
    "firebreak: the elevated copy could not connect its output back to this \
     process, so its messages were lost. Run firebreak from an elevated shell \
     to see them.";

/// `firebreak-relay-<pid>-<nonce>`. The nonce is not what keeps the pipes
/// ours — first-instance creation and the client-pid check do that — it only
/// keeps two runs from colliding.
#[cfg(windows)]
fn relay_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    format!("{RELAY_PREFIX}{}-{:016x}", std::process::id(), h.finish())
}

#[cfg(windows)]
fn pipe_path(name: &str, which: &str) -> String {
    format!(r"\\.\pipe\{name}-{which}")
}

#[cfg(windows)]
fn to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// The server end of one relay pipe. The raw handle is kept as an integer so
/// the pipe can move to the thread that serves it.
#[cfg(windows)]
struct Pipe(isize);

#[cfg(windows)]
impl Pipe {
    /// Inbound, one instance, local clients only, and refused outright if a
    /// pipe of that name already exists — so nobody can have created it
    /// first and be waiting to read what an elevated process writes.
    fn create(path: &str) -> anyhow::Result<Pipe> {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND,
        };
        use windows::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_WAIT,
        };

        let wide = to_wide(path.as_ref());
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                64 * 1024,
                0,
                None,
            )
        };
        if h.is_invalid() {
            anyhow::bail!(
                "creating the elevation relay pipe {path}: {}",
                windows::core::Error::from_win32()
            );
        }
        Ok(Pipe(h.0 as isize))
    }

    fn handle(&self) -> windows::Win32::Foundation::HANDLE {
        windows::Win32::Foundation::HANDLE(self.0 as _)
    }

    fn serve<W: std::io::Write + Send + 'static>(
        self,
        child: u32,
        done: std::sync::Arc<std::sync::atomic::AtomicBool>,
        mut sink: W,
    ) -> std::thread::JoinHandle<(bool, W)> {
        std::thread::spawn(move || {
            let attached = self.accept(child, &done);
            if attached {
                self.copy_to(&mut sink);
            }
            (attached, sink)
        })
    }

    /// Wait for the child to connect. Any other client is disconnected
    /// unread; once `done` is set, one ends the wait.
    fn accept(&self, child: u32, done: &std::sync::atomic::AtomicBool) -> bool {
        use windows::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED};
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        };

        loop {
            // Already connected (or connected and gone) before we asked is
            // still a client to check, and its bytes are still to be read.
            let connected = match unsafe { ConnectNamedPipe(self.handle(), None) } {
                Ok(()) => true,
                Err(e) => {
                    e.code() == ERROR_PIPE_CONNECTED.to_hresult()
                        || e.code() == ERROR_NO_DATA.to_hresult()
                }
            };
            let mut pid = 0u32;
            if connected
                && unsafe { GetNamedPipeClientProcessId(self.handle(), &mut pid) }.is_ok()
                && pid == child
            {
                return true;
            }
            if !connected || done.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            let _ = unsafe { DisconnectNamedPipe(self.handle()) };
        }
    }

    /// Copy until the child's end closes. A sink that fails (no console any
    /// more) does not stop the reading: a child blocked on a full pipe would
    /// never exit.
    fn copy_to(&self, sink: &mut impl std::io::Write) {
        use windows::Win32::Storage::FileSystem::ReadFile;

        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut n = 0u32;
            if unsafe { ReadFile(self.handle(), Some(&mut buf), Some(&mut n), None) }.is_err() {
                return;
            }
            let _ = sink
                .write_all(&buf[..n as usize])
                .and_then(|()| sink.flush());
        }
    }
}

#[cfg(windows)]
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.handle()) };
    }
}

/// Open a relay pipe as a client. The child does this to attach; the parent
/// does it only to end a wait (see [`relay`]). Identification level: the
/// pipe's server is the unelevated process, and it must not be able to
/// impersonate the elevated one.
#[cfg(windows)]
fn open_pipe(path: &str) -> windows::core::Result<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };

    let wide = to_wide(path.as_ref());
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            HANDLE::default(),
        )
    }
}

#[cfg(windows)]
fn poke(path: &str) {
    if let Ok(h) = open_pipe(path) {
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(h) };
    }
}

/// Start the elevated copy through UAC: `--elevated-relay <name>` and then
/// the user's arguments, each quoted so it arrives exactly as typed.
#[cfg(windows)]
fn launch_elevated(
    exe: &std::path::Path,
    dir: &std::path::Path,
    name: &str,
    user_args: &[Vec<u16>],
    show: i32,
) -> anyhow::Result<Spawned> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessId, WaitForSingleObject, INFINITE,
    };
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };

    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let mut argv = vec![wide(RELAY_FLAG), wide(name)];
    argv.extend(user_args.iter().cloned());
    let mut params = quote_command_line(&argv);
    params.push(0);
    let exe_w = to_wide(exe.as_os_str());
    let dir_w = to_wide(dir.as_os_str());
    let verb = to_wide("runas".as_ref());

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR(dir_w.as_ptr()),
        nShow: show,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        if e.code() == ERROR_CANCELLED.to_hresult() {
            anyhow::bail!("{DECLINED}");
        }
        anyhow::bail!("{DECLINED} ({e})");
    }
    if info.hProcess.is_invalid() {
        anyhow::bail!("{DECLINED}");
    }
    let pid = unsafe { GetProcessId(info.hProcess) };
    let process = info.hProcess.0 as isize;
    Ok(Spawned {
        pid,
        wait: Box::new(move || {
            let h = HANDLE(process as _);
            let mut code = 1u32;
            let ok = unsafe {
                WaitForSingleObject(h, INFINITE);
                let ok = GetExitCodeProcess(h, &mut code).is_ok();
                let _ = CloseHandle(h);
                ok
            };
            Ok(if ok { code as i32 } else { 1 })
        }),
    })
}

/// The child's half: point stdout and stderr at the parent's relay pipes.
/// Rust's std looks the handle up on every write, so everything printed
/// from here on goes to the caller, folded for a pipe like any redirect.
#[cfg(windows)]
pub fn attach_relay(name: &str) -> anyhow::Result<()> {
    use windows::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

    for (which, std_handle) in [("out", STD_OUTPUT_HANDLE), ("err", STD_ERROR_HANDLE)] {
        let path = pipe_path(name, which);
        // Busy only while the server is turning away some other client.
        let mut tries = 0;
        let h = loop {
            match open_pipe(&path) {
                Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                r => break r,
            }
        };
        let h = h.map_err(|e| anyhow::anyhow!("opening the elevation relay pipe {path}: {e}"))?;
        // Kept open for the life of the process: it is stdout now.
        unsafe { SetStdHandle(std_handle, h) }?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{quote_command_line, split_relay_arg, valid_relay_name, RELAY_FLAG};
    use std::ffi::OsString;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// A test copy of the argument splitter Rust's std and the CRT use
    /// (`CommandLineToArgvW`'s rules for everything after the program
    /// name), so the quoting is checked against a parser, not against
    /// strings this file also wrote.
    fn split(line: &[u16]) -> Vec<Vec<u16>> {
        const QUOTE: u16 = b'"' as u16;
        const BACKSLASH: u16 = b'\\' as u16;
        let ws = |c: u16| c == b' ' as u16 || c == b'\t' as u16;
        let mut args = Vec::new();
        let mut i = 0;
        loop {
            while i < line.len() && ws(line[i]) {
                i += 1;
            }
            if i == line.len() {
                return args;
            }
            let mut arg = Vec::new();
            let mut quoted = false;
            while i < line.len() && (quoted || !ws(line[i])) {
                let mut n = 0;
                while i < line.len() && line[i] == BACKSLASH {
                    n += 1;
                    i += 1;
                }
                if i < line.len() && line[i] == QUOTE {
                    arg.extend(std::iter::repeat_n(BACKSLASH, n / 2));
                    if n % 2 == 1 {
                        arg.push(QUOTE);
                    } else if quoted && line.get(i + 1) == Some(&QUOTE) {
                        arg.push(QUOTE);
                        i += 1;
                    } else {
                        quoted = !quoted;
                    }
                    i += 1;
                } else {
                    arg.extend(std::iter::repeat_n(BACKSLASH, n));
                    if i < line.len() && (quoted || !ws(line[i])) {
                        arg.push(line[i]);
                        i += 1;
                    }
                }
            }
            args.push(arg);
        }
    }

    fn quoted(args: &[&str]) -> String {
        let args: Vec<Vec<u16>> = args.iter().map(|a| wide(a)).collect();
        String::from_utf16(&quote_command_line(&args)).unwrap()
    }

    #[test]
    fn arguments_are_quoted_by_the_msvc_rules() {
        for (args, line) in [
            (&["status", "--json"][..], r#"status --json"#),
            (&[""], r#""""#),
            (&["a b"], r#""a b""#),
            (&["a\tb"], "\"a\tb\""),
            (&[r#"x"y"#], r#""x\"y""#),
            (&[r#"C:\a b\"#], r#""C:\a b\\""#),
            (&[r#"C:\out\"#], r#"C:\out\"#),
            (&[r#"a\\"b"#], r#""a\\\\\"b""#),
            (&[r#"a\b c"#], r#""a\b c""#),
        ] {
            assert_eq!(quoted(args), line, "{args:?}");
        }
    }

    /// The elevated child must parse exactly what the user typed (#42): the
    /// old relaunch quoted only arguments with a space in them, so these
    /// reached it altered or dropped.
    #[test]
    fn every_argument_survives_the_round_trip() {
        let args: Vec<Vec<u16>> = [
            "",
            "status",
            "--db",
            r#".\a b.db"#,
            r#"C:\out dir\"#,
            r#"C:\out\"#,
            r#"x"y"#,
            r#"\""#,
            r#"a\\\"b c\\"#,
            "tab\there",
            "new\nline",
            "  lead and trail  ",
            "Règle — Fähre",
        ]
        .iter()
        .map(|a| wide(a))
        .collect();
        assert_eq!(split(&quote_command_line(&args)), args);
        // Each alone, so a neighbour cannot mask a bad one.
        for a in &args {
            assert_eq!(
                split(&quote_command_line(std::slice::from_ref(a))),
                vec![a.clone()]
            );
        }
        // Not valid Unicode: still passed on unit for unit.
        let lone = vec![vec![0xD800u16, b' ' as u16]];
        assert_eq!(split(&quote_command_line(&lone)), lone);
    }

    #[test]
    fn only_a_name_this_binary_makes_is_a_relay_name() {
        assert!(valid_relay_name("firebreak-relay-4242-0123456789abcdef"));
        for bad in [
            "",
            "firebreak-relay-",
            "firebreak-relay-4242",
            "firebreak-relay--0123456789abcdef",
            "firebreak-relay-42a-0123456789abcdef",
            "firebreak-relay-4242-0123456789ABCDEF",
            "firebreak-relay-4242-0123456789abcde",
            "firebreak-relay-4242-0123456789abcdef0",
            "firebreak-relay-4242-0123456789abcdef\\..\\x",
            "other-relay-4242-0123456789abcdef",
            r"\\.\pipe\firebreak-relay-4242-0123456789abcdef",
            "firebreak-relay-12345678901-0123456789abcdef",
        ] {
            assert!(!valid_relay_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_relay_argument_is_honoured_only_first_and_well_formed() {
        let os = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let name = "firebreak-relay-7-00000000deadbeef";

        let argv = os(&[RELAY_FLAG, name, "status", "--json"]);
        let (got, rest) = split_relay_arg(&argv).expect("leading relay argument");
        assert_eq!(got, name);
        assert_eq!(rest, &os(&["status", "--json"])[..]);

        let argv = os(&[RELAY_FLAG, name]);
        assert_eq!(split_relay_arg(&argv).map(|(_, r)| r.len()), Some(0));

        for argv in [
            os(&["status", RELAY_FLAG, name]),
            os(&[RELAY_FLAG]),
            os(&[RELAY_FLAG, "firebreak-relay-7-nothex"]),
            os(&[RELAY_FLAG, "--no-ui"]),
            os(&[]),
        ] {
            assert!(split_relay_arg(&argv).is_none(), "{argv:?}");
        }
    }

    /// The child half of the relay test below: attaches, writes one line to
    /// each stream and exits 7. Inert unless that test started it.
    #[cfg(windows)]
    #[test]
    #[ignore = "run as a child by an_elevated_childs_output_and_exit_code_reach_the_caller"]
    fn relay_child() {
        use std::io::Write;
        let Ok(name) = std::env::var("FB_RELAY_TEST_PIPE") else {
            return;
        };
        super::attach_relay(&name).unwrap();
        // Straight to the handles: print! would go to the test capture.
        let mut out = std::io::stdout();
        out.write_all(b"relayed to stdout\n").unwrap();
        out.flush().unwrap();
        let mut err = std::io::stderr();
        err.write_all(b"relayed to stderr\n").unwrap();
        err.flush().unwrap();
        std::process::exit(7);
    }

    /// A child that never attaches: the relay must still return, and say so.
    #[cfg(windows)]
    #[test]
    #[ignore = "run as a child by a_child_that_never_connects_does_not_hang_the_caller"]
    fn relay_child_silent() {
        if std::env::var("FB_RELAY_TEST_PIPE").is_ok() {
            std::process::exit(3);
        }
    }

    /// A sink the test can still read after the relay has moved it into a
    /// thread.
    #[cfg(windows)]
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(windows)]
    impl std::io::Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run one of the child tests above through the relay: its exit code,
    /// and what reached each sink.
    #[cfg(windows)]
    fn run_child(test: &'static str) -> (i32, Vec<u8>, Vec<u8>) {
        let (out, err) = (Shared::default(), Shared::default());
        let code = super::relay(
            |name| {
                let mut child = std::process::Command::new(std::env::current_exe()?)
                    .args(["--exact", "--ignored", test])
                    .env("FB_RELAY_TEST_PIPE", name)
                    // Nothing may arrive the inherited way: only the pipes.
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()?;
                Ok(super::Spawned {
                    pid: child.id(),
                    wait: Box::new(move || Ok(child.wait()?.code().unwrap_or(1))),
                })
            },
            out.clone(),
            err.clone(),
        )
        .expect("relay");
        let take = |s: Shared| std::mem::take(&mut *s.0.lock().unwrap());
        (code, take(out), take(err))
    }

    /// C7: the elevated child's output never reached the caller. The relay
    /// is the same code the UAC path runs, minus the prompt.
    #[cfg(windows)]
    #[test]
    fn an_elevated_childs_output_and_exit_code_reach_the_caller() {
        let (code, out, err) = run_child("elevation::tests::relay_child");
        assert_eq!(code, 7);
        assert_eq!(out, b"relayed to stdout\n");
        assert_eq!(err, b"relayed to stderr\n");
    }

    #[cfg(windows)]
    #[test]
    fn a_child_that_never_connects_does_not_hang_the_caller() {
        let (code, out, err) = run_child("elevation::tests::relay_child_silent");
        assert_eq!(code, 3);
        assert!(out.is_empty());
        // Not a bare exit code: the caller is told its output was lost.
        assert_eq!(err, format!("{}\n", super::NOT_ATTACHED).as_bytes());
    }
}
