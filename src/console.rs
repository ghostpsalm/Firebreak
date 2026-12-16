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

#[cfg(test)]
mod tests {
    use super::owns_console;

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
}
