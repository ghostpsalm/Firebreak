//! Launching Firebreak from the desktop on Linux.
//!
//! An ELF binary has nowhere to carry an icon — there is no equivalent of
//! Windows' resource section, and a file manager will not run an executable
//! by double-click anyway. What Linux has instead is a *desktop entry*: a
//! `.desktop` file naming the command, and an icon installed into the icon
//! theme by name. This module writes both, plus a launcher between them.
//!
//! The launcher exists for one reason. Firebreak needs root — the rule
//! files, the packet counters and `/proc/<pid>/exe` for other users'
//! processes are all root-only, and the Linux path refuses to run
//! unprivileged rather than silently attributing less than it should. So
//! something has to elevate, and there are two ways to do it:
//!
//!  * the app re-execs itself under pkexec when it finds it is not root, or
//!  * the desktop entry starts an already-elevated process.
//!
//! Firebreak does the second. The first is what [`crate::elevation`]
//! deliberately refuses: a process that elevates *itself* asks the user to
//! trust a decision made after it was already running. Here the elevation
//! happens before Firebreak starts, through the desktop's own polkit agent,
//! and the binary keeps its "started as root or refuse" property untouched.
//!
//! The launcher forwards the display environment, which pkexec otherwise
//! strips, or the window has no compositor to open on. That does mean a root
//! process connecting to the user's display — the standing trade-off for any
//! GUI that needs privilege, and the same one Windows makes with a
//! `requireAdministrator` manifest.

#[cfg(target_os = "linux")]
use anyhow::{Context, Result};

// Where each piece goes. All under `/usr`, so installing needs the root the
// program already requires. Linux-only, like everything else here — a
// desktop entry is not a thing Windows has.
#[cfg(target_os = "linux")]
pub const DESKTOP_FILE: &str = "/usr/share/applications/firebreak.desktop";
#[cfg(target_os = "linux")]
pub const ICON_FILE: &str = "/usr/share/icons/hicolor/256x256/apps/firebreak.png";
#[cfg(any(target_os = "linux", test))]
pub const LAUNCHER: &str = "/usr/libexec/firebreak-launch";

/// The launcher script. `exec`s in place so the desktop sees Firebreak's own
/// exit status, and forwards only the four variables a GUI needs to find the
/// session — not the whole environment, which is what pkexec is careful to
/// drop.
#[cfg(any(target_os = "linux", test))]
pub fn launcher_script(exe: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Installed by `firebreak --install-desktop`. Starts Firebreak with the\n\
         # privilege it requires, keeping the session's display reachable.\n\
         set -eu\n\
         EXE={exe}\n\
         if [ \"$(id -u)\" = 0 ]; then\n\
         \x20   exec \"$EXE\" \"$@\"\n\
         fi\n\
         exec pkexec env \\\n\
         \x20   DISPLAY=\"${{DISPLAY-}}\" \\\n\
         \x20   WAYLAND_DISPLAY=\"${{WAYLAND_DISPLAY-}}\" \\\n\
         \x20   XDG_RUNTIME_DIR=\"${{XDG_RUNTIME_DIR-}}\" \\\n\
         \x20   XAUTHORITY=\"${{XAUTHORITY-}}\" \\\n\
         \x20   \"$EXE\" \"$@\"\n"
    )
}

/// The desktop entry. `Exec` points at the launcher, never at the binary
/// directly: launched straight, Firebreak would exit immediately with the
/// "must run as root" error and the user would see a window that never
/// appeared.
#[cfg(any(target_os = "linux", test))]
pub fn desktop_entry() -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=Firebreak\n\
         Comment=Observe first. Enforce with confidence. Firewall rule-usage auditor\n\
         Exec={LAUNCHER}\n\
         Icon=firebreak\n\
         Terminal=false\n\
         Categories=System;Security;Monitor;\n\
         Keywords=firewall;firewalld;ufw;nftables;audit;\n\
         StartupNotify=true\n"
    )
}

/// Characters that would break out of the launcher's `EXE=` assignment.
/// Refusing beats emitting a script that runs something other than intended.
#[cfg(any(target_os = "linux", test))]
pub fn path_is_safe(exe: &str) -> bool {
    !exe.is_empty() && !exe.contains(['"', '\'', ' ', '\t', '\n', '$', '`', '\\'])
}

/// Install the desktop entry, icon and launcher for the running binary.
#[cfg(target_os = "linux")]
pub fn install() -> Result<String> {
    let exe = std::env::current_exe().context("finding this executable's own path")?;
    install_at(&exe)
}

/// Present on a host where the .deb, .rpm or Arch package is installed. Its
/// first line names the manager (`apt`, `dnf`, `pacman`). The package also
/// ships the desktop entry, launcher and icons, so their owner is the
/// package database and nothing here may write or remove them (#45).
#[cfg(target_os = "linux")]
pub const PACKAGE_MARKER: &str = "/usr/lib/firebreak/packaged";

/// The line [`launcher_script`] writes and a packaged launcher does not —
/// how a launcher this module wrote is told apart from anyone else's.
#[cfg(target_os = "linux")]
pub const SELF_INSTALLED: &str = "# Installed by `firebreak --install-desktop`.";

/// Who owns the desktop entry on this host.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Nothing installed: free to write.
    Absent,
    /// Written by `--install-desktop`: free to rewrite or remove.
    SelfInstalled,
    /// Shipped by a package: its package manager's to change.
    Package,
    /// Something else is at our paths. Overwriting it would destroy a
    /// file nobody asked Firebreak to touch.
    Foreign,
}

/// [`Ownership`] of the entry under `root` (`/` in production).
#[cfg(target_os = "linux")]
pub fn ownership_under(root: &std::path::Path) -> Ownership {
    if marker_under(root).is_some() {
        return Ownership::Package;
    }
    match std::fs::read_to_string(under(root, LAUNCHER)) {
        Ok(s) if s.contains(SELF_INSTALLED) => Ownership::SelfInstalled,
        Ok(_) => Ownership::Foreign,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A desktop file without its launcher: ours only if it is
            // exactly what we would write.
            match std::fs::read_to_string(under(root, DESKTOP_FILE)) {
                Ok(s) if s == desktop_entry() => Ownership::SelfInstalled,
                Ok(_) => Ownership::Foreign,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ownership::Absent,
                Err(_) => Ownership::Foreign,
            }
        }
        // Unreadable is not evidence that it is ours.
        Err(_) => Ownership::Foreign,
    }
}

/// `path` (absolute) re-rooted under `root`.
#[cfg(target_os = "linux")]
pub fn under(root: &std::path::Path, path: &str) -> std::path::PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The marker's text under `root`, or `None` when there is no marker. One
/// that exists but cannot be read counts as present, with no text: this is
/// the single reading both the desktop entry's ownership and the updater
/// use, so they cannot disagree about whether a package is installed, and
/// both fail closed.
#[cfg(target_os = "linux")]
pub fn marker_under(root: &std::path::Path) -> Option<String> {
    match std::fs::read_to_string(under(root, PACKAGE_MARKER)) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(String::new()),
    }
}

/// The package manager named by the marker under `root`, for messages.
#[cfg(target_os = "linux")]
fn marker_manager(root: &std::path::Path) -> Option<crate::update::Manager> {
    crate::update::Manager::from_marker(&marker_under(root)?)
}

/// Install pointing at `exe`. Idempotent: run it again after moving or
/// replacing the binary and the launcher follows.
///
/// The path is taken as an argument rather than read from `current_exe()`
/// because the one caller that is not the CLI — the updater, through
/// [`refresh`] — runs *after*
/// swapping binaries, and by then `/proc/self/exe` names the displaced old
/// file. A launcher pointing there would break at the next cleanup.
#[cfg(target_os = "linux")]
pub fn install_at(exe: &std::path::Path) -> Result<String> {
    let root = std::path::Path::new("/");
    let written = install_under(root, exe)?;
    if ownership_under(root) == Ownership::SelfInstalled {
        refresh_caches();
    }
    Ok(written)
}

/// Point an entry `--install-desktop` wrote at `exe`, after an update moved
/// the binary. Returns whether it did. Anything else is left exactly as it
/// is: a package's launcher belongs to the package database, and rewriting
/// it from a portable copy points the packaged menu entry at that copy
/// (#45); with no entry at all, an update is no reason to create one.
#[cfg(target_os = "linux")]
pub fn refresh(exe: &std::path::Path) -> Result<bool> {
    let refreshed = refresh_under(std::path::Path::new("/"), exe)?;
    if refreshed {
        refresh_caches();
    }
    Ok(refreshed)
}

#[cfg(target_os = "linux")]
pub fn refresh_under(root: &std::path::Path, exe: &std::path::Path) -> Result<bool> {
    if ownership_under(root) != Ownership::SelfInstalled {
        return Ok(false);
    }
    install_under(root, exe)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn refresh_caches() {
    // Best effort: most desktops notice a new entry on their own, and a
    // missing cache tool is not a failure worth refusing the install over.
    for (bin, args) in [
        ("update-desktop-database", vec!["/usr/share/applications"]),
        (
            "gtk-update-icon-cache",
            vec!["-q", "-t", "-f", "/usr/share/icons/hicolor"],
        ),
    ] {
        if let Some(path) = crate::syspath::system_tool(bin) {
            let _ = crate::syspath::command(path).args(&args).status();
        }
    }
}

/// [`install_at`] with every path under `root`, so tests can run it.
#[cfg(target_os = "linux")]
pub fn install_under(root: &std::path::Path, exe: &std::path::Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;

    match ownership_under(root) {
        Ownership::Absent | Ownership::SelfInstalled => {}
        Ownership::Package => {
            return Ok(format!(
                "Firebreak's package already provides the desktop entry ({DESKTOP_FILE}); \
                 {} manages it, so nothing was changed.",
                marker_manager(root).map_or("the package manager", |m| m.name())
            ))
        }
        Ownership::Foreign => anyhow::bail!(
            "{LAUNCHER} or {DESKTOP_FILE} exists but was not written by \
             `firebreak --install-desktop`; refusing to overwrite it. Remove it first \
             if it should be replaced."
        ),
    }

    let exe = exe
        .canonicalize()
        .with_context(|| format!("resolving {}", exe.display()))?;
    let exe = exe.to_str().context("executable path is not valid UTF-8")?;
    if !path_is_safe(exe) {
        anyhow::bail!(
            "the executable path contains characters the launcher cannot quote safely: {exe}\n\
             Move it somewhere plain — /usr/local/bin/firebreak — and run this again."
        );
    }

    for (path, body, mode) in [
        (LAUNCHER, launcher_script(exe), 0o755),
        (DESKTOP_FILE, desktop_entry(), 0o644),
    ] {
        let path = under(root, path);
        let dir = path.parent().context("no parent")?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting mode on {}", path.display()))?;
    }

    // The icon is already inside the binary for the window's own title bar;
    // the theme needs it as a file under a name the entry can reference.
    let icon = under(root, ICON_FILE);
    let icon_dir = icon.parent().context("no parent")?;
    std::fs::create_dir_all(icon_dir)
        .with_context(|| format!("creating {}", icon_dir.display()))?;
    std::fs::write(&icon, crate::ui::APP_ICON_PNG)
        .with_context(|| format!("writing {ICON_FILE}"))?;

    Ok(format!(
        "Installed the desktop entry. Firebreak now appears in the application menu \
         and asks for authorisation when launched.\n  {DESKTOP_FILE}\n  {ICON_FILE}\n  \
         {LAUNCHER} -> {exe}"
    ))
}

/// Remove what [`install_at`] wrote. Idempotent: a missing file is not an
/// error, because the point is to end with none of them present.
#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<String> {
    uninstall_under(std::path::Path::new("/"))
}

/// [`uninstall`] with every path under `root`, so tests can run it.
#[cfg(target_os = "linux")]
pub fn uninstall_under(root: &std::path::Path) -> Result<String> {
    match ownership_under(root) {
        Ownership::Absent | Ownership::SelfInstalled => {}
        Ownership::Package => match marker_manager(root) {
            Some(m) => anyhow::bail!(
                "the desktop entry belongs to Firebreak's package, so {} owns it; remove \
                 the package instead: `{}`",
                m.name(),
                m.remove_command()
            ),
            None => anyhow::bail!(
                "the desktop entry belongs to Firebreak's package; remove the package instead"
            ),
        },
        Ownership::Foreign => anyhow::bail!(
            "{LAUNCHER} or {DESKTOP_FILE} was not written by `firebreak --install-desktop`; \
             leaving it alone"
        ),
    }
    let mut removed = Vec::new();
    for path in [DESKTOP_FILE, ICON_FILE, LAUNCHER] {
        match std::fs::remove_file(under(root, path)) {
            Ok(()) => removed.push(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::Error::new(e).context(format!("removing {path}"))),
        }
    }
    if removed.is_empty() {
        return Ok("No desktop entry was installed; nothing to remove.".into());
    }
    Ok(format!(
        "Removed the desktop entry:\n  {}",
        removed.join("\n  ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_launches_through_the_launcher_not_the_binary() {
        let e = desktop_entry();
        assert!(
            e.contains(&format!("Exec={LAUNCHER}")),
            "launching the binary directly would exit with 'must run as root' and \
             show the user nothing at all"
        );
        assert!(
            e.contains("Icon=firebreak"),
            "must match the installed icon name"
        );
        assert!(e.starts_with("[Desktop Entry]\n"));
        assert!(e.contains("Terminal=false"));
    }

    /// pkexec drops the environment. Without these four the process starts,
    /// finds no compositor and dies — which reads as "the launcher is broken".
    #[test]
    fn the_launcher_forwards_what_a_window_needs_to_open() {
        let s = launcher_script("/usr/local/bin/firebreak");
        for var in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XAUTHORITY",
        ] {
            assert!(s.contains(&format!("{var}=")), "{var} must be forwarded");
        }
        assert!(s.contains("exec pkexec env"));
        assert!(s.starts_with("#!/bin/sh\n"));
    }

    /// The launcher assigns the path unquoted, so anything the shell would
    /// re-interpret has to be refused rather than written out.
    #[test]
    fn a_path_the_launcher_cannot_quote_is_refused() {
        assert!(path_is_safe("/usr/local/bin/firebreak"));
        assert!(path_is_safe("/opt/firebreak-0.7/firebreak"));
        for bad in [
            "/home/a b/firebreak",
            "/tmp/$(id)/firebreak",
            "/tmp/`id`/firebreak",
            "/tmp/it's/firebreak",
            "/tmp/\"q\"/firebreak",
            "",
        ] {
            assert!(!path_is_safe(bad), "{bad:?} must be refused");
        }
    }

    /// Already root — from a terminal, or a desktop that elevated for us —
    /// must not prompt a second time.
    #[test]
    fn running_as_root_skips_the_prompt() {
        let s = launcher_script("/usr/local/bin/firebreak");
        let root_branch = s.find("id -u").expect("checks for root");
        let pkexec = s.find("exec pkexec").expect("elevates otherwise");
        assert!(root_branch < pkexec, "the root check has to come first");
        assert!(s.contains("exec \"$EXE\" \"$@\""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_package_owns_the_marker_directory() {
        // rpm does not own a parent directory it merely creates, so without
        // this entry `dnf remove` leaves /usr/lib/firebreak behind (#45).
        let nfpm = include_str!("../packaging/nfpm.yaml");
        let dir = PACKAGE_MARKER.rsplit_once('/').unwrap().0;
        let entry = format!("  - dst: {dir}\n    type: dir\n");
        let at = nfpm
            .find(&entry)
            .expect("no type: dir entry for the marker directory");
        let block = nfpm[at + entry.len()..].split("\n  - ").next().unwrap();
        assert!(
            !block.contains("packager:"),
            "the directory must be owned by every format, not one"
        );
    }

    /// Each format ships the marker naming its own manager, at the path the
    /// code reads, and the binary where the updater looks for it (#45).
    #[cfg(target_os = "linux")]
    #[test]
    fn each_package_format_ships_its_own_manager_marker() {
        use crate::update::Manager;
        let nfpm = include_str!("../packaging/nfpm.yaml");
        assert!(nfpm.contains(&format!("dst: {}\n", crate::update::PACKAGED_EXE)));
        for (packager, manager, text) in [
            ("deb", Manager::Apt, include_str!("../packaging/marker/apt")),
            ("rpm", Manager::Dnf, include_str!("../packaging/marker/dnf")),
            (
                "archlinux",
                Manager::Pacman,
                include_str!("../packaging/marker/pacman"),
            ),
        ] {
            assert!(nfpm.contains(&format!(
                "src: ./packaging/marker/{}\n    dst: {PACKAGE_MARKER}\n    \
                 packager: {packager}\n",
                manager.name()
            )));
            assert_eq!(Manager::from_marker(text), Some(manager), "{packager}");
        }
    }
}
