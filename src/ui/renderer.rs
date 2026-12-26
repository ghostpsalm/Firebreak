//! Which graphics renderer the window tries, in what order (#39).
//!
//! eframe's default, glow, needs OpenGL 2.0. Hyper-V guests, GPU-less
//! servers and many RDP sessions have only Windows' built-in OpenGL 1.1, so
//! on Windows the window first tries wgpu limited to Direct3D 12: a real GPU
//! if there is one, else WARP, the software rasterizer every Windows ships.
//! Glow stays as the fallback. Linux keeps glow alone (see `Cargo.toml`).
//!
//! Each attempt is one [`Backend`], which supplies both the eframe renderer
//! and the label the failure message shows, so the two cannot come apart.

/// One renderer the window can try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// wgpu on Direct3D 12, hardware or WARP.
    #[cfg(any(windows, test))]
    Wgpu,
    /// OpenGL 2.0+ through glow.
    Glow,
}

#[cfg(any(windows, test))]
const WINDOWS_ORDER: [Backend; 2] = [Backend::Wgpu, Backend::Glow];

#[cfg(any(not(windows), test))]
const LINUX_ORDER: [Backend; 1] = [Backend::Glow];

/// The attempts on this platform, first to last.
pub fn order() -> &'static [Backend] {
    #[cfg(windows)]
    return &WINDOWS_ORDER;
    #[cfg(not(windows))]
    return &LINUX_ORDER;
}

impl Backend {
    pub const fn label(self) -> &'static str {
        match self {
            #[cfg(any(windows, test))]
            Backend::Wgpu => "Direct3D 12 / WARP (wgpu)",
            Backend::Glow => "OpenGL (glow)",
        }
    }

    /// The eframe renderer this backend asks for. A `const fn` so the
    /// Windows clippy leg can check it against the label at compile time
    /// (see the tests): no gate leg runs Windows tests.
    #[cfg(windows)]
    pub const fn renderer(self) -> eframe::Renderer {
        match self {
            Backend::Wgpu => eframe::Renderer::Wgpu,
            Backend::Glow => eframe::Renderer::Glow,
        }
    }

    /// `base` with this backend selected. wgpu is held to DX12 so the
    /// attempt is exactly "D3D12 hardware, else WARP" and cannot settle on a
    /// half-working Vulkan or GL adapter instead. Power preference stays at
    /// its default, HighPerformance, which still falls back to a CPU adapter.
    #[cfg(windows)]
    pub fn options(self, base: eframe::NativeOptions) -> eframe::NativeOptions {
        let renderer = self.renderer();
        match renderer {
            eframe::Renderer::Wgpu => eframe::NativeOptions {
                renderer,
                wgpu_options: egui_wgpu_configuration(),
                ..base
            },
            _ => eframe::NativeOptions { renderer, ..base },
        }
    }

    #[cfg(not(windows))]
    pub fn options(self, base: eframe::NativeOptions) -> eframe::NativeOptions {
        eframe::NativeOptions {
            renderer: eframe::Renderer::Glow,
            ..base
        }
    }
}

/// The only wgpu backend the window may use: D3D12, hardware or WARP.
#[cfg(windows)]
const WGPU_BACKENDS: wgpu::Backends = wgpu::Backends::DX12;

#[cfg(windows)]
fn egui_wgpu_configuration() -> eframe::egui_wgpu::WgpuConfiguration {
    eframe::egui_wgpu::WgpuConfiguration {
        supported_backends: WGPU_BACKENDS,
        ..Default::default()
    }
}

/// What to tell someone whose window could not open: every attempt, in
/// order, with its error, and the way to the same evidence without one.
pub fn failure_message(tried: &[(Backend, String)]) -> String {
    let attempts = tried
        .iter()
        .map(|(b, e)| format!("{}: {e}", b.label()))
        .collect::<Vec<_>>()
        .join("; ");
    let elevated = if cfg!(windows) {
        "from an elevated prompt"
    } else {
        "with sudo"
    };
    format!(
        "Firebreak could not open its window: no graphics renderer could start. \
         Tried: {attempts}.\n\n\
         The command line needs no display: run `firebreak report` (or \
         `firebreak --no-ui`) {elevated} for the same rule-usage report."
    )
}

/// Put the failure in front of someone who has no console to read it on:
/// a Start Menu launch, whose console `release_owned_console` has freed.
/// From a terminal or over SSH stderr is already visible, and a modal there
/// could sit unanswered, so it is shown only when no console is attached.
#[cfg(windows)]
pub fn show_failure(message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Console::GetConsoleProcessList;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let mut pids = [0u32; 1];
    if unsafe { GetConsoleProcessList(&mut pids) } != 0 {
        return;
    }
    let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    let title: Vec<u16> = "Firebreak".encode_utf16().chain(Some(0)).collect();
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
pub fn show_failure(_message: &str) {}

#[cfg(test)]
mod tests;
