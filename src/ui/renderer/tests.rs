//! The renderer table and failure message (#39). Kept beside `renderer.rs`
//! rather than inline so a mutation of the code under test never lands in
//! the test's own file.

use super::*;

#[test]
fn windows_tries_wgpu_then_glow() {
    assert_eq!(WINDOWS_ORDER, [Backend::Wgpu, Backend::Glow]);
}

#[test]
fn linux_tries_glow_only() {
    assert_eq!(LINUX_ORDER, [Backend::Glow]);
}

#[test]
fn this_platform_uses_its_own_order() {
    #[cfg(windows)]
    assert_eq!(order(), &WINDOWS_ORDER);
    #[cfg(not(windows))]
    assert_eq!(order(), &LINUX_ORDER);
}

#[test]
fn labels_are_distinct_and_name_the_renderer() {
    assert_ne!(Backend::Wgpu.label(), Backend::Glow.label());
    assert!(Backend::Wgpu.label().contains("wgpu"));
    assert!(Backend::Wgpu.label().contains("WARP"));
    assert!(Backend::Glow.label().contains("glow"));
}

/// The Windows mapping, checked where a gate leg can see it. Nothing runs
/// Windows tests (the gate cross-compiles from Linux and executes nothing),
/// but the Windows clippy leg is `--all-targets` and evaluates this constant,
/// so a backend whose label and renderer disagree, or a wgpu attempt that is
/// not held to DX12, fails the gate rather than a Hyper-V guest (#39, C3).
#[cfg(windows)]
const _: () = {
    const fn contains(hay: &str, needle: &str) -> bool {
        let (h, n) = (hay.as_bytes(), needle.as_bytes());
        let mut i = 0;
        while i + n.len() <= h.len() {
            let mut j = 0;
            while j < n.len() && h[i + j] == n[j] {
                j += 1;
            }
            if j == n.len() {
                return true;
            }
            i += 1;
        }
        false
    }
    let mut i = 0;
    while i < WINDOWS_ORDER.len() {
        let b = WINDOWS_ORDER[i];
        match b.renderer() {
            eframe::Renderer::Wgpu => assert!(contains(b.label(), "(wgpu)")),
            eframe::Renderer::Glow => assert!(contains(b.label(), "(glow)")),
        }
        i += 1;
    }
    assert!(matches!(Backend::Wgpu.renderer(), eframe::Renderer::Wgpu));
    assert!(WGPU_BACKENDS.bits() == wgpu::Backends::DX12.bits());
};

/// The label a user reads is the renderer that was actually asked for.
#[test]
fn options_select_the_labelled_renderer() {
    for &b in order() {
        let o = b.options(eframe::NativeOptions::default());
        assert!(b.label().contains(&o.renderer.to_string()), "{b:?}");
    }
}

#[cfg(windows)]
#[test]
fn wgpu_is_held_to_dx12() {
    let o = Backend::Wgpu.options(eframe::NativeOptions::default());
    assert_eq!(o.renderer, eframe::Renderer::Wgpu);
    assert_eq!(o.wgpu_options.supported_backends, wgpu::Backends::DX12);
    let g = Backend::Glow.options(eframe::NativeOptions::default());
    assert_eq!(g.renderer, eframe::Renderer::Glow);
}

#[test]
fn message_lists_every_attempt_in_order_with_the_cli_hint() {
    let msg = failure_message(&[
        (Backend::Wgpu, "no suitable adapter".into()),
        (Backend::Glow, "egui_glow requires opengl 2.0+".into()),
    ]);
    let w = msg
        .find("Direct3D 12 / WARP (wgpu): no suitable adapter")
        .unwrap();
    let g = msg
        .find("OpenGL (glow): egui_glow requires opengl 2.0+")
        .unwrap();
    assert!(w < g, "{msg}");
    assert!(msg.starts_with("Firebreak could not open its window"));
    assert!(msg.contains("firebreak report"));
    assert!(msg.contains("--no-ui"));
}
