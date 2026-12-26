//! #39: `open_window` tries each renderer in turn. Kept beside `ui.rs`
//! rather than inline so a mutation of the code under test never lands in
//! the test's own file.

use super::*;
use renderer::Backend;

fn no_app(_: &eframe::CreationContext<'_>) -> Box<dyn eframe::App> {
    unreachable!("the fake launcher never creates the app")
}

#[test]
fn open_window_falls_back_to_the_next_renderer() {
    let mut seen = Vec::new();
    let r = open_window(
        &[Backend::Wgpu, Backend::Glow],
        |b, _app| {
            seen.push(b);
            match b {
                Backend::Wgpu => Err("no suitable adapter".into()),
                Backend::Glow => Ok(()),
            }
        },
        no_app,
    );
    assert!(r.is_ok());
    assert_eq!(seen, [Backend::Wgpu, Backend::Glow]);
}

#[test]
fn open_window_stops_at_the_first_renderer_that_opens() {
    let mut seen = Vec::new();
    let r = open_window(
        &[Backend::Wgpu, Backend::Glow],
        |b, _app| {
            seen.push(b);
            Ok(())
        },
        no_app,
    );
    assert!(r.is_ok());
    assert_eq!(seen, [Backend::Wgpu]);
}

#[test]
fn open_window_reports_every_failed_renderer() {
    let err = open_window(
        &[Backend::Wgpu, Backend::Glow],
        |b, _app| Err(format!("{b:?} failed")),
        no_app,
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        renderer::failure_message(&[
            (Backend::Wgpu, "Wgpu failed".into()),
            (Backend::Glow, "Glow failed".into()),
        ])
    );
}
