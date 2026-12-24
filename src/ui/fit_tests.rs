//! #52: the window fits a small monitor on first open. Kept beside
//! `ui.rs` rather than inline so a mutation of the code under test never
//! lands in the test's own file.

use super::*;

/// Real desktops' work areas on a 1024x768 monitor, written out from the
/// panels themselves rather than derived from [`WINDOW_RESERVE`] — a test
/// that budgets with the constant under test cannot catch the constant
/// being wrong.
fn work_areas_1024x768() -> [(&'static str, Rect); 3] {
    [
        // Ubuntu: 72px dock down the left, 32px top bar
        (
            "ubuntu",
            Rect::from_min_max(egui::pos2(72.0, 32.0), egui::pos2(1024.0, 768.0)),
        ),
        // stock GNOME: top bar only
        (
            "gnome",
            Rect::from_min_max(egui::pos2(0.0, 32.0), egui::pos2(1024.0, 768.0)),
        ),
        // Windows: 48px taskbar along the bottom
        (
            "windows",
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1024.0, 720.0)),
        ),
    ]
}

/// #52: at 1024x768 the whole window, title bar included, must be on
/// screen — inside each desktop's work area, not merely the monitor.
#[test]
fn fit_window_keeps_the_window_inside_1024x768() {
    let fit = fit_window(Vec2::new(1024.0, 768.0)).expect("1460x900 does not fit 1024x768");
    let window = Rect::from_min_size(fit.pos, fit.size);
    for (desktop, area) in work_areas_1024x768() {
        assert!(area.contains_rect(window), "{desktop}: {window:?} {fit:?}");
    }
    assert!(
        fit.min.x <= fit.size.x && fit.min.y <= fit.size.y,
        "{fit:?}"
    );
}

/// A monitor the window fits is left to the OS: no command at all.
#[test]
fn fit_window_leaves_a_large_monitor_alone() {
    assert_eq!(fit_window(Vec2::new(1920.0, 1080.0)), None);
    assert_eq!(fit_window(Vec2::new(2560.0, 1440.0)), None);
}

#[test]
fn fit_window_min_never_exceeds_size() {
    for (w, h) in [
        (800.0, 600.0),
        (1024.0, 768.0),
        (1280.0, 720.0),
        (1366.0, 768.0),
    ] {
        let monitor = Vec2::new(w, h);
        let fit = fit_window(monitor).expect("too small for 1460x900");
        assert!(
            fit.min.x <= fit.size.x && fit.min.y <= fit.size.y,
            "{fit:?}"
        );
        // the largest panel on each side: the Ubuntu dock left, the GNOME
        // top bar above, the Windows taskbar below
        let window = Rect::from_min_size(fit.pos, fit.size);
        let area = Rect::from_min_max(egui::pos2(72.0, 32.0), egui::pos2(w, h - 48.0));
        assert!(area.contains_rect(window), "{w}x{h}: {fit:?}");
    }
}

/// Runs one frame of [`App::fit_to_monitor`] against a monitor of the
/// given size and returns the commands it sent.
fn fit_commands(app: &mut App, monitor: Option<Vec2>) -> Vec<egui::ViewportCommand> {
    let ctx = egui::Context::default();
    let mut raw = egui::RawInput::default();
    raw.viewports.insert(
        egui::ViewportId::ROOT,
        egui::ViewportInfo {
            monitor_size: monitor,
            ..Default::default()
        },
    );
    let out = ctx.run(raw, |ctx| app.fit_to_monitor(ctx));
    out.viewport_output
        .get(&egui::ViewportId::ROOT)
        .map(|v| v.commands.clone())
        .unwrap_or_default()
}

/// The wiring: a small monitor gets the fitted geometry, once.
#[test]
fn fit_to_monitor_resizes_a_window_too_big_for_1024x768_once() {
    let mut app = App::base(None);
    // no monitor reported yet: wait, and do not spend the one attempt
    assert!(fit_commands(&mut app, None).is_empty());
    let monitor = Vec2::new(1024.0, 768.0);
    let fit = fit_window(monitor).unwrap();
    assert_eq!(
        fit_commands(&mut app, Some(monitor)),
        [
            egui::ViewportCommand::MinInnerSize(fit.min),
            egui::ViewportCommand::InnerSize(fit.size),
            egui::ViewportCommand::OuterPosition(fit.pos),
        ]
    );
    // after that the size is the user's
    assert!(fit_commands(&mut app, Some(monitor)).is_empty());
}

#[test]
fn fit_to_monitor_sends_nothing_on_a_large_monitor() {
    let mut app = App::base(None);
    assert!(fit_commands(&mut app, Some(Vec2::new(1920.0, 1080.0))).is_empty());
}
