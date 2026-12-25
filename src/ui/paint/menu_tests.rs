//! #52: the Settings menu offers no Windows-only action on Linux, and the
//! Windows menu is unchanged. Kept beside `paint.rs` rather than inline so a
//! mutation of the menu never lands in the test's own file.

use super::*;

/// The items that act on Windows-only evidence or state: Security-log
/// replay, the PowerShell collector, audit policy, %ProgramData%.
const WINDOWS_ONLY: [&str; 6] = [
    "Import events from .evtx…",
    "Import Firebreak export…",
    "Save collection script (.ps1)…",
    "Rescan entire log",
    "Restore audit policy",
    "Open data folder",
];

/// Every label the open Settings menu paints, in paint order.
fn settings_menu_labels() -> Vec<String> {
    fn collect(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut app = App::base(None);
    let mut labels = Vec::new();
    // the second pass is the one measured: fonts set by the style land
    // on the pass after they are installed
    for _ in 0..2 {
        app.settings_open = true;
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let anchor = Rect::from_min_size(Pos2::new(400.0, 0.0), Vec2::splat(20.0));
                settings_menu(&mut app, ui, ctx, anchor, true);
            });
        });
        labels.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut labels));
    }
    labels
}

#[cfg(not(windows))]
#[test]
fn settings_menu_lists_no_windows_only_action() {
    let labels = settings_menu_labels();
    assert_eq!(
        labels,
        [
            "Export usage to CSV…",
            "Check for updates…",
            "About Firebreak"
        ]
    );
    for item in WINDOWS_ONLY {
        assert!(!labels.iter().any(|l| l == item), "{item} offered");
    }
}

#[cfg(windows)]
#[test]
fn settings_menu_keeps_every_windows_action() {
    let mut expected = vec!["Export usage to CSV…"];
    expected.extend(WINDOWS_ONLY);
    expected.extend(["Check for updates…", "About Firebreak"]);
    assert_eq!(settings_menu_labels(), expected);
}
