//! #61: a review window paints no control that acts on this host — no Stop,
//! no Refresh now, no Apply. Kept beside `paint.rs` rather than inline so a
//! mutation of the painting never lands in the test's own file.

use super::*;
use crate::ui::review_tests::review_app;

/// Every text the given panel paints, measured on the second pass: fonts
/// set by the style land on the pass after they are installed.
pub(super) fn painted(app: &mut App, panel: fn(&mut App, &egui::Context)) -> Vec<String> {
    fn collect(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut texts = Vec::new();
    for _ in 0..2 {
        let out = ctx.run(egui::RawInput::default(), |ctx| panel(app, ctx));
        texts.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut texts));
    }
    texts
}

fn live(mut app: App) -> App {
    app.review_source = None;
    app
}

#[test]
fn review_header_offers_no_stop_or_refresh() {
    let texts = painted(&mut review_app(), header);
    for control in ["Stop", "Refresh now"] {
        assert!(
            !texts.iter().any(|t| t == control),
            "{control} painted in a review window: {texts:?}"
        );
    }
    assert!(
        texts.iter().any(|t| t == "Bundle snapshot"),
        "the header must state the bundle's own state: {texts:?}"
    );

    // control: a live window with auditing on paints both
    let texts = painted(&mut live(review_app()), header);
    for control in ["Stop", "Refresh now"] {
        assert!(
            texts.iter().any(|t| t == control),
            "control lacks {control}"
        );
    }
}

#[test]
fn review_footer_offers_no_apply() {
    let mut app = review_app();
    // as if a staged change had slipped past the row controls
    app.rows[0].target_enabled = false;
    let texts = painted(&mut app, footer);
    assert!(
        !texts.iter().any(|t| t.starts_with("Apply")),
        "Apply painted in a review window: {texts:?}"
    );

    // control: the same staged row in a live window offers Apply
    let mut app = live(app);
    let texts = painted(&mut app, footer);
    assert!(
        texts.iter().any(|t| t.starts_with("Apply 1 change")),
        "control lacks Apply: {texts:?}"
    );
}

#[test]
fn review_window_never_paints_the_apply_dialog() {
    let mut app = review_app();
    // as if a staged change and an open dialog had slipped through
    app.rows[0].target_enabled = false;
    app.confirm_open = true;
    let texts = painted(&mut app, window);
    assert!(
        !texts
            .iter()
            .any(|t| t.contains("policy will change immediately")),
        "the Apply dialog painted in a review window: {texts:?}"
    );

    // control: the same state in a live window opens the dialog
    let mut app = live(app);
    let texts = painted(&mut app, window);
    assert!(
        texts
            .iter()
            .any(|t| t.contains("policy will change immediately")),
        "control lacks the Apply dialog: {texts:?}"
    );
}
