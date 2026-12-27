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

#[test]
fn a_disabled_checkbox_is_greyed_in_every_state() {
    for bits in 0..16u8 {
        let [saved_on, pending, target, partial] = [0, 1, 2, 3].map(|b| bits & (1 << b) != 0);
        let (border, fill, _, mark_col) = checkbox_look(saved_on, pending, target, partial, false);
        assert_eq!(border, t::DISABLED(), "border, state {bits:04b}");
        assert_eq!(mark_col, t::DISABLED(), "mark, state {bits:04b}");
        assert_eq!(fill, t::TABLE_BG(), "fill, state {bits:04b}");

        // control: an enabled box is never drawn as disabled
        let (border, _, _, mark_col) = checkbox_look(saved_on, pending, target, partial, true);
        assert_ne!(border, t::DISABLED(), "enabled border, state {bits:04b}");
        assert_ne!(mark_col, t::DISABLED(), "enabled mark, state {bits:04b}");
    }
}

#[test]
fn a_disabled_checkbox_still_shows_the_source_hosts_state() {
    assert_eq!(
        checkbox_look(true, false, true, false, false).2,
        CbMark::Check
    );
    assert_eq!(
        checkbox_look(false, false, false, false, false).2,
        CbMark::None
    );
}

/// The border colour of every 13×13 box the window paints — the row
/// checkboxes, measured on the second pass like `painted`.
fn checkbox_borders(app: &mut App) -> Vec<Color32> {
    fn collect(shape: &egui::Shape, out: &mut Vec<Color32>) {
        match shape {
            egui::Shape::Rect(r) if r.rect.size() == Vec2::splat(13.0) => out.push(r.stroke.color),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut borders = Vec::new();
    for _ in 0..2 {
        let out = ctx.run(egui::RawInput::default(), |ctx| window(app, ctx));
        borders.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut borders));
    }
    borders
}

#[test]
fn review_window_paints_its_checkboxes_disabled() {
    let borders = checkbox_borders(&mut review_app());
    assert!(!borders.is_empty(), "no row checkbox painted");
    assert!(
        borders.iter().all(|&c| c == t::DISABLED()),
        "a review window painted an enabled-looking checkbox: {borders:?}"
    );

    // control: the same rows in a live window paint enabled boxes
    let borders = checkbox_borders(&mut live(review_app()));
    assert!(!borders.is_empty(), "control painted no checkbox");
    assert!(
        borders.iter().all(|&c| c != t::DISABLED()),
        "a live window painted a disabled checkbox: {borders:?}"
    );
}
