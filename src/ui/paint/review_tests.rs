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

/// The stroke colour of every 13×13 rect the table paints — the row
/// checkboxes — measured on the last of three passes, as rows lay out once
/// the style and column widths have settled.
fn checkbox_strokes(app: &mut App) -> Vec<Color32> {
    fn collect(shape: &egui::Shape, out: &mut Vec<Color32>) {
        match shape {
            egui::Shape::Rect(r) if (r.rect.size() - Vec2::splat(13.0)).length() < 0.01 => {
                out.push(r.stroke.color)
            }
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut strokes = Vec::new();
    for _ in 0..3 {
        let out = ctx.run(egui::RawInput::default(), |ctx| central(app, ctx));
        strokes.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut strokes));
    }
    strokes
}

/// #68: clicking a review window's checkbox does nothing (#61), so it must
/// not look clickable either.
#[test]
fn review_checkboxes_paint_disabled() {
    let strokes = checkbox_strokes(&mut review_app());
    assert!(!strokes.is_empty(), "no checkbox painted");
    assert!(
        strokes.iter().all(|&c| c == t::DISABLED()),
        "a review checkbox painted enabled: {strokes:?}"
    );

    // control: the same row in a live window paints an enabled box
    let strokes = checkbox_strokes(&mut live(review_app()));
    assert!(!strokes.is_empty(), "control painted no checkbox");
    assert!(
        strokes.iter().all(|&c| c != t::DISABLED()),
        "a live checkbox painted disabled: {strokes:?}"
    );
}

/// #68: the window a refused Windows bundle opens when no terminal is
/// attached says the refusal and offers a way out.
#[test]
fn notice_paints_the_message_and_close() {
    fn collect(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let message = "b.zip is a Windows audit bundle from WIN-PC";
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut texts = Vec::new();
    for _ in 0..2 {
        let out = ctx.run(egui::RawInput::default(), |ctx| notice(ctx, message));
        texts.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut texts));
    }
    assert!(texts.iter().any(|t| t == message), "{texts:?}");
    assert!(texts.iter().any(|t| t == "Close"), "{texts:?}");
}
