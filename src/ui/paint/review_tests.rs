//! #61: a review window paints no control that acts on this host — no Stop,
//! no Refresh now, no Apply. Kept beside `paint.rs` rather than inline so a
//! mutation of the painting never lands in the test's own file.

use super::*;
use crate::ui::review_tests::review_app;

/// Every text the given panel paints, measured on the second pass: fonts
/// set by the style land on the pass after they are installed.
fn painted(app: &mut App, panel: fn(&mut App, &egui::Context)) -> Vec<String> {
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

// #68: a review window's checkboxes say what the source host had, but must
// not look like controls the window will accept.

/// Every (saved_on, pending, target, partial) combination.
fn checkbox_states() -> Vec<(bool, bool, bool, bool)> {
    let b = [false, true];
    let mut v = Vec::new();
    for saved in b {
        for pending in b {
            for target in b {
                for partial in b {
                    v.push((saved, pending, target, partial));
                }
            }
        }
    }
    v
}

#[test]
fn locked_checkbox_is_grey_in_every_state() {
    for dark in [false, true] {
        t::set_dark(dark);
        for (saved, pending, target, partial) in checkbox_states() {
            let (border, fill, _, mark_col) = checkbox_style(saved, pending, target, partial, true);
            let live = checkbox_style(saved, pending, target, partial, false);
            for c in [border, fill, mark_col] {
                assert_ne!(c, t::ACCENT(), "accent in a locked box");
                assert_ne!(c, t::INK(), "ink in a locked box");
            }
            assert_eq!(mark_col, t::DISABLED());
            assert_ne!(
                (border, fill, mark_col),
                (live.0, live.1, live.3),
                "locked looks live: {saved} {pending} {target} {partial}"
            );
        }
    }
    t::set_dark(false);
}

/// Greyed, not blanked: the mark is the evidence of what the source host had
/// enabled.
#[test]
fn locked_checkbox_keeps_its_mark() {
    for (saved, pending, target, partial) in checkbox_states() {
        assert_eq!(
            checkbox_style(saved, pending, target, partial, true).2,
            checkbox_style(saved, pending, target, partial, false).2
        );
    }
    assert_eq!(
        checkbox_style(true, false, true, false, true).2,
        CbMark::Check
    );
    assert_eq!(
        checkbox_style(true, false, true, true, true).2,
        CbMark::Dash
    );
    assert_eq!(
        checkbox_style(false, false, false, false, true).2,
        CbMark::None
    );
}

/// The stroke colour of the checkbox `row` paints for the fixture's one
/// enabled rule, measured on the second pass like `painted`.
fn painted_checkbox_border(app: &mut App) -> Color32 {
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut cb = None;
    let mut shapes = Vec::new();
    for _ in 0..2 {
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let rect = Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(1400.0, ROW_H));
                let resp = ui.interact(rect, ui.id().with("row"), Sense::click());
                let cols = Cols::compute(rect.left(), rect.width(), &app.col_w);
                cb = Some(Rect::from_center_size(
                    Pos2::new(cols.check + 17.0, rect.center().y),
                    Vec2::splat(13.0),
                ));
                row(app, ui, 0, rect, &cols, resp);
            });
        });
        shapes = out.shapes;
    }
    let cb = cb.unwrap();
    shapes
        .iter()
        .find_map(|c| match &c.shape {
            egui::Shape::Rect(r) if r.rect == cb => Some(r.stroke.color),
            _ => None,
        })
        .expect("no checkbox painted")
}

#[test]
fn review_window_paints_the_checkbox_disabled() {
    t::set_dark(false);
    // scopes as found, so the box is a plain saved check, not a narrowed dash
    let mut app = review_app();
    app.rows[0].target_scopes = app.rows[0].orig_scopes();
    assert_eq!(painted_checkbox_border(&mut app), t::BORDER_LIGHT());
    // control: the same enabled rule in a live window draws a live box
    assert_eq!(
        painted_checkbox_border(&mut live(app)),
        t::CB_SAVED_BORDER()
    );
}
