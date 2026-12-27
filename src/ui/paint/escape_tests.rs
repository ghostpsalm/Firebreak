//! #74: Esc closes the rule drawer. Kept beside `paint.rs` rather than
//! inline so a mutation of the handler never lands in the test's own file.

use super::*;

/// One frame with Esc pressed.
fn esc_frame(app: &mut App, frame: fn(&mut App, &egui::Context)) {
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let input = egui::RawInput {
        events: vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| frame(app, ctx));
}

/// Through the window's own handler.
fn press_escape(app: &mut App) {
    esc_frame(app, escape_closes_drawer);
}

/// The whole window, so the handler is proven wired into the frame and not
/// merely correct on its own.
#[test]
fn escape_in_the_window_closes_the_open_rule() {
    let mut app = crate::ui::review_tests::review_app();
    app.selected = Some(0);
    esc_frame(&mut app, window);
    assert_eq!(app.selected, None);
}

/// #74: Esc did nothing to the rule drawer. It closes the detail panel
/// first, then the evidence drawer, one panel per press.
#[test]
fn escape_closes_the_detail_panel_then_the_drawer() {
    let mut app = App::base(None);
    app.selected = Some(0);
    app.drawer_open = true;
    press_escape(&mut app);
    assert_eq!(app.selected, None, "the rule's panel closes first");
    assert!(app.drawer_open, "one press closes one panel");
    press_escape(&mut app);
    assert!(!app.drawer_open);
}

/// A dialog takes Esc for itself; the panel behind it stays as it was.
#[test]
fn escape_leaves_the_drawer_alone_while_a_dialog_is_open() {
    for open in [
        |a: &mut App| a.about_open = true,
        |a: &mut App| a.confirm_open = true,
        |a: &mut App| a.settings_open = true,
        |a: &mut App| a.update_open = true,
        |a: &mut App| a.consent_open = true,
    ] {
        let mut app = App::base(None);
        app.selected = Some(0);
        app.drawer_open = true;
        open(&mut app);
        press_escape(&mut app);
        assert_eq!(app.selected, Some(0));
        assert!(app.drawer_open);
    }
}

/// egui drops focus on Esc before UI code runs, so the field cannot keep Esc
/// for itself (#79).
#[test]
fn escape_in_a_focused_text_field_still_closes_the_open_rule() {
    let mut app = App::base(None);
    app.selected = Some(0);
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut text = String::new();
    let field = egui::Id::new("filter");
    let draw = |ctx: &egui::Context, text: &mut String, focus: bool| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let r = ui.add(egui::TextEdit::singleline(text).id(field));
            if focus {
                r.request_focus();
            }
        });
    };
    let _ = ctx.run(egui::RawInput::default(), |ctx| draw(ctx, &mut text, true));
    let _ = ctx.run(egui::RawInput::default(), |ctx| draw(ctx, &mut text, false));
    assert_eq!(
        ctx.memory(|m| m.focused()),
        Some(field),
        "setup: field has focus"
    );
    let input = egui::RawInput {
        events: vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| {
        draw(ctx, &mut text, false);
        escape_closes_drawer(&mut app, ctx);
    });
    assert_eq!(app.selected, None);
    assert_eq!(ctx.memory(|m| m.focused()), None);
}
