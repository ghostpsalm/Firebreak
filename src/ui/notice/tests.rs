//! #68: the refusal notice's tests. Kept beside `notice.rs` rather than
//! inline so a mutation of the notice never lands in the test's own file.

use super::*;

#[test]
fn the_window_opens_only_with_no_terminal_and_a_display() {
    assert!(wants_window(false, true));
    assert!(!wants_window(true, true), "a terminal already shows stderr");
    assert!(!wants_window(false, false), "no desktop to show it on");
    assert!(!wants_window(true, false));
}

#[test]
fn a_display_is_either_variable_set_to_something() {
    use std::ffi::OsString;
    let vars = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        }
    };
    assert!(has_display(vars(&[("DISPLAY", ":0")])));
    assert!(has_display(vars(&[("WAYLAND_DISPLAY", "wayland-0")])));
    assert!(!has_display(vars(&[])));
    assert!(!has_display(vars(&[
        ("DISPLAY", ""),
        ("WAYLAND_DISPLAY", "")
    ])));
}

fn refusal() -> String {
    let m = crate::collect::Manifest {
        schema: 1,
        hostname: "SVSPRB-WS".into(),
        os: "Windows".into(),
        collected_at: "2026-12-25T00:00:00Z".into(),
        firebreak_version: "0.7.90".into(),
        collector: "exe".into(),
    };
    crate::review::windows_bundle_refusal(std::path::Path::new("b.zip"), &m)
}

#[test]
fn a_refusal_with_no_terminal_opens_the_window_with_the_same_text() {
    let msg = refusal();
    let mut shown = None;
    show_refusal_with(&msg, false, true, |m| shown = Some(m.to_owned()));
    assert_eq!(shown.as_deref(), Some(msg.as_str()));
}

#[test]
fn a_refusal_from_a_terminal_opens_nothing() {
    let mut shown = false;
    show_refusal_with(&refusal(), true, true, |_| shown = true);
    assert!(!shown, "a window popped up over a terminal");
}

#[test]
fn the_notice_paints_the_message_and_close() {
    fn collect(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let msg = refusal();
    let mut notice = Notice { msg: msg.clone() };
    let ctx = egui::Context::default();
    t::apply_style(&ctx);
    let mut texts = Vec::new();
    for _ in 0..2 {
        let out = ctx.run(egui::RawInput::default(), |ctx| notice.paint(ctx));
        texts.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut texts));
    }
    assert!(texts.contains(&msg), "message not painted: {texts:?}");
    assert!(texts.iter().any(|t| t == "Close"), "no Close: {texts:?}");
}
