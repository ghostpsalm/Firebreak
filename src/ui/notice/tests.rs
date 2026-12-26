//! The notice window's painting (#68). Kept beside `notice.rs` rather than
//! inline so a mutation of the code under test never lands in the test's own
//! file.

use super::*;

/// Every text one pass of `paint` puts on screen, measured on the second
/// pass: fonts set by the style land on the pass after they are installed.
fn painted(message: &str) -> Vec<String> {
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
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            assert!(!paint(ctx, message), "OK reported clicked with no input");
        });
        texts.clear();
        out.shapes
            .iter()
            .for_each(|c| collect(&c.shape, &mut texts));
    }
    texts
}

#[test]
fn notice_shows_the_message_and_an_ok_button() {
    let message = "b.zip is a Windows audit bundle from WIN-PC; open it with Firebreak on Windows";
    let texts = painted(message);
    assert!(
        texts.iter().any(|t| t == message),
        "the message is not on screen: {texts:?}"
    );
    assert!(texts.iter().any(|t| t == "OK"), "no OK button: {texts:?}");
}
