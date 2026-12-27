//! A one-message window for a refusal that would otherwise be a silent
//! exit (#68): `firebreak --review <windows bundle>` launched from a desktop
//! entry or file manager has no terminal to print the refusal on. Linux has
//! no system message box, so it is a small eframe window of its own — which
//! also needs no root and no external tool such as zenity.

use super::*;

/// Show the window only when nobody can read stderr and there is a desktop
/// to show it on. From a terminal or over SSH stderr is already visible —
/// the same rule as #39's renderer-failure box on Windows.
fn wants_window(stderr_is_terminal: bool, has_display: bool) -> bool {
    !stderr_is_terminal && has_display
}

/// The seam the tests use: `open` stands in for the window.
fn show_refusal_with(
    msg: &str,
    stderr_is_terminal: bool,
    has_display: bool,
    open: impl FnOnce(&str),
) {
    if wants_window(stderr_is_terminal, has_display) {
        open(msg);
    }
}

/// Put `msg` in front of someone with no terminal. The caller still prints
/// it to stderr and exits non-zero; a window that fails to open is ignored
/// because stderr already carries the message.
pub fn show_refusal(msg: &str) {
    // `run_with`'s own tests reach here; they record the call instead, so the
    // suite never pops a window on a developer's desktop.
    #[cfg(test)]
    if intercept(msg) {
        return;
    }
    use std::io::IsTerminal;
    let has_display = has_display(|k| std::env::var_os(k));
    show_refusal_with(msg, std::io::stderr().is_terminal(), has_display, |msg| {
        let msg = msg.to_owned();
        let _ = open_window(renderer::order(), launch_notice, move |cc| {
            cc.egui_ctx.set_pixels_per_point(render_scale());
            t::apply_style(&cc.egui_ctx);
            Box::new(Notice { msg })
        });
    });
}

/// A desktop session is one with `DISPLAY` or `WAYLAND_DISPLAY` set to
/// something; an empty value is how a session manager says "none".
fn has_display(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    let set = |k: &str| var(k).is_some_and(|v| !v.is_empty());
    set("DISPLAY") || set("WAYLAND_DISPLAY")
}

#[cfg(test)]
thread_local! {
    static SHOWN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Under test, every `show_refusal` lands here rather than in a window.
#[cfg(test)]
fn intercept(msg: &str) -> bool {
    SHOWN.with(|s| s.borrow_mut().push(msg.to_owned()));
    true
}

/// The messages `show_refusal` was handed on this thread, oldest first.
#[cfg(test)]
pub fn take_shown() -> Vec<String> {
    SHOWN.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

fn launch_notice(
    backend: renderer::Backend,
    app: eframe::AppCreator<'static>,
) -> Result<(), String> {
    let s = render_scale();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(Vec2::new(460.0, 200.0) * s)
            .with_decorations(true)
            .with_resizable(false)
            .with_icon(std::sync::Arc::new(app_icon()))
            .with_title("Firebreak"),
        ..Default::default()
    };
    eframe::run_native("firebreak", backend.options(options), app).map_err(|e| e.to_string())
}

struct Notice {
    msg: String,
}

impl Notice {
    fn paint(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            ui.add(egui::Label::new(egui::RichText::new(&self.msg).color(t::INK())).wrap());
            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }
}

impl eframe::App for Notice {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.paint(ctx);
    }
}

#[cfg(test)]
mod tests;
