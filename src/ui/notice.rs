//! A one-message window for a refusal that would otherwise go only to
//! stderr (#68). Started from a desktop entry there is no terminal, so a
//! message printed there and an exit 1 read as nothing happening at all —
//! the same silent exit #39's renderer-failure dialog exists to prevent.
//! Windows has `MessageBoxW` for this (`renderer::show_failure`); Linux has
//! no system dialog without a runtime dependency, so it gets a small egui
//! window of its own.

use super::*;

struct Notice {
    message: String,
}

impl eframe::App for Notice {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if paint(ctx, &self.message) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

/// The message and an OK button; true once OK is clicked.
fn paint(ctx: &egui::Context, message: &str) -> bool {
    let mut ok = false;
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.add_space(8.0);
        ui.label(egui::RichText::new(message).size(13.0).color(t::INK()));
        ui.add_space(12.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            ok = ui.button("OK").clicked();
        });
    });
    ok
}

/// Show `message` in a window and wait for it to be dismissed. Best effort:
/// the caller has already written it to stderr, so a window that cannot
/// open loses nothing that was not said there.
pub fn show_notice(message: &str) {
    let message = message.to_owned();
    let options = || eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(Vec2::new(460.0, 150.0) * render_scale())
            .with_resizable(false)
            .with_icon(std::sync::Arc::new(app_icon()))
            .with_title("Firebreak"),
        ..Default::default()
    };
    let _ = open_window(
        renderer::order(),
        |backend, app| {
            eframe::run_native("firebreak", backend.options(options()), app)
                .map_err(|e| e.to_string())
        },
        move |cc| {
            cc.egui_ctx.set_pixels_per_point(render_scale());
            t::apply_style(&cc.egui_ctx);
            Box::new(Notice { message })
        },
    );
}

#[cfg(test)]
mod tests;
