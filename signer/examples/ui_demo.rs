//! Look-only demo of the console's unlocked screen with made-up data.
//! No keys, no network, nothing can be approved. For checking the design.
use eframe::egui::{self, RichText};
use logdrift_signer::ui::{self as look, Icon, AMBER, GREEN, MUTED, NEON_GREEN};

struct Demo;
impl eframe::App for Demo {
    fn clear_color(&self, _v: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::TRANSPARENT.to_array()
    }
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        look::window_shell(ctx, |ui| {
            look::glass_card(ui, |ui| {
                ui.horizontal(|ui| {
                    look::pill_badge(ui, "UNLOCKED", GREEN);
                    ui.label(RichText::new("until Thu 17:00").size(15.5).color(look::SOFT));
                    ui.label(RichText::new("(8 h 35 min left)").size(14.5).color(MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        look::quiet_btn(ui, "Lock now");
                    });
                });
            });
            look::banner(ui, Icon::Info, "Pull the stick out now and put it away. Closing this window locks it.", GREEN);
            look::banner(ui, Icon::Send, "Sent to Front desk. The output appears in the dashboard.", look::RED);
            look::glass_card(ui, |ui| {
                look::request_header(ui, Icon::Eye, "WATCH THIS SCREEN?", AMBER);
                look::name_row(ui, "Front desk", "DESKTOP-EXAMPLE1");
                ui.label(look::muted("Streams their screen to the dashboard for up to 900 seconds. There is no on-screen sign that this is happening - only use it when you already know they're fine with it.").size(15.5));
                look::requested_by(ui, "Requested by", "admin");
                ui.add_space(4.0);
                look::action_buttons(ui, "Start watching", Icon::Play, NEON_GREEN, true, "Reject");
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("LogDrift UI demo").with_inner_size([640.0, 660.0]).with_decorations(false).with_transparent(true),
        ..Default::default()
    };
    eframe::run_native("LogDrift UI demo", options, Box::new(|c| { look::setup(&c.egui_ctx); Ok(Box::new(Demo)) }))
}
