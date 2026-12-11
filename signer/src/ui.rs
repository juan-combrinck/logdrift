//! How LogDrift Console looks. Drawing only: nothing in here signs, sends,
//! reads a key or decides anything. The console (src/bin/console.rs) keeps all
//! of that and just calls these helpers, so the look can change without
//! touching what the console does.

use eframe::egui::epaint::Shadow;
use eframe::egui::{
    self, pos2, vec2, Color32, FontFamily, FontId, Margin, PointerButton, Pos2, Rect, RichText, Rounding, Sense, Shape,
    Stroke, Vec2, ViewportCommand,
};

pub const GREEN: Color32 = Color32::from_rgb(48, 209, 88);
pub const NEON_GREEN: Color32 = Color32::from_rgb(57, 255, 20);
pub const AMBER: Color32 = Color32::from_rgb(255, 159, 10);
pub const RED: Color32 = Color32::from_rgb(255, 82, 82);
pub const NEON_RED: Color32 = Color32::from_rgb(255, 42, 85);
pub const BLUE: Color32 = Color32::from_rgb(51, 140, 237);
pub const MUTED: Color32 = Color32::from_rgb(161, 161, 170);
pub const SOFT: Color32 = Color32::from_rgb(205, 205, 211);
pub const WHITE: Color32 = Color32::from_rgb(244, 244, 246);
const PANEL: Color32 = Color32::from_rgb(26, 26, 29);
const CARD: Color32 = Color32::from_rgb(32, 32, 36);

/// `color` at a given transparency, for tinted fills, borders and glow.
pub fn tint(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

fn line() -> Color32 {
    Color32::from_white_alpha(24)
}

/// Bold text in the bold face (egui's own `strong()` only brightens).
pub fn bold(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text.into()).font(FontId::new(size, FontFamily::Name("bold".into()))).color(color)
}

/// Semibold: between regular and bold, as on banners and buttons.
pub fn semi(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text.into()).font(FontId::new(size, FontFamily::Name("semi".into()))).color(color)
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).size(14.5).color(MUTED)
}

/// Fonts (Segoe UI and Consolas from Windows itself, if present) and the dark theme.
pub fn setup(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let dir = std::path::Path::new("C:\\Windows\\Fonts");
    if let Ok(bytes) = std::fs::read(dir.join("segoeui.ttf")) {
        fonts.font_data.insert("segoe".into(), egui::FontData::from_owned(bytes));
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
    }
    let mut bold_family = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Ok(bytes) = std::fs::read(dir.join("segoeuib.ttf")) {
        fonts.font_data.insert("segoe-bold".into(), egui::FontData::from_owned(bytes));
        bold_family.insert(0, "segoe-bold".into());
    }
    fonts.families.insert(FontFamily::Name("bold".into()), bold_family);
    let mut semi_family = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Ok(bytes) = std::fs::read(dir.join("seguisb.ttf")) {
        fonts.font_data.insert("segoe-semi".into(), egui::FontData::from_owned(bytes));
        semi_family.insert(0, "segoe-semi".into());
    }
    fonts.families.insert(FontFamily::Name("semi".into()), semi_family);
    if let Ok(bytes) = std::fs::read(dir.join("consola.ttf")) {
        fonts.font_data.insert("consolas".into(), egui::FontData::from_owned(bytes));
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "consolas".into());
    }
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = PANEL;
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.extreme_bg_color = Color32::from_rgb(18, 18, 21);
    visuals.selection.bg_fill = tint(GREEN, 90);
    ctx.set_visuals(visuals);
    ctx.style_mut(|s| {
        use egui::TextStyle::*;
        s.text_styles.insert(Body, FontId::new(15.0, FontFamily::Proportional));
        s.text_styles.insert(Button, FontId::new(15.0, FontFamily::Proportional));
        s.text_styles.insert(Small, FontId::new(12.5, FontFamily::Proportional));
        s.text_styles.insert(Monospace, FontId::new(14.0, FontFamily::Monospace));
        s.spacing.item_spacing = vec2(10.0, 12.0);
    });
}

#[derive(Clone, Copy)]
pub enum Icon {
    Shield,
    Info,
    Send,
    Eye,
    Play,
    Cross,
    Terminal,
}

/// Small line icons drawn by hand (the built-in fonts do not have them).
pub fn paint_icon(p: &egui::Painter, icon: Icon, c: Pos2, size: f32, color: Color32) {
    let s = Stroke::new(1.7f32, color);
    let r = size / 2.0;
    match icon {
        Icon::Cross => {
            let d = r * 0.62;
            p.line_segment([c + vec2(-d, -d), c + vec2(d, d)], s);
            p.line_segment([c + vec2(-d, d), c + vec2(d, -d)], s);
        }
        Icon::Play => {
            p.add(Shape::closed_line(vec![pos2(c.x - r * 0.4, c.y - r * 0.62), pos2(c.x + r * 0.68, c.y), pos2(c.x - r * 0.4, c.y + r * 0.62)], s));
        }
        Icon::Eye => {
            let mut points = Vec::new();
            for i in 0..=16 {
                let t = -1.0 + 2.0 * i as f32 / 16.0;
                points.push(pos2(c.x + t * r * 1.1, c.y - (1.0 - t * t) * r * 0.62));
            }
            for i in (1..16).rev() {
                let t = -1.0 + 2.0 * i as f32 / 16.0;
                points.push(pos2(c.x + t * r * 1.1, c.y + (1.0 - t * t) * r * 0.62));
            }
            p.add(Shape::closed_line(points, s));
            p.circle_stroke(c, r * 0.3, s);
        }
        Icon::Info => {
            p.circle_stroke(c, r, Stroke::new(1.5f32, color));
            p.line_segment([c + vec2(0.0, -r * 0.45), c + vec2(0.0, r * 0.12)], s);
            p.circle_filled(c + vec2(0.0, r * 0.48), 1.1, color);
        }
        Icon::Send => {
            p.add(Shape::closed_line(
                vec![pos2(c.x - r * 0.85, c.y - r * 0.05), pos2(c.x + r * 0.85, c.y - r * 0.85), pos2(c.x + r * 0.1, c.y + r * 0.85), pos2(c.x - r * 0.12, c.y + r * 0.12)],
                Stroke::new(1.4f32, color),
            ));
            p.line_segment([pos2(c.x - r * 0.12, c.y + r * 0.12), pos2(c.x + r * 0.85, c.y - r * 0.85)], Stroke::new(1.4f32, color));
        }
        Icon::Shield => {
            let st = Stroke::new(1.4f32, color);
            p.add(Shape::closed_line(
                vec![
                    pos2(c.x, c.y - r),
                    pos2(c.x + r * 0.8, c.y - r * 0.62),
                    pos2(c.x + r * 0.8, c.y + r * 0.1),
                    pos2(c.x + r * 0.45, c.y + r * 0.6),
                    pos2(c.x, c.y + r),
                    pos2(c.x - r * 0.45, c.y + r * 0.6),
                    pos2(c.x - r * 0.8, c.y + r * 0.1),
                    pos2(c.x - r * 0.8, c.y - r * 0.62),
                ],
                st,
            ));
            p.add(Shape::line(vec![pos2(c.x - r * 0.32, c.y), pos2(c.x - r * 0.05, c.y + r * 0.3), pos2(c.x + r * 0.38, c.y - r * 0.25)], st));
        }
        Icon::Terminal => {
            p.add(Shape::line(vec![pos2(c.x - r * 0.7, c.y - r * 0.5), pos2(c.x - r * 0.05, c.y), pos2(c.x - r * 0.7, c.y + r * 0.5)], s));
            p.line_segment([pos2(c.x + r * 0.15, c.y + r * 0.55), pos2(c.x + r * 0.8, c.y + r * 0.55)], s);
        }
    }
}

/// A rounded, slightly raised panel.
pub fn glass_card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0f32, line()))
        .rounding(Rounding::same(20.0))
        .inner_margin(Margin::same(20.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// A small pill with a glowing dot, e.g. UNLOCKED / LOCKED.
pub fn pill_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(tint(color, 24))
        .stroke(Stroke::new(1.0f32, tint(color, 100)))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(12.0, 5.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 6.5, tint(color, 40));
                ui.painter().circle_filled(rect.center(), 3.5, color);
                ui.label(bold(text, 12.5, color));
            });
        });
}

fn chip(ui: &mut egui::Ui, icon: Icon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 13.0, tint(color, 26));
    paint_icon(ui.painter(), icon, rect.center(), 15.0, color);
}

/// A full-width tinted line with an icon in a circle.
pub fn banner(ui: &mut egui::Ui, icon: Icon, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(tint(color, 7))
        .stroke(Stroke::new(1.0f32, tint(color, 64)))
        .rounding(Rounding::same(16.0))
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                chip(ui, icon, color);
                ui.add(egui::Label::new(semi(text, 14.5, color)).wrap());
            });
        });
}

/// The neon outlined button with a glow. Disabled ones are dim, glow-less and cannot be clicked.
pub fn neon_btn(ui: &mut egui::Ui, label: &str, icon: Option<Icon>, color: Color32, size: Vec2, enabled: bool) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    let hot = enabled && response.hovered();
    let shade = if enabled { color } else { tint(color, 80) };
    let rounding = Rounding::same(18.0);
    let p = ui.painter();
    if enabled {
        p.add(
            Shadow { offset: vec2(0.0, 0.0), blur: if hot { 30.0 } else { 20.0 }, spread: 0.0, color: tint(color, if hot { 80 } else { 46 }) }
                .as_shape(rect, rounding),
        );
    }
    let fill = CARD.lerp_to_gamma(shade, if hot { 0.2 } else { 0.12 });
    p.rect(rect, rounding, fill, Stroke::new(if enabled { 1.4f32 } else { 1.0f32 }, shade));
    let galley = p.layout_no_wrap(label.to_string(), FontId::new(16.0, FontFamily::Name("semi".into())), shade);
    let icon_w = if icon.is_some() { 18.0 + 10.0 } else { 0.0 };
    let left = rect.center().x - (icon_w + galley.size().x) / 2.0;
    if let Some(icon) = icon {
        paint_icon(p, icon, pos2(left + 9.0, rect.center().y), 17.0, shade);
    }
    p.galley(pos2(left + icon_w, rect.center().y - galley.size().y / 2.0), galley, shade);
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A quiet grey pill button, e.g. "Lock now".
pub fn quiet_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(vec2(100.0, 38.0), Sense::click());
    let fill = if response.hovered() { Color32::from_rgb(62, 62, 68) } else { Color32::from_rgb(52, 52, 57) };
    ui.painter().rect(rect, Rounding::same(999.0), fill, Stroke::new(1.0f32, Color32::from_white_alpha(34)));
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, label, FontId::new(15.0, FontFamily::Name("bold".into())), WHITE);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Small coloured heading with an icon, e.g. "WATCH THIS SCREEN?".
pub fn request_header(ui: &mut egui::Ui, icon: Icon, text: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 9.0;
        let (rect, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
        paint_icon(ui.painter(), icon, rect.center(), 16.0, color);
        ui.label(bold(text, 13.5, color));
    });
}

/// "Front desk  (DESKTOP-EXAMPLE1)"
pub fn name_row(ui: &mut egui::Ui, name: &str, host: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        ui.label(bold(name, 30.0, WHITE));
        egui::Frame::none()
            .fill(Color32::from_rgb(46, 46, 51))
            .stroke(Stroke::new(1.0f32, Color32::from_white_alpha(28)))
            .rounding(Rounding::same(9.0))
            .inner_margin(Margin::symmetric(10.0, 4.0))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("({})", host)).monospace().size(13.5).color(SOFT));
            });
    });
}

/// Round initial plus "Requested by admin."
pub fn requested_by(ui: &mut egui::Ui, lead: &str, by: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (rect, _) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 12.0, Color32::from_rgb(58, 58, 64));
        let initial = by.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
        ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, initial, FontId::new(12.0, FontFamily::Name("bold".into())), SOFT);
        let mut job = egui::text::LayoutJob::default();
        let plain = egui::TextFormat { font_id: FontId::new(14.5, FontFamily::Proportional), color: MUTED, ..Default::default() };
        let strong = egui::TextFormat { font_id: FontId::new(14.5, FontFamily::Name("bold".into())), color: WHITE, ..Default::default() };
        job.append(&format!("{} ", lead), 0.0, plain.clone());
        job.append(by, 0.0, strong);
        job.append(".", 0.0, plain);
        ui.label(job);
    });
}

/// The pair of big buttons. Returns (approve clicked, reject clicked).
pub fn action_buttons(
    ui: &mut egui::Ui,
    approve_label: &str,
    approve_icon: Icon,
    approve_color: Color32,
    approve_enabled: bool,
    reject_label: &str,
) -> (bool, bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        let w = ((ui.available_width() - 16.0) / 2.0).floor();
        let approve = neon_btn(ui, approve_label, Some(approve_icon), approve_color, vec2(w, 54.0), approve_enabled).clicked();
        let reject = neon_btn(ui, reject_label, Some(Icon::Cross), NEON_RED, vec2(w, 54.0), true).clicked();
        (approve, reject)
    })
    .inner
}

/// The rounded borderless window: its own title bar with the three round buttons
/// (red closes it exactly as the old window's X did, which locks the session),
/// then `content` scrolling underneath.
pub fn window_shell(ctx: &egui::Context, content: impl FnOnce(&mut egui::Ui)) {
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    egui::CentralPanel::default().frame(egui::Frame::none()).show(ctx, |ui| {
        let inset = if maximized { 0.0 } else { 6.0 };
        let radius: f32 = if maximized { 0.0 } else { 28.0 };
        let outer = ui.max_rect().shrink(inset);
        let painter = ui.painter().clone();
        painter.rect(outer, Rounding::same(radius), PANEL, Stroke::new(1.0f32, Color32::from_white_alpha(30)));
        // a faint green wash down the left edge
        let (top, bottom, left) = (outer.top() + radius, outer.bottom() - radius, outer.left() + 1.0);
        if bottom > top {
            let mut mesh = egui::Mesh::default();
            let strong = tint(GREEN, 5);
            let none = tint(GREEN, 0);
            mesh.colored_vertex(pos2(left, top), strong);
            mesh.colored_vertex(pos2(left + 150.0, top), none);
            mesh.colored_vertex(pos2(left + 150.0, bottom), none);
            mesh.colored_vertex(pos2(left, bottom), strong);
            mesh.add_triangle(0, 1, 2);
            mesh.add_triangle(0, 2, 3);
            painter.add(Shape::mesh(mesh));
        }
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(outer), |ui| {
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
            title_bar(ui, ctx, maximized);
            egui::Frame::none().inner_margin(Margin::symmetric(26.0, 0.0)).show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = vec2(10.0, 14.0);
                    ui.add_space(22.0);
                    content(ui);
                    ui.add_space(26.0);
                });
            });
        });
    });
}

fn title_bar(ui: &mut egui::Ui, ctx: &egui::Context, maximized: bool) {
    let (rect, drag) = ui.allocate_exact_size(vec2(ui.available_width(), 62.0), Sense::click_and_drag());
    if drag.drag_started_by(PointerButton::Primary) {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
    if drag.double_clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    }
    let p = ui.painter().clone();
    p.line_segment([pos2(rect.left(), rect.bottom()), pos2(rect.right(), rect.bottom())], Stroke::new(1.0f32, line()));
    let cy = rect.center().y;
    // Windows-style caption buttons, flush in the top-right corner
    let radius: f32 = if maximized { 0.0 } else { 28.0 };
    let glyph = Stroke::new(1.1f32, WHITE);
    for i in 0..3 {
        let button = Rect::from_min_size(pos2(rect.right() - 46.0 * (3 - i) as f32, rect.top()), vec2(46.0, 40.0));
        let response = ui.interact(button, ui.id().with(("caption", i)), Sense::click());
        if response.hovered() {
            let (fill, corner) = if i == 2 {
                (Color32::from_rgb(232, 17, 35), Rounding { ne: (radius - 1.0).max(0.0), ..Rounding::ZERO })
            } else {
                (Color32::from_white_alpha(24), Rounding::ZERO)
            };
            p.rect_filled(button, corner, fill);
        }
        let c = button.center();
        match i {
            0 => {
                p.line_segment([c + vec2(-5.0, 0.0), c + vec2(5.0, 0.0)], glyph);
            }
            1 => {
                if maximized {
                    p.rect_stroke(Rect::from_center_size(c + vec2(-1.0, 1.0), vec2(8.0, 8.0)), 0.0, glyph);
                    p.line_segment([c + vec2(-1.0, -4.0), c + vec2(5.0, -4.0)], glyph);
                    p.line_segment([c + vec2(5.0, -4.0), c + vec2(5.0, 2.0)], glyph);
                } else {
                    p.rect_stroke(Rect::from_center_size(c, vec2(10.0, 10.0)), 0.0, glyph);
                }
            }
            _ => {
                p.line_segment([c + vec2(-5.0, -5.0), c + vec2(5.0, 5.0)], glyph);
                p.line_segment([c + vec2(-5.0, 5.0), c + vec2(5.0, -5.0)], glyph);
            }
        }
        if response.clicked() {
            match i {
                0 => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
                1 => ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized)),
                // the same as the old window's X: the window ends, which locks the session
                _ => ctx.send_viewport_cmd(ViewportCommand::Close),
            }
        }
    }
    // centred title: little "e" tile + name
    let galley = p.layout_no_wrap("LogDrift Console".to_string(), FontId::new(17.0, FontFamily::Name("bold".into())), WHITE);
    let total = 28.0 + 11.0 + galley.size().x;
    let left = rect.center().x - total / 2.0;
    let tile = Rect::from_min_size(pos2(left, cy - 14.0), vec2(28.0, 28.0));
    p.rect(tile, Rounding::same(8.0), Color32::from_rgb(48, 48, 53), Stroke::new(1.0f32, Color32::from_white_alpha(40)));
    p.text(tile.center(), egui::Align2::CENTER_CENTER, "e", FontId::new(15.0, FontFamily::Name("bold".into())), WHITE);
    p.galley(pos2(left + 39.0, cy - galley.size().y / 2.0), galley, WHITE);
    // "Secure" pill on the left
    let pill = Rect::from_min_size(pos2(rect.left() + 26.0, cy - 15.0), vec2(92.0, 30.0));
    p.rect(pill, Rounding::same(999.0), Color32::from_rgb(38, 38, 42), Stroke::new(1.0f32, Color32::from_white_alpha(30)));
    paint_icon(&p, Icon::Shield, pos2(pill.left() + 19.0, cy), 14.0, GREEN);
    p.text(pos2(pill.left() + 34.0, cy), egui::Align2::LEFT_CENTER, "Secure", FontId::new(13.5, FontFamily::Proportional), SOFT);
}
