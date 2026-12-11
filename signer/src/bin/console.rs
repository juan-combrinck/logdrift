//! LogDrift Console: its own window on the admin laptop, never a web page, so
//! the server can neither see the password nor sign anything.
#![windows_subsystem = "windows"]

use chrono::{Duration, Local, TimeZone};
use eframe::egui::{self, RichText};
use logdrift_signer::ui::{self as look, Icon, AMBER, BLUE, GREEN, MUTED, NEON_GREEN, NEON_RED, RED};
use logdrift_signer::session::{self, Session};
use logdrift_signer::laptop;
use logdrift_signer::link::{self, Link, Request};
use logdrift_signer::*;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

// built in, so a different stick or a swapped file cannot introduce a new key
const EVERYDAY: &str = include_str!("../../keys/everyday.pub");
const BACKUP: &str = include_str!("../../keys/backup.pub");
const LAST_DITCH: &str = include_str!("../../keys/lastditch.pub");

// Must read identically to the ISOLATE_TEXT / UNISOLATE_TEXT constants in
// collector/dashboard.html, which is where the dashboard's Isolate/Un-isolate
// buttons send them from. If they ever drift apart, nothing becomes unsafe:
// this console just falls back to the generic "approve this text" screen
// instead of showing the dedicated isolate warning below.
const ISOLATE_TEXT: &str = "$ErrorActionPreference = 'Stop'; $d = Join-Path $env:ProgramData 'LogDrift'; $snap = Join-Path $d 'firewall-before-isolation.wfw'; $flag = Join-Path $d 'isolated.flag'; function N { & netsh.exe @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh failed: ' + ($args -join ' ')) } }; function B { $b = [bool](@(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | Where-Object { $_.DefaultOutboundAction -eq 'Block' }); if (-not $b) { $b = [bool]((& netsh.exe advfirewall show allprofiles firewallpolicy) -match 'BlockOutbound') }; $b }; if ((Test-Path $flag) -and (B)) { 'Already isolated. The snapshot taken when it was first isolated was left untouched.'; return }; New-Item -ItemType Directory -Force $d | Out-Null; & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; N advfirewall export $snap; try { N advfirewall firewall set rule name=all new enable=no; N advfirewall firewall add rule name=LogDrift-Isolate-Allow dir=out action=allow 'program=C:\\Program Files\\LogDriftAgent\\logdriftagent.exe' remoteip=10.0.0.20 remoteport=8443 protocol=TCP profile=any; N advfirewall firewall add rule name=LogDrift-Isolate-DHCP-Out dir=out action=allow protocol=UDP localport=68 remoteport=67 profile=any; N advfirewall firewall add rule name=LogDrift-Isolate-DHCP-In dir=in action=allow protocol=UDP localport=68 remoteport=67 profile=any; N advfirewall set allprofiles state on; N advfirewall set allprofiles firewallpolicy 'blockinbound,blockoutbound'; Set-Content $flag (Get-Date -Format s) } catch { & netsh.exe advfirewall import $snap | Out-Null; Remove-Item $flag -ErrorAction SilentlyContinue; throw }; 'Host isolated. A snapshot of the whole firewall was saved first, so Un-isolate puts everything back exactly as it was. Only the LogDrift agent (and the PC address lease) can still talk on the network.'";
const UNISOLATE_TEXT: &str = "$ErrorActionPreference = 'Stop'; $d = Join-Path $env:ProgramData 'LogDrift'; $snap = Join-Path $d 'firewall-before-isolation.wfw'; $flag = Join-Path $d 'isolated.flag'; function N { & netsh.exe @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh failed: ' + ($args -join ' ')) } }; function B { $b = [bool](@(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | Where-Object { $_.DefaultOutboundAction -eq 'Block' }); if (-not $b) { $b = [bool]((& netsh.exe advfirewall show allprofiles firewallpolicy) -match 'BlockOutbound') }; $b }; if ((Test-Path $flag) -and (Test-Path $snap)) { N advfirewall import $snap; Move-Item $snap ($snap + '.restored') -Force; Remove-Item $flag -ErrorAction SilentlyContinue; 'Host un-isolated: the firewall was put back exactly as it was before isolating, from the snapshot.' } elseif (B) { N advfirewall reset; Remove-Item $flag -ErrorAction SilentlyContinue; 'Host un-isolated, but it had been isolated the old way (no snapshot exists), so the firewall was reset to Windows defaults: inbound blocked, outbound allowed. Printing and file sharing should work; an app that added its own rule will add it again when it next runs.' } else { Remove-Item $flag -ErrorAction SilentlyContinue; 'This PC is not isolated, so nothing was changed.' }";


#[derive(Clone)]
struct Stick {
    /// opens without a password, on this computer only
    plug_in: bool,
    name: &'static str,
    file: PathBuf,
    public: &'static str,
}

fn find_stick() -> Option<Stick> {
    for letter in b'D'..=b'Z' {
        for (name, file, public) in [("Everyday stick", "logdrift-everyday.key", EVERYDAY), ("Backup stick", "logdrift-backup.key", BACKUP)] {
            let file = PathBuf::from(format!("{}:\\logdrift-key\\{}", letter as char, file));
            if file.is_file() {
                let plug_in = std::fs::read_to_string(&file).map(|t| laptop::is_laptop_key(&t)).unwrap_or(false);
                return Some(Stick { plug_in, name, file, public });
            }
        }
    }
    None
}

/// The next 17:00 on this computer's clock.
fn next_five_pm() -> i64 {
    let now = Local::now();
    let mut day = now.date_naive();
    let five = chrono::NaiveTime::from_hms_opt(17, 0, 0).expect("a valid time");
    if now.time() >= five {
        day += Duration::days(1);
    }
    Local
        .from_local_datetime(&day.and_time(five))
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or_else(|| now.timestamp() + 3600)
}

/// What the background thread learns from the server.
#[derive(Default)]
struct Feed {
    pending: Vec<Request>,
    error: String,
    /// the console is unlocked until this time (0 when locked)
    unlocked_until: i64,
}

#[derive(Default)]
struct Panel {
    feed: Arc<Mutex<Feed>>,
    /// the request on screen and when it appeared, so a stray click cannot approve it
    shown: Option<(String, f64)>,
    state: String,
    waiting: Option<Receiver<String>>,
}

#[derive(Default)]
struct Console {
    panel: Panel,
    password: String,
    last_ditch: bool,
    working: Option<Receiver<Result<Session, String>>>,
    session: Option<Session>,
    message: String,
    stick: Option<Stick>,
    looked: Option<f64>,
    /// set once a plug-in stick has been used, until it is pulled out, so that
    /// "Lock now" with the stick still in stays locked
    used: bool,
    /// request ids already seen, so a genuinely new one can force the window forward
    known_ids: std::collections::HashSet<String>,
    started: bool,
}

impl Console {
    fn unlock(&mut self) {
        let password = Zeroizing::new(std::mem::take(&mut self.password));
        let stick = if self.last_ditch { None } else { find_stick() };
        let plug_in = stick.as_ref().map(|s| s.plug_in).unwrap_or(false);
        if password.is_empty() && !plug_in {
            self.message = "Type your password.".into();
            return;
        }
        if !self.last_ditch && stick.is_none() {
            self.message = "Plug in your key stick first.".into();
            return;
        }
        let (send, receive) = channel();
        self.working = Some(receive);
        self.message.clear();
        // unlocking is deliberately slow, so it happens off the window's thread
        std::thread::spawn(move || {
            let opened = match stick {
                Some(stick) => std::fs::read_to_string(&stick.file)
                    .map_err(|e| e.to_string())
                    .and_then(|text| if plug_in { laptop::open(&text) } else { open(&text, &password) })
                    .map(|key| (key, stick.public)),
                None => from_password(&password).map(|key| (key, LAST_DITCH)),
            };
            let answer = opened.and_then(|(master, public)| {
                if hex(master.verifying_key().as_bytes()) != public.trim() {
                    return Err("That password or stick is not one of your LogDrift keys.".to_string());
                }
                // the master key is dropped, and wiped, as soon as this returns
                Ok(session::start(&master, next_five_pm()))
            });
            let _ = send.send(answer);
        });
    }

    fn lock(&mut self, why: &str) {
        self.session = None;
        self.panel.shown = None;
        self.panel.state.clear();
        self.password.zeroize();
        self.last_ditch = false;
        self.message = why.to_string();
    }

    fn locked_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let waiting = self.panel.feed.lock().unwrap().pending.len();
        look::glass_card(ui, |ui| {
            ui.vertical_centered(|ui| {
                look::pill_badge(ui, "LOCKED", AMBER);
                if waiting > 0 {
                    ui.add_space(8.0);
                    look::banner(
                        ui,
                        Icon::Info,
                        &format!("{} command{} waiting for your stick", waiting, if waiting == 1 { "" } else { "s" }),
                        RED,
                    );
                }
                ui.add_space(10.0);
                ui.label(look::bold(if self.last_ditch { "Last-ditch unlock" } else { "Unlock commands" }, 26.0, look::WHITE));
                ui.add_space(12.0);
                let ready = if self.last_ditch {
                    ui.label(RichText::new("Only if both sticks are gone.\nAnyone who learns this password controls your PCs.").color(RED));
                    true
                } else {
                    match &self.stick {
                        Some(stick) => ui.label(RichText::new(format!("{} detected", stick.name)).color(GREEN)),
                        None => ui.label(RichText::new("Insert your key stick").color(MUTED)),
                    };
                    self.stick.is_some()
                };
                ui.add_space(12.0);
                if !self.last_ditch && self.stick.as_ref().map(|s| s.plug_in).unwrap_or(false) {
                    ui.label(RichText::new("Pull the stick out and plug it in again to unlock.").color(MUTED));
                    ui.add_space(8.0);
                    ui.label(RichText::new(&self.message).color(RED));
                    return;
                }
                if !self.last_ditch && self.stick.is_none() {
                    ui.label(RichText::new(&self.message).color(RED));
                    ui.add_space(10.0);
                    if ui.link("Lost both sticks?").clicked() {
                        self.last_ditch = true;
                        self.message.clear();
                    }
                    return;
                }
                let id = egui::Id::new("password");
                let hint = if self.last_ditch { "Last-ditch password" } else { "Stick password" };
                let field = ui.add_enabled(
                    ready && self.working.is_none(),
                    egui::TextEdit::singleline(&mut self.password).id(id).password(true)
                        .hint_text(hint).desired_width(340.0).margin(egui::vec2(10.0, 9.0)),
                );
                let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(10.0);
                if self.working.is_some() {
                    ui.spinner();
                    ui.label(RichText::new("Unlocking, a few seconds").color(MUTED));
                } else if look::neon_btn(ui, "Unlock until 17:00", None, NEON_GREEN, egui::vec2(360.0, 48.0), ready).clicked() || (entered && ready) {
                    // forget what the text box remembers for undo
                    ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
                    self.unlock();
                }
                ui.add_space(8.0);
                ui.label(RichText::new(&self.message).color(RED));
                ui.add_space(10.0);
                let other = if self.last_ditch { "Back to the key stick" } else { "Lost both sticks?" };
                if self.working.is_none() && ui.link(other).clicked() {
                    self.last_ditch = !self.last_ditch;
                    self.password.zeroize();
                    self.message.clear();
                }
            });
        });
    }

    fn open_screen(&mut self, ui: &mut egui::Ui) {
        let expires = self.session.as_ref().map(|s| s.expires).unwrap_or(0);
        let left = (expires - Local::now().timestamp()).max(0);
        let until = Local.timestamp_opt(expires, 0).earliest().map(|t| t.format("%a %H:%M").to_string()).unwrap_or_default();
        look::glass_card(ui, |ui| {
            ui.horizontal(|ui| {
                look::pill_badge(ui, "UNLOCKED", GREEN);
                ui.label(RichText::new(format!("until {}", until)).size(15.5).color(look::SOFT));
                ui.label(RichText::new(format!("({} h {:02} min left)", left / 3600, left % 3600 / 60)).size(14.5).color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if look::quiet_btn(ui, "Lock now").clicked() {
                        self.lock("Locked.");
                    }
                });
            });
        });
        look::banner(ui, Icon::Info, "Pull the stick out now and put it away. Closing this window locks it.", GREEN);
        let now = ui.input(|i| i.time);
        self.approvals(ui, now);
    }

    /// Decides a whole group at once, off the window's thread - each host still
    /// gets its own signature and its own entry in the dashboard's history.
    fn decide(&mut self, requests: Vec<Request>, approve: bool) {
        let Some(session) = self.session.as_ref() else { return };
        let copy = Session { key: session.key.clone(), expires: session.expires, pass: session.pass.clone() };
        let (send, receive) = channel();
        self.panel.waiting = Some(receive);
        self.panel.state = if approve { "Signing and sending...".into() } else { "Rejecting...".into() };
        std::thread::spawn(move || {
            let link = Link::new(&link::home());
            let mut done = Vec::new();
            let mut errors = Vec::new();
            for request in &requests {
                let result = link.as_ref().map_err(Clone::clone).and_then(|l| {
                    if approve { l.approve(&copy, request, Local::now().timestamp()) } else { l.reject(request) }
                });
                match result {
                    Ok(()) => done.push(request.name.clone()),
                    Err(e) => errors.push(format!("{}: {}", request.name, e)),
                }
            }
            let message = if !errors.is_empty() {
                format!("{} ok; {}", if done.is_empty() { "none".to_string() } else { done.join(", ") }, errors.join("; "))
            } else if approve {
                format!("Sent to {}. The output appears in the dashboard.", done.join(", "))
            } else {
                "Rejected.".into()
            };
            let _ = send.send(message);
        });
    }

    fn approvals(&mut self, ui: &mut egui::Ui, now: f64) {
        if let Some(words) = self.panel.waiting.as_ref().and_then(|r| r.try_recv().ok()) {
            self.panel.waiting = None;
            self.panel.state = words;
        }
        let (pending, error) = {
            let feed = self.panel.feed.lock().unwrap();
            (feed.pending.clone(), feed.error.clone())
        };
        if !error.is_empty() {
            look::banner(ui, Icon::Info, &error, RED);
        }
        if !self.panel.state.is_empty() {
            look::banner(ui, Icon::Send, &self.panel.state, RED);
        }
        look::glass_card(ui, |ui| self.approval_card(ui, now, pending));
    }

    fn approval_card(&mut self, ui: &mut egui::Ui, now: f64, pending: Vec<Request>) {
        let busy = self.panel.waiting.is_some();
        // everything sharing the first pending item's group is reviewed as one card
        let group_id = pending.first().map(|r| r.group.clone());
        let group: Vec<Request> = match (&group_id, busy) {
            (Some(id), false) => pending.iter().filter(|r| &r.group == id).cloned().collect(),
            _ => Vec::new(),
        };
        let Some(sample) = group.first().cloned() else {
            self.panel.shown = None;
            ui.add_space(10.0);
            ui.label(look::muted("Type your command in the dashboard. It appears here for you to approve.").size(15.5));
            ui.add_space(10.0);
            return;
        };
        let key = group_id.clone().unwrap_or_default();
        if self.panel.shown.as_ref().map(|s| s.0 != key).unwrap_or(true) {
            self.panel.shown = Some((key, now));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        let seen_for = now - self.panel.shown.as_ref().map(|s| s.1).unwrap_or(now);
        let isolating = sample.text == ISOLATE_TEXT;
        let unisolating = sample.text == UNISOLATE_TEXT;
        let watching = sample.shell == "watch";
        let controlling = sample.shell == "control";
        let sending = sample.shell == "sendfile";
        if watching || controlling {
            let secs: u32 = sample.text.parse().unwrap_or(0);
            let minutes = (secs + 59) / 60;
            look::request_header(ui, Icon::Eye, if controlling { "TAKE CONTROL OF THIS PC?" } else { "WATCH THIS SCREEN?" }, AMBER);
            look::name_row(ui, &sample.name, &sample.host);
            if controlling {
                ui.label(look::muted(format!(
                    "Gives you full mouse and keyboard control of their screen for up to {} minute(s), until \
                     you stop it or it ends. There is no on-screen sign that this is happening - only use it \
                     when you already know they're fine with it.",
                    minutes
                )).size(15.5));
            } else {
                ui.label(look::muted(format!(
                    "Streams their screen to the dashboard for up to {} seconds. There is no on-screen sign \
                     that this is happening - only use it when you already know they're fine with it.",
                    secs
                )).size(15.5));
            }
            look::requested_by(ui, "Requested by", &sample.by);
        } else if sending {
            let parts: Vec<&str> = sample.text.split('|').collect();
            let (file, size, sha) = (parts.first().copied().unwrap_or("?"), parts.get(1).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0), parts.get(2).copied().unwrap_or("?"));
            look::request_header(ui, Icon::Info, "SEND THIS FILE TO THIS PC?", AMBER);
            look::name_row(ui, &sample.name, &sample.host);
            ui.label(look::bold(file.to_string(), 20.0, look::WHITE));
            ui.label(look::muted(format!("{:.1} MB   fingerprint {}", size / 1048576.0, &sha[..sha.len().min(16)])).size(15.5));
            ui.label(look::muted("It is saved into the PC's shared folder C:\\Users\\Public\\LogDrift-Received. It is only saved: it is never opened or run, and the PC checks it matches this fingerprint exactly. Only approve a file you just chose yourself.").size(15.5));
            look::requested_by(ui, "Requested from the dashboard by", &sample.by);
        } else if isolating || unisolating {
            let (word, colour) = if isolating { ("ISOLATE", RED) } else { ("UN-ISOLATE", AMBER) };
            look::request_header(ui, Icon::Info, &format!("{} THIS HOST?", word), colour);
            look::name_row(ui, &sample.name, &sample.host);
            if isolating {
                ui.label(look::muted("This cuts the PC off from everything — network shares, printing, remote access, the internet — except this agent's own connection back to LogDrift.").size(15.5));
                ui.label(look::muted("A snapshot of the whole firewall is saved first. Un-isolate puts that snapshot back exactly.").size(15.5));
            } else {
                ui.label(look::muted("This puts the firewall back exactly as it was before isolating, from the saved snapshot. On a PC that is not isolated it changes nothing.").size(15.5));
            }
            look::requested_by(ui, "Requested from the dashboard by", &sample.by);
        } else {
            let by_claude = sample.by == "claude";
            let (headline, headline_colour) =
                if by_claude { ("CLAUDE WANTS TO RUN A COMMAND", BLUE) } else { ("APPROVE THIS COMMAND?", AMBER) };
            look::request_header(ui, Icon::Terminal, headline, headline_colour);
            if group.len() > 1 {
                ui.label(look::bold(format!("On {} computers:", group.len()), 22.0, look::WHITE));
                let names: Vec<String> = group.iter().map(|r| format!("{} ({})", r.name, r.host)).collect();
                ui.label(look::muted(names.join(", ")));
            } else {
                look::name_row(ui, &sample.name, &sample.host);
            }
            let shell = if sample.shell == "cmd" { "CMD" } else { "PowerShell" };
            ui.label(look::muted(format!("{}, typed by {}", shell, sample.by)));
            if sample.show {
                ui.label(
                    look::bold("SHOWN ON SCREEN: whoever is signed in there will see this run, live, while they work.", 14.5, AMBER),
                );
            }
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(10, 10, 12))
                .stroke(egui::Stroke::new(1.0f32, egui::Color32::from_white_alpha(26)))
                .rounding(egui::Rounding::same(12.0))
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                        let safe: String = sample.text.chars().map(|c| if link::is_hidden(c) { '\u{FFFD}' } else { c }).collect();
                        ui.add(egui::Label::new(RichText::new(safe).monospace().size(14.0)).wrap());
                    });
                });
            ui.label(look::muted(if by_claude {
                "Read what this actually does before approving. Claude cannot run anything without this click."
            } else {
                "Approve only what you have just typed yourself."
            }));
        }
        ui.add_space(4.0);
        let label = if sending { "Send the file" } else if isolating { "Isolate it" } else if unisolating { "Un-isolate it" } else if watching { "Start watching" }
            else if controlling { "Start controlling" }
            else if group.len() > 1 { "Approve and run on all" } else { "Approve and run" };
        let approve_colour = if isolating { NEON_RED } else { NEON_GREEN };
        let reject_label = if group.len() > 1 { "Reject all" } else { "Reject" };
        let (approve, reject) = look::action_buttons(ui, label, Icon::Play, approve_colour, seen_for > 1.0, reject_label);
        if approve {
            self.decide(group.clone(), true);
        }
        if reject {
            self.decide(group.clone(), false);
        }
    }
}

impl eframe::App for Console {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::TRANSPARENT.to_array()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        if self.looked.map(|at| now - at > 1.5).unwrap_or(true) {
            self.looked = Some(now);
            self.stick = find_stick();
            if self.stick.is_none() {
                self.used = false;
            }
        }
        // a genuinely new request - typed by you or asked for by Claude, locked
        // or not - forces this window to the front, so nothing waits unnoticed
        let pending_now: Vec<Request> = self.panel.feed.lock().unwrap().pending.clone();
        let fresh = pending_now.iter().any(|r| !self.known_ids.contains(&r.id));
        self.known_ids = pending_now.iter().map(|r| r.id.clone()).collect();
        if !self.started {
            self.started = true;
            if !fresh {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
        }
        if fresh {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Critical));
        }
        // a plug-in stick unlocks the moment it appears
        let plug_in = self.stick.as_ref().map(|s| s.plug_in).unwrap_or(false);
        if plug_in && !self.used && !self.last_ditch && self.session.is_none() && self.working.is_none() {
            self.used = true;
            self.unlock();
        }
        if let Some(result) = self.working.as_ref().and_then(|r| r.try_recv().ok()) {
            self.working = None;
            match result {
                Ok(session) => {
                    self.session = Some(session);
                    self.message.clear();
                }
                Err(e) => self.message = e,
            }
        }
        if self.session.as_ref().map(|s| Local::now().timestamp() >= s.expires).unwrap_or(false) {
            self.lock("Locked: it is 17:00.");
        }
        self.panel.feed.lock().unwrap().unlocked_until = self.session.as_ref().map(|s| s.expires).unwrap_or(0);
        look::window_shell(ctx, |ui| {
            if self.session.is_some() {
                self.open_screen(ui);
            } else {
                self.locked_screen(ui, ctx);
            }
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(if self.working.is_some() { 100 } else { 800 }));
    }
}

fn watch(feed: Arc<Mutex<Feed>>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let link = Link::new(&link::home());
        loop {
            let until = feed.lock().unwrap().unlocked_until;
            let answer = link.as_ref().map_err(Clone::clone).and_then(|l| l.tick(until));
            {
                let mut feed = feed.lock().unwrap();
                match answer {
                    Ok(pending) => {
                        feed.pending = pending;
                        feed.error.clear();
                    }
                    Err(e) => feed.error = e,
                }
            }
            ctx.request_repaint();
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    });
}

fn main() -> eframe::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    // held open, shared with nobody, for as long as this window lives
    let only = std::fs::OpenOptions::new().create(true).write(true).share_mode(0).open(std::env::temp_dir().join("logdrift-console.lock"));
    if only.is_err() {
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("LogDrift Console").with_inner_size([640.0, 660.0]).with_min_inner_size([520.0, 420.0]).with_decorations(false).with_transparent(true),
        ..Default::default()
    };
    eframe::run_native(
        "LogDrift Console",
        options,
        Box::new(|context| {
            look::setup(&context.egui_ctx);
            let console = Console::default();
            watch(console.panel.feed.clone(), context.egui_ctx.clone());
            Ok(Box::new(console))
        }),
    )
}
