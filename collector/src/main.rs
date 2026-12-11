mod db;
mod rules;
mod intel;
mod entity;
mod notify;
mod accounts;
mod sigma;
mod baseline;
mod ticket;
mod auth;
mod commands;
mod terminal;
mod identity;
mod devices;
mod problems;
mod custom;
mod storage;
mod updates;
mod files;

use db::Db;
use once_cell::sync::OnceCell;
use rand::Rng;
use rusqlite::Result as SqlResult;
use std::fs;
use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server};

static RULES: OnceCell<Vec<rules::Rule>> = OnceCell::new();

static TRACKER: OnceCell<rules::Tracker> = OnceCell::new();
static RATE: std::sync::OnceLock<custom::Rate> = std::sync::OnceLock::new();

const DB_PATH: &str = "logdrift.db";
const ADMIN_KEY_PATH: &str = "admin.key";
// optional: a key that can look but never change anything
const READ_KEY_PATH: &str = "read.key";
static READ_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
// optional: a key that may only type a line into a terminal queue - it can
// never approve or sign one, so a command still cannot run without the stick
const CLAUDE_KEY_PATH: &str = "claude.key";
static CLAUDE_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// The latest screen frame per host, for an active watch session. Never
/// written to disk, never kept once a newer frame for that host arrives.
type FrameStore = std::sync::Mutex<std::collections::HashMap<String, (Vec<u8>, i64, u64)>>;
static FRAMES: std::sync::OnceLock<FrameStore> = std::sync::OnceLock::new();
/// Wakes anyone waiting for a newer frame or for new remote input (a request that
/// asks to wait is held open until something arrives, so nothing is polled blind).
static LIVE_WAKE: std::sync::OnceLock<std::sync::Condvar> = std::sync::OnceLock::new();
fn live_wake() -> &'static std::sync::Condvar {
    LIVE_WAKE.get_or_init(std::sync::Condvar::new)
}
static INPUT_WAKE: std::sync::OnceLock<std::sync::Condvar> = std::sync::OnceLock::new();
fn input_wake() -> &'static std::sync::Condvar {
    INPUT_WAKE.get_or_init(std::sync::Condvar::new)
}
/// Live video (H.264) is delivered in order: every picture since the last whole one (key frame) is kept,
/// because each one is built on the one before. Pictures are (number, is key frame, bytes).
#[derive(Default)]
struct VideoRing {
    frames: std::collections::VecDeque<(u64, bool, Vec<u8>)>,
    bytes: usize,
    at: i64,
    waiting_for_key: bool,
}
type VideoStore = std::sync::Mutex<std::collections::HashMap<String, VideoRing>>;
static VIDEO: std::sync::OnceLock<VideoStore> = std::sync::OnceLock::new();
fn video() -> &'static VideoStore {
    VIDEO.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}
static VIDEO_WAKE: std::sync::OnceLock<std::sync::Condvar> = std::sync::OnceLock::new();
fn video_wake() -> &'static std::sync::Condvar {
    VIDEO_WAKE.get_or_init(std::sync::Condvar::new)
}
const VIDEO_RING_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Splits an upload of `[u32 length][u8 key flag][picture]` records.
fn split_video_records(body: &[u8]) -> Vec<(bool, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 5 <= body.len() {
        let len = u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]) as usize;
        let key = body[i + 4] != 0;
        i += 5;
        if len == 0 || i + len > body.len() {
            break;
        }
        out.push((key, body[i..i + len].to_vec()));
        i += len;
    }
    out
}

static FRAME_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn frames() -> &'static FrameStore {
    FRAMES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}
/// Hosts whose active watch session should stop at its next heartbeat -
/// consumed once, since stopping something early never needs the stick.
type StopSet = std::sync::Mutex<std::collections::HashSet<String>>;
static STOP_WATCH: std::sync::OnceLock<StopSet> = std::sync::OnceLock::new();
fn stop_watch_set() -> &'static StopSet {
    STOP_WATCH.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}
/// How many times "Stop" has been pressed for each computer. Every heartbeat carries it, and an agent ends its sessions
/// whenever the number changes: unlike a flag that is handed over once, a lost reply cannot make a stop disappear.
static STOP_SEQ: std::sync::Mutex<std::collections::BTreeMap<String, u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Forgets everything a finished or stopped session left behind, so a later viewer cannot be shown (or steer)
/// what an earlier one saw: pictures, video and mouse/keyboard events that were never delivered.
fn clear_live(host: &str) {
    video().lock().unwrap().remove(host);
    frames().lock().unwrap().remove(host);
    control_input().lock().unwrap().remove(host);
}

/// Mouse/keyboard events waiting to be delivered to a host's active control
/// session, in order. Drained whenever the agent asks for them.
type InputQueue = std::sync::Mutex<std::collections::HashMap<String, Vec<serde_json::Value>>>;
static CONTROL_INPUT: std::sync::OnceLock<InputQueue> = std::sync::OnceLock::new();
fn control_input() -> &'static InputQueue {
    CONTROL_INPUT.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}
const MAX_QUEUED_INPUT: usize = 500;
const RULES_DIR: &str = "rules";
const MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;
const TLS_CERT_PATH: &str = "cert.pem";
const TLS_KEY_PATH: &str = "key.pem";

#[cfg(unix)]
fn restrict_to_owner(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = fs::set_permissions(path, perms);
    }
}
#[cfg(not(unix))]
fn restrict_to_owner(_path: &str) {}

fn now_iso() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    // Simple RFC3339-ish UTC timestamp without pulling in chrono.
    let secs = now.as_secs();
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Days since epoch -> y/m/d (civil_from_days, Howard Hinnant's algorithm)
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m2 = if mp < 10 { mp + 3 } else { mp - 9 };
    let y2 = if m2 <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y2, m2, d, h, m, s)
}

fn gen_key() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 24] = rng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn load_or_create_admin_key() -> String {
    if let Ok(k) = fs::read_to_string(ADMIN_KEY_PATH) {
        let k = k.trim().to_string();
        if !k.is_empty() {
            return k;
        }
    }
    let k = gen_key();
    fs::write(ADMIN_KEY_PATH, &k).expect("could not write admin.key");
    restrict_to_owner(ADMIN_KEY_PATH);
    println!("== Generated a new dashboard admin key ==");
    println!("{}", k);
    println!("Open the dashboard with: https://<server-ip>:8443/?key={}", k);
    println!("(saved to {} - keep this file private)", ADMIN_KEY_PATH);
    k
}

/// Loads cert.pem/key.pem from the working directory if both are present.
/// Used so the collector serves plain HTTP in local/dev runs (no cert files
/// around) but HTTPS wherever it's actually deployed with a certificate.
fn load_tls_config() -> Option<tiny_http::SslConfig> {
    let certificate = fs::read(TLS_CERT_PATH).ok()?;
    let private_key = fs::read(TLS_KEY_PATH).ok()?;
    restrict_to_owner(TLS_KEY_PATH);
    Some(tiny_http::SslConfig { certificate, private_key })
}

fn json_response(body: serde_json::Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let data = serde_json::to_vec(&body).unwrap_or_default();
    let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    Response::from_data(data).with_header(header)
}

fn image_response(data: Vec<u8>) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes(&b"Content-Type"[..], &b"image/jpeg"[..]).unwrap();
    Response::from_data(data).with_header(header)
}

fn html_response(body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    let no_referrer = Header::from_bytes(&b"Referrer-Policy"[..], &b"no-referrer"[..]).unwrap();
    Response::from_data(body.as_bytes().to_vec()).with_header(header).with_header(no_referrer)
}

fn read_json(request: &mut tiny_http::Request) -> serde_json::Value {
    read_body(request).and_then(|b| serde_json::from_str(&b).ok()).unwrap_or_default()
}

/// Answers and sets (or, with no seconds, clears) the session cookie.
fn with_session(body: serde_json::Value, token: &str, seconds: i64) -> Response<std::io::Cursor<Vec<u8>>> {
    let cookie = format!("logdrift={}; Max-Age={}; Path=/; HttpOnly; Secure; SameSite=Strict", token, seconds);
    json_response(body).with_header(Header::from_bytes(&b"Set-Cookie"[..], cookie.as_bytes()).unwrap())
}

fn query_param(url: &str, name: &str) -> Option<String> {
    let q = url.split('?').nth(1)?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next()?;
        let v = it.next().unwrap_or("");
        if k == name {
            return Some(urldecode(v));
        }
    }
    None
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(b) = u8::from_str_radix(hex, 16) {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 && args[1] == "gen-agent" {
        let name = args.get(2).cloned().unwrap_or_else(|| "agent".to_string());
        let db = Db::open(DB_PATH).expect("could not open database");
        let key = gen_key();
        let id = gen_key();
        db.add_agent(&id, &name, &key).expect("could not add agent");
        println!("Agent '{}' created.", name);
        println!("Give this machine the key below (do not share it elsewhere):");
        println!("{}", key);
        return;
    }

    // reads the password from standard input so it never appears in a command line
    if args.get(1).map(String::as_str) == Some("set-update-password") {
        let mut password = String::new();
        let _ = std::io::stdin().read_line(&mut password);
        match updates::set_password(password.trim_end_matches(['\r', '\n'])) {
            Ok(()) => println!("Password saved."),
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    // emergency way back in, for someone who has sudo on the server
    if args.get(1).map(String::as_str) == Some("reset-user") {
        let name = args.get(2).cloned().unwrap_or_default();
        let mut password = String::new();
        let _ = std::io::stdin().read_line(&mut password);
        let db = Db::open(DB_PATH).expect("could not open database");
        match auth::set_password(&db, &name, password.trim_end_matches(['\r', '\n'])) {
            Ok(()) => println!("Password set and any lock removed for {}.", name),
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    if let Ok(key) = fs::read_to_string(READ_KEY_PATH) {
        if key.trim().len() >= 32 {
            let _ = READ_KEY.set(key.trim().to_string());
        }
    }
    if let Ok(key) = fs::read_to_string(CLAUDE_KEY_PATH) {
        if key.trim().len() >= 32 {
            let _ = CLAUDE_KEY.set(key.trim().to_string());
        }
    }
    let _ = RULES.set(rules::load_rules(RULES_DIR));
    println!("Loaded {} detection rule(s) from ./{}", RULES.get().unwrap().len(), RULES_DIR);

    let admin_key = load_or_create_admin_key();
    let db = Arc::new(Db::open(DB_PATH).expect("could not open database"));

    {
        let db = Arc::clone(&db);
        thread::spawn(move || loop {
            if let Err(e) = storage::cleanup(&db, &now_iso()) {
                eprintln!("cleanup failed: {}", e);
            }
            thread::sleep(std::time::Duration::from_secs(600));
        });
    }

    {
        let db = Arc::clone(&db);
        thread::spawn(move || {
            let mut backed_up = String::new();
            let started = std::time::Instant::now();
            loop {
                thread::sleep(std::time::Duration::from_secs(10));
                let now = now_iso();
                // after a restart, give the agents time to check in before judging them
                if started.elapsed().as_secs() >= 120 {
                    if let Err(e) = notify::check_silent(&db, &now) {
                        eprintln!("silent-agent check failed: {}", e);
                    }
                }
                // one local copy per weekday name: a week of history on this disk
                let today = now[..10].to_string();
                if today != backed_up {
                    let day = rules::seconds(&now).unwrap_or(0) / 86_400 % 7;
                    let _ = fs::create_dir_all("backups");
                    let path = format!("backups/day{}.db", day);
                    match accounts::backup(&db, &path) {
                        Ok(()) => {
                            restrict_to_owner(&path);
                            backed_up = today;
                        }
                        Err(e) => eprintln!("backup failed: {}", e),
                    }
                }
            }
        });
    }

    let addr = "0.0.0.0:8443";
    let server = match load_tls_config() {
        Some(tls) => {
            println!("cert.pem/key.pem found - serving HTTPS on {}", addr);
            Arc::new(Server::https(addr, tls).expect("could not bind HTTPS on port 8443"))
        }
        None => {
            println!(
                "WARNING: no cert.pem/key.pem in {:?} - serving plain HTTP on {}. \
                 Traffic (including the admin key) is NOT encrypted.",
                std::env::current_dir().unwrap_or_default(),
                addr
            );
            Arc::new(Server::http(addr).expect("could not bind to port 8443"))
        }
    };

    // a few requests (a viewer waiting for a picture, an agent waiting for input) are held open on purpose
    let n_workers = 10;
    let mut handles = Vec::new();
    for _ in 0..n_workers {
        let server = Arc::clone(&server);
        let db = Arc::clone(&db);
        let admin_key = admin_key.clone();
        handles.push(thread::spawn(move || worker(server, db, admin_key)));
    }
    for h in handles {
        let _ = h.join();
    }
}

fn worker(server: Arc<Server>, db: Arc<Db>, admin_key: String) {
    loop {
        let request = match server.recv() {
            Ok(r) => r,
            Err(_) => continue,
        };
        handle(request, &db, &admin_key);
    }
}

fn handle(mut request: tiny_http::Request, db: &Arc<Db>, admin_key: &str) {
    let mut url = request.url().to_string();
    let method = request.method().clone();
    let path = url.split('?').next().unwrap_or("/").to_string();

    // a signed-in browser carries its session in a cookie; the shared key comes in the address
    let cookie = header_value(&request, "Cookie").and_then(|c| {
        c.split(';').find_map(|part| part.trim().strip_prefix("logdrift=").map(str::to_string))
    });
    let given = query_param(&url, "key").or_else(|| cookie.clone()).unwrap_or_default();
    // a page on another site must not be able to act with the cookie
    let foreign = header_value(&request, "Origin")
        .map(|o| header_value(&request, "Host").map(|h| !o.ends_with(&format!("//{}", h))).unwrap_or(true))
        .unwrap_or(false);
    let found = auth::session(db, &given, seconds_now()).filter(|_| !foreign);
    // after a recovery code nothing works until a new password is chosen
    let session = found.as_ref().filter(|s| !s.change).map(|s| s.who.clone());
    // the shared key can only publish an update; the read key can only look
    // it may also hand over a command: harmless without a signature, which only the console can make
    let reading = READ_KEY.get().map(|k| *k == given).unwrap_or(false)
        && ((method == Method::Get && path.starts_with("/api/"))
            || (method == Method::Post && ["/api/command", "/api/console", "/api/terminal/decision"].contains(&path.as_str())));
    let publishing = given == admin_key && method == Method::Post && path == "/api/release";
    // scoped to this one route: it can put a line in the queue, same as any
    // person typing it, but it still waits for the stick and Console like any other
    let typing = CLAUDE_KEY.get().map(|k| *k == given).unwrap_or(false) && method == Method::Post && path == "/api/terminal";
    let who = session.clone().unwrap_or_else(|| if reading { "read-only key" } else { "publish key" }.to_string());
    let signed_in = session.is_some();
    if session.is_some() && query_param(&url, "key").is_none() {
        let joiner = if url.contains('?') { '&' } else { '?' };
        url = format!("{}{}key={}", url, joiner, given);
    }
    // handlers compare the key in the address with this; nobody can guess the last case
    let allowed = if session.is_some() || reading || publishing || typing { given.clone() } else { gen_key() };
    let admin_key: &str = &allowed;

    let response = match (&method, path.as_str()) {
        (Method::Get, "/healthz") => json_response(serde_json::json!({"ok": true})),
        (Method::Post, "/ingest") => handle_ingest(&mut request, db),
        (Method::Post, "/api/login") => {
            let body = read_json(&mut request);
            let name = body["name"].as_str().unwrap_or("");
            match auth::login(db, name, body["password"].as_str().unwrap_or(""), seconds_now()) {
                Ok(token) => {
                    accounts::record(db, &now_iso(), &name.to_lowercase(), "signed in", "password");
                    with_session(serde_json::json!({"ok": true}), &token, auth::SESSION_SECONDS)
                }
                Err(refused) => {
                    accounts::record(db, &now_iso(), "unknown", "failed sign-in", name);
                    json_response(match refused {
                        auth::Refused::Wrong => serde_json::json!({"error": "Wrong name or password."}),
                        auth::Refused::Locked => serde_json::json!({"locked": true,
                            "error": "This account is locked after 5 wrong passwords. Use your authenticator code."}),
                    })
                }
            }
        }
        (Method::Get, "/api/challenge") => json_response(serde_json::json!({"challenge": auth::challenge(seconds_now()), "site": auth::SITE})),
        (Method::Get, "/api/session") => json_response(serde_json::json!({"change": found.map(|s| s.change).unwrap_or(false)})),
        (Method::Post, "/api/login-fingerprint") => {
            let body = read_json(&mut request);
            match auth::fingerprint_login(db, &body, seconds_now()) {
                Ok((token, name)) => {
                    accounts::record(db, &now_iso(), &name, "signed in", "fingerprint");
                    with_session(serde_json::json!({"ok": true}), &token, auth::SESSION_SECONDS)
                }
                Err(e) => {
                    accounts::record(db, &now_iso(), "unknown", "failed sign-in", "fingerprint");
                    json_response(serde_json::json!({"error": e}))
                }
            }
        }
        (Method::Post, "/api/recover") => {
            let body = read_json(&mut request);
            let name = body["name"].as_str().unwrap_or("");
            match auth::recover(db, name, body["code"].as_str().unwrap_or(""), seconds_now()) {
                Ok(token) => {
                    accounts::record(db, &now_iso(), &name.to_lowercase(), "recovery code used", "");
                    with_session(serde_json::json!({"ok": true}), &token, auth::SESSION_SECONDS)
                }
                Err(e) => {
                    accounts::record(db, &now_iso(), "unknown", "failed recovery", name);
                    json_response(serde_json::json!({"error": e}))
                }
            }
        }
        (Method::Post, "/api/change-password") if !foreign => {
            let body = read_json(&mut request);
            json_response(match auth::change_password(db, &given, body["password"].as_str().unwrap_or(""), seconds_now()) {
                Ok(()) => {
                    let name = found.map(|s| s.who).unwrap_or_default();
                    accounts::record(db, &now_iso(), &name, "password changed", "");
                    serde_json::json!({"ok": true})
                }
                Err(e) => serde_json::json!({"error": e}),
            })
        }
        (Method::Get, "/api/alerts") => handle_api(&url, admin_key, || {
            let limit = query_param(&url, "limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            db.recent_alerts(limit).map(|v| serde_json::json!(v))
        }),
        (Method::Get, "/api/events") => handle_api(&url, admin_key, || {
            let limit = query_param(&url, "limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            let host = query_param(&url, "host");
            let etype = query_param(&url, "type");
            let q = query_param(&url, "q");
            let hours = query_param(&url, "hours").and_then(|s| s.parse().ok());
            let mut found = db.search_events(limit, host.as_deref(), etype.as_deref(), q.as_deref(), hours)?;
            db.annotate(&mut found)?;
            Ok(serde_json::json!(found))
        }),
        (Method::Get, "/api/stats") => handle_api(&url, admin_key, || db.stats()),
        (Method::Get, "/api/hosts") => handle_api(&url, admin_key, || db.hosts().map(|v| serde_json::json!(v))),
        (Method::Get, "/api/timeseries") => handle_api(&url, admin_key, || {
            let hours = query_param(&url, "hours").and_then(|s| s.parse().ok()).unwrap_or(24);
            db.timeseries(hours).map(|v| serde_json::json!(v))
        }),
        (Method::Get, "/api/agents") => handle_api(&url, admin_key, || db.list_agents().map(|v| serde_json::json!(v))),
        (Method::Get, "/api/rules") => handle_api(&url, admin_key, || {
            let empty = Vec::new();
            let rules = RULES.get().unwrap_or(&empty);
            let own = custom::load(db);
            let list: Vec<_> = rules
                .iter()
                .map(|r| (r, false))
                .chain(own.iter().map(|r| (r, true)))
                .map(|(r, mine)| serde_json::json!({"id": r.id, "description": r.description, "severity": r.severity,
                    "type": r.etype, "conditions": r.conditions, "unless": r.unless, "custom": mine,
                    "count": r.count, "minutes": r.minutes, "group_by": r.group_by, "after": r.after, "technique": r.technique}))
                .collect();
            Ok(serde_json::json!(list))
        }),
        (Method::Get, "/api/alert") => handle_api(&url, admin_key, || {
            let id = query_param(&url, "id").and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut detail = db.alert_detail(id)?;
            let host = detail["alert"]["host"].as_str().unwrap_or("").to_string();
            let story = entity::story(db, &host, detail["events"].as_array().map(Vec::as_slice).unwrap_or(&[]))?;
            // links and addresses from the triggering events and the programs around them
            let mut seen = detail["events"].as_array().cloned().unwrap_or_default();
            seen.extend(story["chain"].as_array().cloned().unwrap_or_default());
            let found = intel::indicators(&seen);
            detail["ticket"] = ticket::context(db, id, &host)?;
            detail["story"] = story;
            detail["indicators"] = serde_json::json!(found);
            let rule_id = detail["alert"]["rule_id"].as_str().unwrap_or("").to_string();
            let technique = RULES.get().into_iter().flatten().cloned().chain(custom::load(db)).find(|r| r.id == rule_id).and_then(|r| r.technique);
            detail["technique"] = serde_json::json!(technique);
            Ok(detail)
        }),
        (Method::Get, "/api/lookup") => handle_api(&url, admin_key, || {
            Ok(intel::lookup(db, query_param(&url, "indicator").unwrap_or_default().trim()))
        }),
        (Method::Get, "/api/chain") => handle_api(&url, admin_key, || {
            let ids: Vec<i64> = query_param(&url, "ids").unwrap_or_default().split(',').filter_map(|s| s.parse().ok()).collect();
            Ok(serde_json::json!(entity::chains(db, &ids)?))
        }),
        (Method::Get, "/api/baseline") => handle_api(&url, admin_key, || {
            baseline::report(db, query_param(&url, "days").and_then(|s| s.parse().ok()).unwrap_or(7))
        }),
        (Method::Get, "/api/export") => handle_api(&url, admin_key, || {
            let days = query_param(&url, "days").and_then(|s| s.parse().ok()).unwrap_or(7);
            accounts::record(db, &now_iso(), &who, "exported", &format!("{} day(s) for tuning", days));
            baseline::export(db, days, RULES.get().map(Vec::as_slice).unwrap_or(&[]), &now_iso())
        }),
        (Method::Get, "/api/problems") => handle_api(&url, admin_key, || {
            Ok(problems::get(db, &query_param(&url, "host").unwrap_or_default(), seconds_now()))
        }),
        (Method::Post, "/api/problems") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok()).unwrap_or_default();
            handle_api(&url, admin_key, || {
                let host = body["host"].as_str().unwrap_or("");
                Ok(match problems::ask(db, host, seconds_now()) {
                    Ok(()) => {
                        accounts::record(db, &now_iso(), &who, "problem report", host);
                        serde_json::json!({"ok": true})
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/agent/problems") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let data = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
                match data.ok_or_else(|| "bad body".to_string()).and_then(|d| problems::store(db, &agent, d, &now_iso())) {
                    Ok(()) => json_response(serde_json::json!({"ok": true})),
                    Err(e) => json_response(serde_json::json!({"error": e})).with_status_code(400),
                }
            }
            None => unauthorized(),
        },
        (Method::Get, "/api/devices") => handle_api(&url, admin_key, || devices::all(db).map(|v| serde_json::json!(v))),
        (Method::Post, "/api/device") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok()).unwrap_or_default();
            handle_api(&url, admin_key, || {
                let (ip, name) = (body["ip"].as_str().unwrap_or(""), body["name"].as_str().unwrap_or(""));
                Ok(match devices::rename(db, ip, name) {
                    Ok(()) => {
                        accounts::record(db, &now_iso(), &who, "device name", &format!("{} {}", ip, name));
                        serde_json::json!({"ok": true})
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        // typed in the dashboard: a signed-in person, or the narrow claude key -
        // never the console's key, and this alone still cannot make anything run
        (Method::Post, "/api/terminal") => {
            let body = read_json(&mut request);
            let person = session.clone().or_else(|| typing.then(|| "claude".to_string()));
            handle_api(&url, admin_key, || {
                let Some(person) = person else { return Ok(serde_json::json!({"error": "Sign in to send commands."})) };
                Ok(match terminal::ask(db, &body, &person, seconds_now()) {
                    Ok(answer) => {
                        accounts::record(db, &now_iso(), &person, "command typed", body["host"].as_str().unwrap_or(""));
                        if matches!(body["shell"].as_str(), Some("watch") | Some("control")) {
                            clear_live(body["host"].as_str().unwrap_or(""));
                        }
                        answer
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Get, "/api/terminal") => handle_api(&url, admin_key, || {
            let host = query_param(&url, "host").unwrap_or_default();
            Ok(serde_json::json!({"console": terminal::console(db, seconds_now()), "lines": terminal::lines(db, &host, seconds_now())}))
        }),
        (Method::Post, "/api/terminal/stop-watch") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                let host = body["host"].as_str().unwrap_or("").to_string();
                if !host.is_empty() {
                    stop_watch_set().lock().unwrap().insert(host.clone());
                    *STOP_SEQ.lock().unwrap().entry(host.clone()).or_insert(0) += 1;
                    terminal::cancel_sessions(db, &host);
                    clear_live(&host);
                }
                Ok(serde_json::json!({"ok": true}))
            })
        }
        (Method::Post, "/api/control-input") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                let host = body["host"].as_str().unwrap_or("").to_string();
                let events = body["events"].as_array().cloned().unwrap_or_default();
                if !host.is_empty() && !events.is_empty() {
                    let mut all = control_input().lock().unwrap();
                    let queue = all.entry(host).or_default();
                    queue.extend(events);
                    let extra = queue.len().saturating_sub(MAX_QUEUED_INPUT);
                    queue.drain(..extra);
                    input_wake().notify_all();
                }
                Ok(serde_json::json!({"ok": true}))
            })
        }
        (Method::Post, "/api/terminal/want") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                terminal::want(db, body["host"].as_str().unwrap_or(""));
                Ok(serde_json::json!({"ok": true}))
            })
        }
        (Method::Post, "/api/terminal/decision") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                Ok(match terminal::decide(db, &body, seconds_now()) {
                    Ok(()) => serde_json::json!({"ok": true}),
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/api/console") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                terminal::report(db, &body, seconds_now());
                let nicks = db.nicknames()?;
                let waiting: Vec<_> = terminal::pending(db, seconds_now())
                    .into_iter()
                    .map(|mut r| {
                        let host = r["host"].as_str().unwrap_or("").to_string();
                        r["name"] = serde_json::json!(nicks.get(&host).cloned().unwrap_or_else(|| host.clone()));
                        r
                    })
                    .collect();
                Ok(serde_json::json!({"pending": waiting}))
            })
        }
        (Method::Get, "/api/commands") => handle_api(&url, admin_key, || Ok(serde_json::json!(commands::history(db)))),
        (Method::Get, "/api/command") => handle_api(&url, admin_key, || Ok(commands::one(db, &query_param(&url, "id").unwrap_or_default()))),
        (Method::Post, "/api/command") => {
            let body = read_json(&mut request);
            handle_api(&url, admin_key, || {
                Ok(match commands::queue(db, &body, &who, &now_iso()) {
                    Ok(answer) => {
                        let words = body["command"].as_str().unwrap_or("").split('\n').skip(1).take(3).collect::<Vec<_>>().join(" ");
                        accounts::record(db, &now_iso(), "console", "command sent", &words);
                        answer
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/agent/command-result") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let body = read_json(&mut request);
                match commands::finish(db, &agent, &body, &now_iso()) {
                    Ok(()) => json_response(serde_json::json!({"ok": true})),
                    Err(e) => json_response(serde_json::json!({"error": e})).with_status_code(400),
                }
            }
            None => unauthorized(),
        },
        (Method::Get, "/api/exceptions") => handle_api(&url, admin_key, || Ok(serde_json::json!(custom::exceptions(db)))),
        (Method::Get, "/api/status") => handle_api(&url, admin_key, || {
            Ok(serde_json::json!({"virustotal": intel::configured(), "retention_days": storage::policy(db).1}))
        }),
        (Method::Get, "/agent/check") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let version = header_value(&request, "X-Agent-Version").unwrap_or_default();
                let state = header_value(&request, "X-Update-State").unwrap_or_default();
                let arch = header_value(&request, "X-Agent-Arch").unwrap_or_default();
                db.touch_agent(&agent, &now_iso());
                db.set_agent_version(&agent, &version, &state, &arch);
                json_response(updates::offer(db, &agent, &arch))
            }
            None => unauthorized(),
        },
        (Method::Get, "/agent/binary") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(_) => {
                let arch = header_value(&request, "X-Agent-Arch").unwrap_or_default();
                match fs::read(updates::binary_path(&arch)) {
                    Ok(program) => Response::from_data(program),
                    Err(_) => Response::from_data(b"no release".to_vec()).with_status_code(404),
                }
            }
            None => unauthorized(),
        },
        (Method::Get, "/api/updates") => handle_api(&url, admin_key, || updates::overview(db)),
        (Method::Post, "/api/push") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                Ok(match updates::push(db, &body) {
                    Ok(()) => {
                        let detail = format!("{} to {}", body["what"].as_str().unwrap_or(""), body["target"].as_str().unwrap_or(""));
                        accounts::record(db, &now_iso(), &who, "pushed", &detail);
                        serde_json::json!({"ok": true})
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/api/file-upload") => {
            // only a signed-in person (never a key) can put a file here; it is read only after that check
            let mut bytes = Vec::new();
            if query_param(&url, "key").as_deref() == Some(admin_key) && session.is_some() {
                let _ = request.as_reader().take(files::MAX_BYTES + 1).read_to_end(&mut bytes);
            }
            handle_api(&url, admin_key, || {
                Ok(match files::store(&bytes) {
                    Ok((sha, size)) => serde_json::json!({"ok": true, "sha256": sha, "size": size}),
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Get, "/agent/file") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(_) => match query_param(&url, "sha").and_then(|sha| files::read(&sha)) {
                Some(bytes) => Response::from_data(bytes),
                None => Response::from_data(b"no such file".to_vec()).with_status_code(404),
            },
            None => unauthorized(),
        },
        (Method::Post, "/api/release") => {
            // check the key before reading a large upload
            let mut program = Vec::new();
            if query_param(&url, "key").as_deref() == Some(admin_key) {
                let _ = request.as_reader().take(MAX_BODY_BYTES).read_to_end(&mut program);
            }
            let password = header_value(&request, "X-Update-Password").unwrap_or_default();
            handle_api(&url, admin_key, || {
                let version = query_param(&url, "version").unwrap_or_default();
                let signature = query_param(&url, "signature").unwrap_or_default();
                let arch = query_param(&url, "arch").unwrap_or_default();
                Ok(match updates::publish(db, &password, &version, &signature, &program, &arch) {
                    Ok(()) => serde_json::json!({"ok": true}),
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/agent/watch-frame") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let is_video = header_value(&request, "X-Video").as_deref() == Some("1");
                let mut frame = Vec::new();
                let _ = request.as_reader().take(if is_video { 8_000_000 } else { 3_000_000 }).read_to_end(&mut frame);
                let host = db
                    .list_agents()
                    .ok()
                    .and_then(|agents| agents.into_iter().find(|a| a["name"] == agent).and_then(|a| a["host"].as_str().map(str::to_string)));
                if let (Some(host), true) = (host.clone(), is_video) {
                    let mut store = video().lock().unwrap();
                    let ring = store.entry(host).or_default();
                    for (key, picture) in split_video_records(&frame) {
                        if key {
                            ring.frames.clear();
                            ring.bytes = 0;
                            ring.waiting_for_key = false;
                        } else if ring.waiting_for_key || ring.frames.is_empty() {
                            continue; // a picture built on one we do not have is useless
                        }
                        if ring.bytes + picture.len() > VIDEO_RING_MAX_BYTES {
                            ring.frames.clear();
                            ring.bytes = 0;
                            ring.waiting_for_key = true;
                            continue;
                        }
                        let seq = FRAME_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        ring.bytes += picture.len();
                        ring.frames.push_back((seq, key, picture));
                        ring.at = seconds_now();
                    }
                    drop(store);
                    video_wake().notify_all();
                } else if let Some(host) = host {
                    // a plain picture: a session that has fallen back from video must not keep showing the old stream
                    video().lock().unwrap().remove(&host);
                    let seq = FRAME_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    frames().lock().unwrap().insert(host, (frame, seconds_now(), seq));
                    live_wake().notify_all();
                }
                json_response(serde_json::json!({"ok": true}))
            }
            None => unauthorized(),
        },
        (Method::Get, "/api/watch-frame") => {
            if query_param(&url, "key").as_deref() != Some(admin_key) {
                unauthorized()
            } else {
              'answer: {
                let host = query_param(&url, "host").unwrap_or_default();
                // `after` = the newest picture number the viewer already shows; `wait` = how long (ms) it
                // is happy to be kept waiting for a newer one. Without them this answers at once, as before.
                let after: u64 = query_param(&url, "after").and_then(|v| v.parse().ok()).unwrap_or(0);
                let wait = std::time::Duration::from_millis(query_param(&url, "wait").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0).min(1500));
                let limit = std::time::Instant::now() + wait;
                // live video, when the agent is sending it
                let ring_fresh = video().lock().unwrap().get(&host).map(|r| !r.frames.is_empty() && seconds_now() - r.at < 10).unwrap_or(false);
                if ring_fresh {
                    if query_param(&url, "video").as_deref() != Some("1") {
                        break 'answer json_response(serde_json::json!({"error": "this PC is sending live video; open the dashboard in a browser that supports it (Chrome or Edge, over https)"})).with_status_code(415);
                    }
                    let mut store = video().lock().unwrap();
                    let batch = loop {
                        let ready: Vec<(u64, bool, Vec<u8>)> = store
                            .get(&host)
                            .map(|r| r.frames.iter().filter(|f| f.0 > after).cloned().collect())
                            .unwrap_or_default();
                        let now = std::time::Instant::now();
                        if !ready.is_empty() || now >= limit {
                            break ready;
                        }
                        store = video_wake().wait_timeout(store, limit - now).unwrap().0;
                    };
                    drop(store);
                    let reply = if batch.is_empty() {
                        Response::from_data(Vec::new()).with_status_code(204)
                    } else {
                        let last = batch.last().map(|f| f.0).unwrap_or(after);
                        let mut body = Vec::with_capacity(batch.iter().map(|f| f.2.len() + 5).sum());
                        for (_, key, picture) in &batch {
                            body.extend_from_slice(&(picture.len() as u32).to_le_bytes());
                            body.push(u8::from(*key));
                            body.extend_from_slice(picture);
                        }
                        let content = Header::from_bytes(&b"Content-Type"[..], &b"application/x-logdrift-video"[..]).unwrap();
                        let seq_header = Header::from_bytes(&b"X-Seq"[..], last.to_string().as_bytes()).unwrap();
                        let expose = Header::from_bytes(&b"Access-Control-Expose-Headers"[..], &b"X-Seq"[..]).unwrap();
                        Response::from_data(body).with_header(content).with_header(seq_header).with_header(expose)
                    };
                    break 'answer reply;
                }
                let mut guard = frames().lock().unwrap();
                let found = loop {
                    let current = guard.get(&host).cloned();
                    match &current {
                        Some((_, _, seq)) if *seq > after => break current,
                        _ => {}
                    }
                    let now = std::time::Instant::now();
                    if now >= limit {
                        break current;
                    }
                    guard = live_wake().wait_timeout(guard, limit - now).unwrap().0;
                };
                drop(guard);
                match found {
                    // nothing older than a watch session's own lifetime is ever shown as "current"
                    Some((bytes, at, seq)) if seconds_now() - at < 60 => {
                        if seq <= after {
                            // waited, nothing newer: tell the viewer to simply ask again
                            Response::from_data(Vec::new()).with_status_code(204)
                        } else {
                            let seq_header = Header::from_bytes(&b"X-Seq"[..], seq.to_string().as_bytes()).unwrap();
                            let expose = Header::from_bytes(&b"Access-Control-Expose-Headers"[..], &b"X-Seq"[..]).unwrap();
                            image_response(bytes).with_header(seq_header).with_header(expose)
                        }
                    }
                    _ => json_response(serde_json::json!({"error": "no current frame for that host"})).with_status_code(404),
                }
              }
            }
        }
        (Method::Get, "/agent/control-input") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let host = db
                    .list_agents()
                    .ok()
                    .and_then(|agents| agents.into_iter().find(|a| a["name"] == agent).and_then(|a| a["host"].as_str().map(str::to_string)));
                // `wait` (ms): hold the request open until input arrives, so remote clicks land at once
                let wait = std::time::Duration::from_millis(query_param(&url, "wait").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0).min(500));
                let limit = std::time::Instant::now() + wait;
                let events = match host {
                    Some(h) => {
                        let mut guard = control_input().lock().unwrap();
                        loop {
                            let waiting = guard.get(&h).map(|q| !q.is_empty()).unwrap_or(false);
                            let now = std::time::Instant::now();
                            if waiting || now >= limit {
                                break guard.remove(&h).unwrap_or_default();
                            }
                            guard = input_wake().wait_timeout(guard, limit - now).unwrap().0;
                        }
                    }
                    None => Vec::new(),
                };
                json_response(serde_json::json!(events))
            }
            None => unauthorized(),
        },
        (Method::Post, "/agent/inventory") => match header_value(&request, "X-Api-Key").and_then(|k| db.check_agent_key(&k)) {
            Some(agent) => {
                let data = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
                match data.ok_or_else(|| "bad body".to_string()).and_then(|d| entity::store_inventory(db, &agent, &d, &now_iso())) {
                    Ok(()) => json_response(serde_json::json!({"ok": true})),
                    Err(e) => json_response(serde_json::json!({"error": e})).with_status_code(400),
                }
            }
            None => unauthorized(),
        },
        (Method::Get, "/api/entities") => handle_api(&url, admin_key, || entity::entities(db)),
        (Method::Get, "/api/host-state") => handle_api(&url, admin_key, || {
            let live = entity::live_isolated(db, &query_param(&url, "name").unwrap_or_default());
            Ok(serde_json::json!({"live": live.is_some(), "isolated": live.unwrap_or(false)}))
        }),
        (Method::Get, "/api/host") => handle_api(&url, admin_key, || entity::host_detail(db, &query_param(&url, "name").unwrap_or_default())),
        (Method::Get, "/api/ip") => handle_api(&url, admin_key, || entity::ip_detail(db, &query_param(&url, "ip").unwrap_or_default())),
        (Method::Get, "/api/storage") => handle_api(&url, admin_key, || storage::overview(db)),
        (Method::Post, "/api/storage") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                // lowering a limit deletes logs, so it needs the password
                let result = updates::check_password(body["password"].as_str().unwrap_or("")).and_then(|_| {
                    storage::set_policy(db, body["max_gb"].as_u64().unwrap_or(0), body["days"].as_i64().unwrap_or(0))
                });
                Ok(match result {
                    Ok(()) => {
                        accounts::record(db, &now_iso(), &who, "storage limits", &format!("{} GB, {} days", body["max_gb"], body["days"]));
                        storage::cleanup(db, &now_iso())?;
                        serde_json::json!({"ok": true})
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/api/rules") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                let password = body["password"].as_str().unwrap_or("");
                // trying a rule changes nothing; adding or removing one needs the password
                let result = match body["action"].as_str() {
                    Some("test") => custom::try_out(db, &body["rule"]),
                    Some("sigma") => sigma::convert(body["yaml"].as_str().unwrap_or("")),
                    Some("add") => updates::check_password(password)
                        .and_then(|_| custom::add(db, &body["rule"], &now_iso()))
                        .map(|_| serde_json::json!({"ok": true})),
                    Some("add-exception") => updates::check_password(password)
                        .and_then(|_| custom::add_exception(db, &body["rule"], &now_iso()))
                        .map(|_| serde_json::json!({"ok": true})),
                    Some("delete-exception") => updates::check_password(password)
                        .and_then(|_| custom::delete_exception(db, body["id"].as_str().unwrap_or("")))
                        .map(|_| serde_json::json!({"ok": true})),
                    Some("delete") => updates::check_password(password)
                        .and_then(|_| custom::delete(db, body["id"].as_str().unwrap_or("")))
                        .map(|_| serde_json::json!({"ok": true})),
                    _ => Err("Unknown change.".into()),
                };
                if result.is_ok() && !matches!(body["action"].as_str(), Some("test") | Some("sigma")) {
                    accounts::record(db, &now_iso(), &who, body["action"].as_str().unwrap_or(""),
                        body["rule"]["description"].as_str().or(body["id"].as_str()).unwrap_or(""));
                }
                Ok(result.unwrap_or_else(|e| serde_json::json!({"error": e})))
            })
        }
        (Method::Post, "/api/logout") => {
            auth::logout(db, &given);
            with_session(serde_json::json!({"ok": true}), "", 0)
        }
        (Method::Get, "/api/settings") => handle_api(&url, admin_key, || {
            Ok(serde_json::json!({"notify": notify::public(db), "users": auth::overview(db), "audit": accounts::history(db)?, "you": who}))
        }),
        (Method::Post, "/api/settings") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                let action = body["action"].as_str().unwrap_or("").to_string();
                let field = |name: &str| body[name].as_str().unwrap_or("");
                let done = || serde_json::json!({"ok": true});
                let result = updates::check_password(field("password")).and_then(|_| match action.as_str() {
                    "notify" => notify::save(db, &body["notify"]).map(|_| done()),
                    "test" => notify::send(db, "LogDrift test message: notifications are working.").map(|_| done()),
                    "set-user" => auth::set_password(db, field("name"), field("user_password")).map(|_| done()),
                    "delete-user" => accounts::delete_user(db, field("name")).map(|_| done()),
                    "totp-start" => auth::totp_start(db, field("name")),
                    "totp-confirm" => auth::totp_confirm(db, field("name"), field("code"), seconds_now()).map(|_| done()),
                    "add-fingerprint" => auth::add_passkey(db, field("name"), field("id"), field("key"), body["alg"].as_i64().unwrap_or(0)).map(|_| done()),
                    "remove-fingerprints" => {
                        auth::remove_passkeys(db, field("name"));
                        Ok(done())
                    }
                    _ => Err("Unknown change.".into()),
                });
                Ok(match result {
                    Ok(answer) => {
                        accounts::record(db, &now_iso(), &who, &action, field("name"));
                        answer
                    }
                    Err(e) => serde_json::json!({"error": e}),
                })
            })
        }
        (Method::Post, "/api/backup") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok()).unwrap_or_default();
            if !signed_in {
                unauthorized()
            } else if let Err(e) = updates::check_password(body["password"].as_str().unwrap_or("")) {
                json_response(serde_json::json!({"error": e}))
            } else {
                let path = "backup-download.db";
                let made = accounts::backup(db, path).ok().and_then(|_| fs::read(path).ok());
                let _ = fs::remove_file(path);
                match made {
                    Some(data) => {
                        accounts::record(db, &now_iso(), &who, "downloaded a backup", "");
                        Response::from_data(data)
                    }
                    None => json_response(serde_json::json!({"error": "The backup could not be made."})),
                }
            }
        }
        (Method::Post, "/api/nickname") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                let (Some(host), Some(nick)) = (body["host"].as_str(), body["nick"].as_str()) else {
                    return Ok(serde_json::json!({"error": "missing host or nick"}));
                };
                db.set_nickname(host, nick)?;
                accounts::record(db, &now_iso(), &who, "nickname", &format!("{} -> {}", host, nick));
                Ok(serde_json::json!({"ok": true}))
            })
        }
        (Method::Post, "/api/alert") => {
            let body = read_body(&mut request).and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
            handle_api(&url, admin_key, || {
                let body = body.unwrap_or_default();
                let Some(id) = body["id"].as_i64() else {
                    return Ok(serde_json::json!({"error": "missing id"}));
                };
                db.update_alert(id, body["status"].as_str(), body["verdict"].as_str(), body["note"].as_str(), &now_iso())?;
                let change = [body["status"].as_str(), body["verdict"].as_str(), body["note"].as_str()].into_iter().flatten().collect::<Vec<_>>().join(" / ");
                accounts::record(db, &now_iso(), &who, "incident", &format!("#{} {}", id, change));
                Ok(serde_json::json!({"ok": true}))
            })
        }
        (Method::Post, "/api/alerts/clear-silent") => handle_api(&url, admin_key, || {
            let closed = db.close_agent_silent(&now_iso())?;
            accounts::record(db, &now_iso(), &who, "incident", &format!("cleared {} agent-stopped-reporting ticket(s)", closed));
            Ok(serde_json::json!({"ok": true, "closed": closed}))
        }),
        (Method::Get, "/") => {
            if signed_in {
                html_response(DASHBOARD_HTML)
            } else {
                html_response(LOGIN_HTML)
            }
        }
        _ => Response::from_data(b"not found".to_vec()).with_status_code(404),
    };
    let _ = request_respond(request, response);
}

fn header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn unauthorized() -> Response<std::io::Cursor<Vec<u8>>> {
    json_response(serde_json::json!({"error": "unauthorized"})).with_status_code(401)
}

fn read_body(request: &mut tiny_http::Request) -> Option<String> {
    let mut body = String::new();
    request.as_reader().take(MAX_BODY_BYTES).read_to_string(&mut body).ok()?;
    Some(body)
}

fn handle_api<F>(url: &str, admin_key: &str, f: F) -> Response<std::io::Cursor<Vec<u8>>>
where
    F: FnOnce() -> SqlResult<serde_json::Value>,
{
    if query_param(url, "key").as_deref() != Some(admin_key) {
        return unauthorized();
    }
    match f() {
        Ok(v) => json_response(v),
        Err(e) => json_response(serde_json::json!({"error": e.to_string()})),
    }
}

/// Blanks out access keys that show up in logged command lines or scripts,
/// for example a dashboard address typed into a terminal.
/// How much of a Windows-generated PowerShell block is kept in the log.
const WRAPPER_KEEP: usize = 300;

/// PowerShell writes the code it generates for its own CIM and printer cmdlets into the script log:
/// thousands of near-identical, many-kilobyte blocks that bury real scripts. Detection still sees the
/// whole block; only what is stored is cut to its start plus a marker with its length and fingerprint.
fn shrink_generated_script(ev: &serde_json::Value) -> Option<String> {
    use sha2::Digest;
    if ev["type"] != "posh" {
        return None;
    }
    let script = ev["script"].as_str()?;
    if script.len() <= WRAPPER_KEEP * 2 || !script.contains("__cmdletization") {
        return None;
    }
    let digest = sha2::Sha256::digest(script.as_bytes());
    let print: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    let head: String = script.chars().take(WRAPPER_KEEP).collect();
    let mut shrunk = ev.clone();
    shrunk["script"] = serde_json::json!(format!(
        "{}  [... Windows-generated PowerShell wrapper, {} characters, sha256 {} ...]",
        head,
        script.chars().count(),
        print
    ));
    Some(shrunk.to_string())
}

fn redact(value: &mut serde_json::Value) {
    let Some(map) = value.as_object_mut() else { return };
    for v in map.values_mut() {
        let Some(text) = v.as_str() else { continue };
        if !text.contains("key=") {
            continue;
        }
        let mut parts = text.split("key=");
        let mut clean = parts.next().unwrap_or("").to_string();
        for part in parts {
            let secret = part.bytes().take_while(u8::is_ascii_hexdigit).count();
            clean.push_str("key=");
            if secret >= 32 {
                clean.push_str("<hidden>");
                clean.push_str(&part[secret..]);
            } else {
                clean.push_str(part);
            }
        }
        *v = serde_json::Value::String(clean);
    }
}

#[cfg(test)]
mod redact_tests {
    #[test]
    fn hides_long_keys_only() {
        let mut v = serde_json::json!({"cmdline": "curl https://x/?key=0123456789abcdef0123456789abcdef01&a=1 key=short", "n": 1});
        super::redact(&mut v);
        assert_eq!(v["cmdline"], "curl https://x/?key=<hidden>&a=1 key=short");
    }

    #[test]
    fn generated_powershell_wrappers_are_stored_cut_down_but_real_scripts_are_not() {
        let wrapper = format!("#requires -version 3.0 try {{ $__cmdletization_x = 1 }} {}", "a".repeat(900));
        let ev = serde_json::json!({"type": "posh", "host": "pc", "script": wrapper});
        let stored: serde_json::Value = serde_json::from_str(&super::shrink_generated_script(&ev).unwrap()).unwrap();
        let text = stored["script"].as_str().unwrap();
        assert!(text.len() < 500 && text.contains("sha256") && text.starts_with("#requires -version 3.0"));
        assert_eq!(stored["host"], "pc");
        let real = serde_json::json!({"type": "posh", "script": format!("Invoke-WebRequest http://x {}", "b".repeat(900))});
        assert!(super::shrink_generated_script(&real).is_none());
        let short = serde_json::json!({"type": "posh", "script": "$__cmdletization_a"});
        assert!(super::shrink_generated_script(&short).is_none());
        assert!(super::shrink_generated_script(&serde_json::json!({"type": "process", "script": wrapper})).is_none());
    }
}

fn seconds_now() -> i64 {
    rules::seconds(&now_iso()).unwrap_or(0)
}

fn handle_ingest(request: &mut tiny_http::Request, db: &Arc<Db>) -> Response<std::io::Cursor<Vec<u8>>> {
    let key = header_value(request, "X-Api-Key");

    let agent_name = match key.and_then(|k| db.check_agent_key(&k)) {
        Some(name) => name,
        None => return unauthorized(),
    };

    let Some(body) = read_body(request) else {
        return json_response(serde_json::json!({"error": "bad body"})).with_status_code(400);
    };

    let events: Vec<serde_json::Value> = match serde_json::from_str::<serde_json::Value>(&body) {
        Ok(serde_json::Value::Array(arr)) => arr,
        Ok(single) => vec![single],
        Err(_) => return json_response(serde_json::json!({"error": "invalid json"})),
    };

    let ts_now = now_iso();
    db.touch_agent(&agent_name, &ts_now);
    if let Some(v) = header_value(request, "X-Isolated") {
        entity::note_isolated(&agent_name, v == "1");
    }

    let mut rule_set = RULES.get().cloned().unwrap_or_default();
    rule_set.extend(custom::load(db));
    let exceptions = custom::exceptions(db);
    let mut stored = 0;
    let mut alerts_raised = 0;

    let mut events = events;
    events.iter_mut().for_each(redact);
    // whatever an agent claims, its data is filed under the computer its key belongs to
    let mut known: Option<(String, String)> = None;
    for ev in events.iter_mut() {
        let Some(claimed) = ev.get("host").and_then(|v| v.as_str()).map(str::to_string) else { continue };
        let host = match &known {
            Some((before, host)) if *before == claimed => host.clone(),
            _ => {
                let host = identity::host_for(db, &agent_name, &claimed, &ts_now);
                known = Some((claimed, host.clone()));
                host
            }
        };
        ev["host"] = serde_json::json!(host);
    }
    for ev in &events {
        let etype = ev.get("type").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        let host = ev.get("host").and_then(|v| v.as_str()).unwrap_or(&agent_name).to_string();
        let ts = ev.get("ts").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| ts_now.clone());
        if etype == "logon" && ev["outcome"] == "success" && ev["logon_type"] == "5" {
            continue;
        }
        let at = rules::seconds(&ts).unwrap_or_else(|| rules::seconds(&ts_now).unwrap_or(0));
        // excepted events still count towards sequences, so a success after
        // many excepted failures is still reported
        let hits = TRACKER.get_or_init(Default::default).process(&rule_set, &host, &etype, ev, at);
        // generated wrapper code is stored cut down, unless a rule matched it: then it is kept whole
        let data_str = if hits.is_empty() { shrink_generated_script(ev).unwrap_or_else(|| ev.to_string()) } else { ev.to_string() };

        match db.insert_event(&ts, &host, &etype, &data_str) {
            Ok(event_id) => {
                stored += 1;
                let rate = RATE.get_or_init(Default::default);
                if exceptions.iter().any(|x| x.covers(&host, &etype, ev) && rate.within(x, at)) {
                    continue;
                }
                for hit in hits {
                    let subject = if !hit.group.is_empty() {
                        format!(": {}", hit.group)
                    } else if etype == "process" {
                        // a ticket per program, so unrelated activity is not merged
                        let image = ev["image"].as_str().unwrap_or("");
                        format!(": {}", image.rsplit('\\').next().unwrap_or(""))
                    } else {
                        String::new()
                    };
                    let msg = format!("{}{} ({})", hit.rule.description, subject, host);
                    if matches!(db.raise_alert(&ts_now, &hit.rule.id, &hit.rule.severity, &host, &msg, event_id), Ok(true)) {
                        alerts_raised += 1;
                        notify::incident(db, &hit.rule.severity, &msg);
                    }
                }
            }
            Err(e) => eprintln!("failed to store event: {}", e),
        }
    }

    let mut answer = serde_json::json!({"stored": stored, "alerts": alerts_raised});
    if events.is_empty() && problems::wanted(db, &agent_name, seconds_now()) {
        answer["collect"] = serde_json::json!("problems");
    }
    if events.is_empty() {
        let waiting = commands::collect(db, &agent_name, &now_iso());
        if !waiting.is_empty() {
            answer["commands"] = serde_json::json!(waiting);
        }
        let host = db.list_agents().ok().and_then(|agents| agents.into_iter().find(|a| a["name"] == agent_name).and_then(|a| a["host"].as_str().map(str::to_string)));
        if let Some(host) = host {
            if stop_watch_set().lock().unwrap().remove(&host) {
                answer["stop_watch"] = serde_json::json!(true);
            }
            answer["stop_seq"] = serde_json::json!(STOP_SEQ.lock().unwrap().get(&host).copied().unwrap_or(0));
        }
    }
    json_response(answer)
}

fn request_respond(
    request: tiny_http::Request,
    response: Response<std::io::Cursor<Vec<u8>>>,
) -> std::io::Result<()> {
    request.respond(response)
}

const DASHBOARD_HTML: &str = include_str!("../dashboard.html");
const LOGIN_HTML: &str = include_str!("../login.html");
