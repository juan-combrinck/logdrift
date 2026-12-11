mod actions;
mod command;
mod config;
mod fim;
mod inventory;
mod h264;
mod live;
mod protect;
mod migrate;
mod sender;
mod update;
mod wevt;

use config::Config;
use sender::Sender;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const BOOKMARKS_PATH: &str = "bookmarks.json";
const DRYRUN_BOOKMARKS_PATH: &str = "bookmarks.dryrun.json";
const QUEUE_PATH: &str = "queue.jsonl";
const LOG_PATH: &str = "agent.log";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024; // 2 MB, then it's truncated

/// A delivered envelope that starts a watch or control session. Only used to decide WHEN to start it: whether it is
/// genuine is decided by the signature check inside actions::handle.
fn is_session_command(envelope: &serde_json::Value) -> bool {
    matches!(envelope["command"].as_str().and_then(|c| c.split(char::from(10)).nth(2)), Some("watch") | Some("control"))
}

/// Did the dashboard press Stop since the last heartbeat? `seen` is the last stop count we noticed. The first count after
/// start-up is only remembered; a different count (or the older one-shot flag) means stop.
fn stop_requested(seen: &mut Option<u64>, answer: &serde_json::Value) -> bool {
    let counted = match answer["stop_seq"].as_u64() {
        Some(n) => match seen.replace(n) {
            Some(before) => before != n,
            None => false,
        },
        None => false,
    };
    counted || answer["stop_watch"] == true
}

fn log_line(msg: &str) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[{}] {}\n", ts, msg);
    print!("{}", line);
    if let Ok(meta) = fs::metadata(LOG_PATH) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::write(LOG_PATH, "");
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(LOG_PATH) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn load_bookmarks(path: &str) -> HashMap<String, u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_bookmarks(path: &str, marks: &HashMap<String, u64>) {
    if let Ok(s) = serde_json::to_string(marks) {
        let _ = fs::write(path, s);
    }
}

fn is_this_program(path: &str) -> bool {
    std::env::current_exe().map(|me| me.to_string_lossy().eq_ignore_ascii_case(path)).unwrap_or(false)
}

/// Turns a raw Windows event into the plain JSON shape the collector
/// understands. Returns None for event types we don't map (nothing is
/// sent for those).
fn to_collector_event(host: &str, raw: &wevt::RawEvent) -> Option<serde_json::Value> {
    let get = |k: &str| raw.data.get(k).cloned().unwrap_or_default();
    match raw.event_id {
        4624 => Some(serde_json::json!({
            "type": "logon", "host": host, "ts": raw.time_created,
            "outcome": "success",
            "user": get("TargetUserName"), "domain": get("TargetDomainName"),
            "logon_type": get("LogonType"), "src_ip": get("IpAddress"), "src_host": get("WorkstationName"),
        })),
        4625 => Some(serde_json::json!({
            "type": "logon", "host": host, "ts": raw.time_created,
            "outcome": "failure",
            "user": get("TargetUserName"), "domain": get("TargetDomainName"),
            "logon_type": get("LogonType"), "src_ip": get("IpAddress"), "src_host": get("WorkstationName"),
            "status": get("Status"), "sub_status": get("SubStatus"),
        })),
        4688 => {
            let image = get("NewProcessName");
            // the agent's own helper programs would otherwise flood the server
            if image.is_empty() || is_this_program(&get("ParentProcessName")) {
                return None;
            }
            // the one-minute guard task starting (this exact program, started with --guard), and the console
            // windows its schtasks/icacls/tasklist calls open: about six events a minute on every PC, no value
            let (parent, cmdline) = (get("ParentProcessName").to_lowercase(), get("CommandLine"));
            if is_this_program(&image) && cmdline.trim_end().ends_with("--guard") {
                return None;
            }
            let from_windows_dir = |p: &str, name: &str| p.ends_with(&format!("\\windows\\system32\\{}", name)) || p.ends_with(&format!("\\windows\\syswow64\\{}", name));
            if (image.to_lowercase().ends_with("\\system32\\conhost.exe") || image.to_lowercase().ends_with("\\syswow64\\conhost.exe"))
                && cmdline.contains("-ForceV1")
                && ["schtasks.exe", "icacls.exe", "tasklist.exe", "taskkill.exe"].iter().any(|t| from_windows_dir(&parent, t))
            {
                return None;
            }
            Some(serde_json::json!({
                "type": "process", "host": host, "ts": raw.time_created,
                "image": image, "cmdline": get("CommandLine"),
                "parent": get("ParentProcessName"), "user": get("SubjectUserName"),
                "pid": get("NewProcessId"), "ppid": get("ProcessId"),
            }))
        }
        4104 => {
            let mut script = get("ScriptBlockText");
            if inventory::is_own_script(&script) {
                return None;
            }
            if script.len() > 4000 {
                let mut cut = 4000;
                while !script.is_char_boundary(cut) {
                    cut -= 1;
                }
                script.truncate(cut);
            }
            Some(serde_json::json!({
                "type": "posh", "host": host, "ts": raw.time_created,
                "script": script, "path": get("Path"),
            }))
        }
        4720 => Some(serde_json::json!({
            "type": "new_user", "host": host, "ts": raw.time_created,
            "user": get("TargetUserName"), "by": get("SubjectUserName"),
        })),
        4732 => Some(serde_json::json!({
            "type": "group_change", "host": host, "ts": raw.time_created,
            "user": get("MemberName"), "group": get("TargetUserName"), "by": get("SubjectUserName"),
        })),
        4698 => Some(serde_json::json!({
            "type": "scheduled_task", "host": host, "ts": raw.time_created,
            "task_name": get("TaskName"), "by": get("SubjectUserName"),
        })),
        7045 => Some(serde_json::json!({
            "type": "service_install", "host": host, "ts": raw.time_created,
            "service_name": get("ServiceName"), "image": get("ImagePath"), "start_type": get("StartType"),
        })),
        4740 => Some(serde_json::json!({
            "type": "account_lockout", "host": host, "ts": raw.time_created,
            "user": get("TargetUserName"), "caller": get("TargetDomainName"),
        })),
        22 => Some(serde_json::json!({
            "type": "dns", "host": host, "ts": raw.time_created,
            "query": get("QueryName"), "image": get("Image"), "result": get("QueryResults"),
        })),
        1102 => Some(serde_json::json!({
            "type": "log_cleared", "host": host, "ts": raw.time_created,
        })),
        _ => None,
    }
}

fn run_tick(_cfg: &Config, host: &str, marks: &mut HashMap<String, u64>, sink: &mut Vec<serde_json::Value>) {
    for ch in wevt::CHANNELS {
        let since = *marks.get(ch.name).unwrap_or(&0);
        if since == 0 {
            // First time seeing this channel: start from "now" so we don't
            // flood the collector by replaying the PC's whole history.
            match wevt::latest_record_id(ch.name) {
                Ok(id) => {
                    marks.insert(ch.name.to_string(), id);
                    log_line(&format!("{}: starting from record {}", ch.name, id));
                }
                Err(_) if ch.name == wevt::SYSMON => {}
                Err(e) => log_line(&format!("{}: not readable yet ({}), will retry", ch.name, e)),
            }
            continue;
        }
        match wevt::query_new(ch.name, ch.event_ids, since, 200) {
            Ok(events) => {
                if events.is_empty() {
                    continue;
                }
                let mut max_id = since;
                for raw in &events {
                    max_id = max_id.max(raw.record_id);
                    if let Some(ev) = to_collector_event(host, raw) {
                        sink.push(ev);
                    }
                }
                marks.insert(ch.name.to_string(), max_id);
            }
            Err(e) => log_line(&format!("{}: query failed ({})", ch.name, e)),
        }
    }
}

/// Returns the pinned-cert path to use for this config, or None for a plain
/// http:// collector_url (local testing without TLS set up).
fn ca_path_for(cfg: &Config) -> Option<&str> {
    if cfg.collector_url.starts_with("https://") {
        Some(cfg.ca_cert_path.as_str())
    } else {
        None
    }
}

fn selftest(cfg: &Config) -> bool {
    println!("LogDrift agent self-test - reads nothing permanently, sends nothing.\n");
    let mut ok = true;

    for ch in wevt::CHANNELS {
        match wevt::latest_record_id(ch.name) {
            Ok(id) => println!("[OK]   can read '{}' (currently at record {})", ch.name, id),
            Err(e) => {
                println!("[WARN] can't read '{}': {}", ch.name, e);
                if ch.name == "Security" {
                    println!("       This usually means the account running the agent isn't in the");
                    println!("       'Event Log Readers' group. Logon and process events need this.");
                    ok = false;
                } else {
                    println!("       This channel may just be disabled; it's optional.");
                }
            }
        }
    }

    match Sender::new(&cfg.collector_url, &cfg.api_key, "selftest-queue.tmp", 1, ca_path_for(cfg)) {
        Ok(sender) => match sender.health_check() {
            Ok(_) => println!("[OK]   collector reachable at {}", cfg.collector_url),
            Err(e) => {
                println!("[FAIL] could not reach collector at {}: {}", cfg.collector_url, e);
                ok = false;
            }
        },
        Err(e) => {
            println!("[FAIL] TLS setup failed: {}", e);
            ok = false;
        }
    }
    let _ = fs::remove_file("selftest-queue.tmp");

    println!();
    if ok {
        println!("Result: PASS - safe to try --dry-run next.");
    } else {
        println!("Result: problems found above - fix those before running for real.");
    }
    ok
}

fn dry_run(cfg: &Config, host: &str, seconds: u64) {
    println!("LogDrift agent dry run for {} seconds.", seconds);
    println!("This reads real events but sends NOTHING and changes no permanent state.\n");
    let mut marks = load_bookmarks(DRYRUN_BOOKMARKS_PATH);
    let start = std::time::Instant::now();
    let mut total = 0;
    while start.elapsed().as_secs() < seconds {
        let mut batch = Vec::new();
        run_tick(cfg, host, &mut marks, &mut batch);
        for ev in &batch {
            println!("WOULD SEND: {}", ev);
        }
        total += batch.len();
        std::thread::sleep(Duration::from_secs(cfg.poll_interval_secs.min(5)));
    }
    save_bookmarks(DRYRUN_BOOKMARKS_PATH, &marks);
    println!("\nDry run finished. {} event(s) would have been sent. Nothing was.", total);
}

/// Asks the server for new settings or a new version. Returns true when a new
/// program was installed and this one should exit.
fn check_for_updates(sender: &Sender, settings: &mut update::Settings, state: &mut String) -> bool {
    let answer = match sender.check_update(update::VERSION, state) {
        Ok(a) => a,
        Err(_) => return false,
    };
    if let Ok(new) = serde_json::from_value::<update::Settings>(answer["settings"].clone()) {
        if !answer["settings"].is_null() {
            settings.accept(new, &log_line);
        }
    }
    let (Some(version), Some(signature)) = (answer["release"]["version"].as_str(), answer["release"]["signature"].as_str()) else {
        return false;
    };
    if !update::is_newer(version, update::VERSION) {
        return false;
    }
    log_line(&format!("update {} offered", version));
    match sender.download_update().and_then(|program| update::install(version, &program, signature)) {
        Ok(()) => {
            log_line(&format!("updated to {}, restarting the agent", version));
            true
        }
        Err(e) => {
            log_line(&format!("update to {} failed: {}", version, e));
            *state = format!("failed {}: {}", version, e).chars().filter(|c| c.is_ascii() && !c.is_control()).take(120).collect();
            let _ = sender.check_update(update::VERSION, state);
            false
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // the live screen session's helper: started by the agent itself inside the signed-in user's desktop
    if let Some(code) = live::helper_entry(&args) {
        std::process::exit(code);
    }
    // the sanctioned removal (needs the removal key file): runs from the install stick, not from the install folder
    if let Some(code) = protect::remove_entry(&args) {
        std::process::exit(code);
    }
    // debug builds only (never in the release agent): drive one live session against a test collector
    #[cfg(debug_assertions)]
    if args.get(1).map(|s| s.as_str()) == Some("--live-selftest") {
        // --live-selftest <collector /ingest url> <agent key> <watch|control> <seconds> <log file>
        let sender = Sender::new(&args[2], &args[3], "selftest-queue.tmp", 1, None).expect("sender");
        let cancel = Arc::new(AtomicBool::new(false));
        let log_path = args[6].clone();
        let log = move |m: &str| {
            let _ = OpenOptions::new().create(true).append(true).open(&log_path).and_then(|mut f| writeln!(f, "{}", m));
        };
        let r = live::drive(&args[4], args[5].parse().unwrap_or(10), &sender, &log, &cancel);
        log(&format!("drive result: {:?}", r));
        std::process::exit(0);
    }
    // Started by Task Scheduler or an installer, always work beside the program.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        if dir.join("agent.toml").exists() {
            let _ = std::env::set_current_dir(dir);
        }
    }
    if args.get(1).map(|s| s.as_str()) == Some("--version") {
        println!("{}", update::VERSION);
        return;
    }
    let config_path = "agent.toml";

    if args.get(1).map(|s| s.as_str()) == Some("--init-config") {
        if fs::metadata(config_path).is_ok() {
            println!("{} already exists - not overwriting it.", config_path);
        } else {
            fs::write(config_path, config::EXAMPLE_TOML).expect("could not write agent.toml");
            println!("Wrote {}. Edit it with your collector URL and agent key, then run:", config_path);
            println!("  logdriftagent --selftest");
        }
        return;
    }

    let cfg = match Config::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Config error: {}", e);
            eprintln!("Run `logdriftagent --init-config` to create a starter agent.toml.");
            std::process::exit(1);
        }
    };
    let host = cfg.host_name();

    match args.get(1).map(|s| s.as_str()) {
        // run by the old version before it trusts a new one with its job
        Some("--selfcheck") => {
            let ok = Sender::new(&cfg.collector_url, &cfg.api_key, "selfcheck-queue.tmp", 1, ca_path_for(&cfg))
                .and_then(|s| s.check_update(update::VERSION, "ok"))
                .is_ok();
            std::process::exit(if ok { 0 } else { 1 });
        }
        // run every minute by the guard task: puts back what was removed and reports it
        Some("--guard") => {
            match Sender::new(&cfg.collector_url, &cfg.api_key, "guard-queue.jsonl", 1024, ca_path_for(&cfg)) {
                Ok(s) => {
                    protect::check(&host, &s, &log_line);
                    protect::watchdog(&host, &s, &log_line);
                }
                Err(e) => log_line(&format!("guard: TLS setup failed: {}", e)),
            }
            return;
        }
        Some("--selftest") => {
            let ok = selftest(&cfg);
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("--dry-run") => {
            let secs = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
            dry_run(&cfg, &host, secs);
            return;
        }
        _ => {}
    }

    log_line(&format!("LogDrift agent starting on {} -> {}", host, cfg.collector_url));
    let mut marks = load_bookmarks(BOOKMARKS_PATH);
    let sender = match Sender::new(&cfg.collector_url, &cfg.api_key, QUEUE_PATH, cfg.max_queue_kb, ca_path_for(&cfg)) {
        Ok(s) => s,
        Err(e) => {
            log_line(&format!("FATAL: TLS setup failed: {}", e));
            std::process::exit(1);
        }
    };

    let mut tick: u64 = 0;
    let mut settings = update::Settings::load();
    let mut update_state = String::from("ok");
    // agents installed under the old name move to the new one, once
    match migrate::run_if_needed() {
        Ok(true) => {
            log_line("now running as LogDriftAgent; this copy is finished");
            return;
        }
        Ok(false) => {}
        Err(e) => {
            log_line(&format!("rename to LogDriftAgent failed, carrying on as before: {}", e));
            update_state = format!("failed rename: {}", e).chars().filter(|c| c.is_ascii() && !c.is_control()).take(120).collect();
        }
    }
    let mut last_check: Option<std::time::Instant> = None;
    let mut last_guard: Option<std::time::Instant> = None;
    let mut last_isolated: Option<std::time::Instant> = None;
    let mut stop_seen: Option<u64> = None;
    let mut next_inventory = std::time::Instant::now();
    let mut queued: Vec<serde_json::Value> = Vec::new();
    // (is it a watch/control session, its thread). Ordinary commands run at once even during a session: a 30-minute
    // control session used to hold up everything behind it (an un-isolate, say) until it expired.
    let mut running: Vec<(bool, std::thread::JoinHandle<serde_json::Value>)> = Vec::new();
    let cancel_watch = Arc::new(AtomicBool::new(false));
    let mut report: Option<std::thread::JoinHandle<Result<serde_json::Value, String>>> = None;
    loop {
        // proof for the guard that this loop is still turning (it restarts an agent that stands still)
        protect::touch_alive();
        // a snapshot of the PC at start-up and every 15 minutes
        if std::time::Instant::now() >= next_inventory {
            migrate::clean_up_old();
            let sent = inventory::collect(&host).and_then(|data| sender.send_inventory(&data));
            if let Err(e) = &sent {
                log_line(&format!("inventory not sent: {}", e));
            }
            let wait = if sent.is_ok() { 900 } else { 120 };
            next_inventory = std::time::Instant::now() + Duration::from_secs(wait);
        }
        // ask for changes at start-up and then every two minutes
        if last_check.map(|t| t.elapsed() >= Duration::from_secs(120)).unwrap_or(true) {
            last_check = Some(std::time::Instant::now());
            if check_for_updates(&sender, &mut settings, &mut update_state) {
                return;
            }
        }
        // the agent keeps the guard task alive too, and the folder locked
        if last_guard.map(|t| t.elapsed() >= Duration::from_secs(60)).unwrap_or(true) {
            last_guard = Some(std::time::Instant::now());
            // in the background: on a slow PC (Windows Update servicing, say) the Windows tools it calls can take
            // a minute or more, and the heartbeats must not stop meanwhile. One check at a time.
            static CHECKING: AtomicBool = AtomicBool::new(false);
            if !CHECKING.swap(true, Ordering::SeqCst) {
                let (name, s) = (host.clone(), sender.clone());
                std::thread::spawn(move || {
                    protect::check(&name, &s, &log_line);
                    CHECKING.store(false, Ordering::SeqCst);
                });
            }
        }
        // is this PC isolated right now? Looked at in the background every 10 s and sent with every heartbeat
        static LOOKING: AtomicBool = AtomicBool::new(false);
        if last_isolated.map(|t| t.elapsed() >= Duration::from_secs(10)).unwrap_or(true) && !LOOKING.swap(true, Ordering::SeqCst) {
            last_isolated = Some(std::time::Instant::now());
            std::thread::spawn(|| {
                protect::refresh_isolated();
                LOOKING.store(false, Ordering::SeqCst);
            });
        }
        // Every round, tell the collector this PC is still alive: it reports a PC
        // as gone about a minute after these stop.
        let answer = sender.heartbeat();
        let wanted = answer["collect"] == "problems";
        // "Stop" from the dashboard. The collector counts presses, and every heartbeat carries the count, so one lost
        // reply cannot lose a stop. A new count ends the running session AND drops any session still waiting in our own
        // queue (an approved request that had not started yet must not start after the person pressed Stop).
        // The first count seen after start-up is only remembered, never acted on.
        if stop_requested(&mut stop_seen, &answer) {
            log_line("stop pressed on the dashboard: ending live sessions");
            cancel_watch.store(true, Ordering::SeqCst);
            queued.retain(|e| !is_session_command(e));
        }
        // signed commands: checked and carried out one at a time, in the
        // background so the heartbeats carry on
        for envelope in answer["commands"].as_array().into_iter().flatten().take(5) {
            queued.push(envelope.clone());
        }
        let mut i = 0;
        while i < running.len() {
            if !running[i].1.is_finished() {
                i += 1;
                continue;
            }
            if let Ok(result) = running.remove(i).1.join() {
                if let Err(e) = sender.send_command_result(&result) {
                    log_line(&format!("command result not sent: {}", e));
                }
                // a command may have changed the PC (isolate, a service, a user ...): let the dashboard's
                // picture of it catch up in seconds instead of up to 15 minutes
                next_inventory = std::time::Instant::now() + Duration::from_secs(4);
            }
        }
        // start what can start: an ordinary command at once (four at a time), a session only when none is running.
        // Only the signature check inside actions::handle decides whether a command is genuine; the action word read
        // here just decides when to start it.
        let mut waiting = Vec::new();
        for envelope in queued.drain(..) {
            let is_session = is_session_command(&envelope);
            let sessions = running.iter().filter(|r| r.0).count();
            if (is_session && sessions > 0) || (!is_session && running.len() - sessions >= 4) {
                waiting.push(envelope);
                continue;
            }
            let name = host.clone();
            let sender_clone = sender.clone();
            if is_session {
                cancel_watch.store(false, Ordering::SeqCst);
            }
            let cancel_clone = Arc::clone(&cancel_watch);
            running.push((is_session, std::thread::spawn(move || actions::handle(&envelope, &name, &log_line, &sender_clone, &cancel_clone))));
        }
        queued = waiting;
        // read in the background so the heartbeats carry on meanwhile
        if wanted && report.is_none() {
            log_line("problem report requested from the dashboard");
            let name = host.clone();
            report = Some(std::thread::spawn(move || inventory::problems(&name)));
        }
        if report.as_ref().map(|r| r.is_finished()).unwrap_or(false) {
            let done = report.take().map(|r| r.join().unwrap_or_else(|_| Err("report crashed".into())));
            if let Some(Err(e)) = done.map(|d| d.and_then(|data| sender.send_problems(&data))) {
                log_line(&format!("problem report not sent: {}", e));
            }
        }
        tick = tick.wrapping_add(1);
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut batch = Vec::new();
            run_tick(&cfg, &host, &mut marks, &mut batch);
            // start-up folders and the hosts file, about every five minutes
            if tick % 30 == 1 {
                batch.extend(fim::check(&host));
            }
            batch.retain(|ev| !settings.disabled.iter().any(|d| ev["type"] == d.as_str()));
            if !batch.is_empty() {
                log_line(&format!("sending {} event(s)", batch.len()));
            }
            sender.send_or_queue(&batch, &log_line);
            save_bookmarks(BOOKMARKS_PATH, &marks);
        }));
        if let Err(_) = result {
            log_line("a tick crashed unexpectedly and was caught - continuing");
        }
        // answer quickly while someone is working in the terminal
        let wait = if !running.is_empty() || !queued.is_empty() { 1 } else { settings.interval.unwrap_or(cfg.poll_interval_secs).clamp(5, 300) };
        std::thread::sleep(Duration::from_secs(wait));
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_lost_reply_cannot_lose_a_stop() {
        let mut seen = None;
        // first answer after start-up: remembered, not acted on (a restart must not end a fresh session)
        assert!(!stop_requested(&mut seen, &json!({"stop_seq": 3})));
        assert!(!stop_requested(&mut seen, &json!({"stop_seq": 3})));
        // Stop pressed: the count moves, and the agent acts once
        assert!(stop_requested(&mut seen, &json!({"stop_seq": 4})));
        assert!(!stop_requested(&mut seen, &json!({"stop_seq": 4})));
        // the reply that carried it was lost: the next heartbeat still shows 5 (two presses) and is noticed
        assert!(stop_requested(&mut seen, &json!({"stop_seq": 6})));
        // an old collector sends the one-shot flag instead
        assert!(stop_requested(&mut seen, &json!({"stop_watch": true})));
        // a failed heartbeat (empty answer) changes nothing
        assert!(!stop_requested(&mut seen, &json!({})));
        assert!(!stop_requested(&mut seen, &json!({"stop_seq": 6})));
    }
}
