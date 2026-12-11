//! Keeps the agent in place and tells the dashboard when someone interferes with it.
//!
//! What this does, honestly: it makes casual removal fail and unauthorised removal noisy. It cannot
//! make the agent impossible to remove for a determined administrator (nothing short of a signed
//! kernel driver can), so the weight is on detection.
//!  * the install folder belongs to SYSTEM; administrators get read-and-run only, so they cannot
//!    delete or change the program without first taking ownership (as with System32)
//!  * two scheduled tasks, the agent and a one-minute guard, each put the other back if it is deleted
//!    or disabled
//!  * every such repair, and any change to the folder's permissions, is reported as an `agent_tamper`
//!    event, which raises a high alert on the dashboard
//!  * the one sanctioned way to take the agent off a PC is `--remove <key file>`, with the removal key
//!    that lives on the install stick; it announces itself to the dashboard first, then unlocks and removes

use crate::sender::Sender;
use ed25519_dalek::SigningKey;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Public half of the removal key. The private half lives only on the install stick.
const REMOVAL_PUB: &str = include_str!("../../signer/keys/uninstall.pub");
const LOCK_FILE: &str = "lock.sddl";
const LOCK_VERSION: &str = "v2:";

const SYSTEM_SID: &str = "*S-1-5-18";
const ADMINS_SID: &str = "*S-1-5-32-544";

/// A Windows tool that never answers must not freeze the agent (it did once, on a real PC):
/// after this long it is killed and counts as failed.
const TOOL_TIMEOUT_SECS: u64 = 45;
/// The agent writes `alive.txt` every round; if it is older than this the guard restarts the agent.
const STALL_SECS: u64 = 300;
const ALIVE_FILE: &str = "alive.txt";

fn run(program: &str, args: &[&str]) -> (bool, String) {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = match Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (false, format!("{} {}", TIMED_OUT, e)),
    };
    // read both pipes while waiting, or a chatty tool would block on a full pipe
    let reader = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut bytes);
            }
            String::from_utf8_lossy(&bytes).to_string()
        })
    };
    let out_thread = reader(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let err_thread = reader(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed().as_secs() >= TOOL_TIMEOUT_SECS => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(40)),
            Err(_) => break None,
        }
    };
    match status {
        Some(s) => {
            let mut text = out_thread.join().unwrap_or_default();
            text.push_str(&err_thread.join().unwrap_or_default());
            (s.success(), text)
        }
        None => (false, format!("{} {} did not finish in {} s and was stopped", TIMED_OUT, program, TOOL_TIMEOUT_SECS)),
    }
}

/// Marks the text of a call that never finished (or never started). A slow PC (Windows Update servicing, a full
/// disk) can make `schtasks` take over a minute; that is "we do not know", never "the task is missing".
const TIMED_OUT: &str = "LOGDRIFT-NO-ANSWER";

fn no_answer(text: &str) -> bool {
    text.starts_with(TIMED_OUT)
}

/// Is the PC cut off by the isolate command right now? 0 = not known yet, 1 = no, 2 = yes. Read by every heartbeat so the
/// dashboard shows the true state within seconds (the full inventory is a heavy scan and only runs every 15 minutes).
pub static ISOLATED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// One cheap look at the firewall policy (a few milliseconds, with the usual timeout). A call that gets no answer
/// changes nothing.
pub fn refresh_isolated() {
    let (ok, out) = run("netsh.exe", &["advfirewall", "show", "allprofiles", "firewallpolicy"]);
    if !ok || no_answer(&out) {
        return;
    }
    if let Some(blocked) = policy_blocks_outbound(&out) {
        ISOLATED.store(if blocked { 2 } else { 1 }, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Reads `netsh advfirewall show allprofiles firewallpolicy`: Some(true) if any profile blocks outbound traffic.
fn policy_blocks_outbound(text: &str) -> Option<bool> {
    let text = text.to_ascii_lowercase();
    text.contains("outbound").then(|| text.contains("blockoutbound"))
}

/// Called by the agent every round: proof that its main loop is still turning.
pub fn touch_alive() {
    let _ = fs::write(ALIVE_FILE, crate::fim::now());
}

/// Run by the guard each minute. An agent whose main loop has stood still for STALL_SECS (the process
/// is there but does nothing, so Task Scheduler is satisfied) is killed and started again.
pub fn watchdog(host: &str, sender: &Sender, log: &dyn Fn(&str)) {
    let Some(dir) = install_dir() else { return };
    let age = fs::metadata(dir.join(ALIVE_FILE)).ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok());
    let Some(age) = age else { return }; // no file: an older agent, or one not started yet
    if age.as_secs() < STALL_SECS {
        return;
    }
    let pids = agent_pids(std::process::id(), &dir);
    if pids.is_empty() {
        return; // not running at all: the task starts it
    }
    for pid in &pids {
        let _ = run("taskkill.exe", &["/F", "/PID", &pid.to_string()]);
    }
    let _ = fs::remove_file(dir.join(ALIVE_FILE)); // so the new agent is not judged by the old file
    let (agent, _) = task_names();
    let (started, _) = run("schtasks.exe", &["/Run", "/TN", &agent]);
    log(&format!("agent stood still for {} s; stopped it and started it again: {}", age.as_secs(), started));
    let ev = serde_json::json!({"type": "agent_hung", "host": host, "ts": crate::fim::now(),
        "what": format!("the agent had stopped responding for {} minutes and was restarted by the guard", age.as_secs() / 60)});
    sender.send_or_queue(&[ev], log);
}

/// (agent task, guard task). A debug build running under any other file name gets its own task names,
/// so a test copy can never touch the real tasks. A release build always uses the real names.
fn task_names() -> (String, String) {
    #[allow(unused_mut)]
    let mut suffix = String::new();
    #[cfg(debug_assertions)]
    if let Some(stem) = std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_string())) {
        if !stem.eq_ignore_ascii_case("logdriftagent") && !stem.eq_ignore_ascii_case("legacyagent") {
            suffix = format!("_{}", stem);
        }
    }
    (format!("LogDriftAgent{}", suffix), format!("LogDriftGuard{}", suffix))
}

/// A debug build running under another file name is a test copy (its tasks carry a suffix). Release builds are never test copies.
fn is_test_copy() -> bool {
    cfg!(debug_assertions) && task_names().0 != "LogDriftAgent"
}

/// Every scheduled task that belongs to the agent, whatever its exact name. A test copy only ever sees its own two,
/// so removing a test install can never take the real agent off the PC it is tested on.
fn agent_tasks() -> Vec<String> {
    let (_, out) = run("schtasks.exe", &["/Query", "/FO", "CSV", "/NH"]);
    let (own_agent, own_guard) = task_names();
    out.lines()
        .filter_map(|l| l.split("\",\"").next().map(|c| c.trim_matches('"').trim_start_matches('\\').to_string()))
        .filter(|n| n.starts_with("LogDriftAgent") || n.starts_with("LogDriftGuard") || n.starts_with("legacyagent"))
        .filter(|n| !is_test_copy() || *n == own_agent || *n == own_guard)
        .collect()
}

fn install_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

// ---- the folder -------------------------------------------------------------

/// The folder's permissions as one string, or None if they cannot be read.
fn dacl_text(dir: &Path) -> Option<String> {
    let wide: Vec<u16> = dir.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        ) != 0
        {
            return None;
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, std::ptr::null_mut());
        let result = if ok != 0 && !text.is_null() {
            let mut len = 0;
            while *text.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text as *mut _);
            Some(s)
        } else {
            None
        };
        LocalFree(descriptor as *mut _);
        result
    }
}

/// SYSTEM owns the folder and may do anything; administrators may only read and run.
fn lock_folder(dir: &Path) -> bool {
    let d = dir.to_string_lossy().to_string();
    let _ = run("icacls.exe", &[&d, "/setowner", SYSTEM_SID, "/T", "/C"]);
    let grant_system = format!("{}:(OI)(CI)F", SYSTEM_SID);
    let grant_admins = format!("{}:(OI)(CI)RX", ADMINS_SID);
    // a folder that already existed may carry its own entries (a user who installed it, say): /grant:r only
    // replaces the entries for the SIDs it names, so wipe the folder's list first (this one, without /T)
    let _ = run("icacls.exe", &[&d, "/reset"]);
    // the folder itself first, without /T (with it every file would be left with no permissions at all) ...
    let (ok, _) = run("icacls.exe", &[&d, "/inheritance:r", "/grant:r", &grant_system, &grant_admins]);
    // ... then everything inside takes the folder's permissions
    let (ok2, _) = run("icacls.exe", &[&format!("{}\\*", d), "/reset", "/T", "/C"]);
    ok && ok2
}

/// Puts the folder right if it is not as it was left. Returns what was wrong, if anything.
fn check_lock(dir: &Path, log: &dyn Fn(&str)) -> Option<String> {
    let saved_path = dir.join(LOCK_FILE);
    // the saved text starts with the lock's version; a lock made by an older agent (0.12.0 left any
    // pre-existing user entry in place) is simply made again, quietly, as the new kind
    let saved = fs::read_to_string(&saved_path).ok().and_then(|t| t.strip_prefix(LOCK_VERSION).map(str::to_string));
    let now = dacl_text(dir);
    match (saved, now) {
        (Some(before), Some(current)) if before.trim() == current => None,
        (Some(_), current) => {
            let fixed = lock_folder(dir);
            if let Some(after) = dacl_text(dir) {
                let _ = fs::write(&saved_path, format!("{}{}", LOCK_VERSION, after));
            }
            log(&format!("the agent folder's permissions had changed; put back: {}", fixed));
            Some(format!("the permissions on the agent's folder were changed ({})", if current.is_some() { "put back" } else { "unreadable" }))
        }
        (None, _) => {
            // first run on this PC, an authorised reinstall, or a lock from an older agent: lock quietly
            if lock_folder(dir) {
                if let Some(after) = dacl_text(dir) {
                    let _ = fs::write(&saved_path, format!("{}{}", LOCK_VERSION, after));
                }
                log("agent folder locked");
            }
            None
        }
    }
}

// ---- the two tasks -----------------------------------------------------------

fn task_xml(exe: &Path, dir: &Path, arguments: &str) -> String {
    let start = crate::fim::now().replace('Z', "");
    let args = if arguments.is_empty() { String::new() } else { format!("\n      <Arguments>{}</Arguments>", arguments) };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger>
      <StartBoundary>{start}</StartBoundary>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>{args}
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"#,
        start = start,
        exe = exe.display(),
        args = args,
        dir = dir.display()
    )
}

/// A task is fine if it exists and is not switched off. None = could not find out (the call did not finish):
/// nothing is repaired and nothing is reported on a guess.
fn task_ok(name: &str) -> Option<bool> {
    let (exists, text) = run("schtasks.exe", &["/Query", "/TN", name]);
    if no_answer(&text) {
        return None;
    }
    if !exists {
        return Some(false);
    }
    let (_, xml) = run("schtasks.exe", &["/Query", "/TN", name, "/XML"]);
    if no_answer(&xml) {
        return None;
    }
    // the triggers say "Enabled true"; only the task's own settings can say false
    Some(!xml.contains("<Enabled>false</Enabled>"))
}

fn create_task(name: &str, exe: &Path, dir: &Path, arguments: &str) -> bool {
    let path = dir.join(format!("task-{}.xml", name));
    let xml = task_xml(exe, dir, arguments);
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(|u| u.to_le_bytes()));
    if fs::write(&path, bytes).is_err() {
        return false;
    }
    let (ok, _) = run("schtasks.exe", &["/Create", "/TN", name, "/XML", &path.to_string_lossy(), "/F"]);
    let _ = fs::remove_file(&path);
    ok
}

/// Puts back whichever of the two tasks is missing or switched off. Returns what it found.
fn check_tasks(dir: &Path, quiet: bool, log: &dyn Fn(&str)) -> Vec<String> {
    let Some(exe) = std::env::current_exe().ok() else { return Vec::new() };
    let (agent, guard) = task_names();
    let mut found = Vec::new();
    for (name, arguments) in [(agent, ""), (guard, "--guard")] {
        let state = task_ok(&name);
        if state.is_none() {
            log(&format!("could not check scheduled task {} (Windows did not answer in time); left alone", name));
            continue;
        }
        if state == Some(false) {
            let made = create_task(&name, &exe, dir, arguments);
            log(&format!("scheduled task {} was missing or off; recreated: {}", name, made));
            if quiet {
                continue; // first run after an install: making the tasks is the install, not tampering
            }
            found.push(format!("the scheduled task {} was missing or switched off ({})", name, if made { "recreated" } else { "could NOT be recreated" }));
        }
    }
    found
}

// ---- the check itself ---------------------------------------------------------

/// One pass: used by the one-minute guard task and, as a second pair of eyes, by the agent itself.
/// Anything wrong is repaired and reported to the dashboard.
pub fn check(host: &str, sender: &Sender, log: &dyn Fn(&str)) {
    let Some(dir) = install_dir() else { return };
    let first_run = !dir.join(LOCK_FILE).exists();
    let mut problems = check_tasks(&dir, first_run, log);
    if let Some(p) = check_lock(&dir, log) {
        problems.push(p);
    }
    if problems.is_empty() {
        return;
    }
    let ts = crate::fim::now();
    let events: Vec<serde_json::Value> = problems
        .into_iter()
        .map(|what| serde_json::json!({"type": "agent_tamper", "host": host, "ts": ts, "what": what}))
        .collect();
    sender.send_or_queue(&events, log);
}

// ---- the sanctioned way off a PC ------------------------------------------------

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    if t.len() % 2 != 0 {
        return None;
    }
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).ok()).collect()
}

/// Does this file hold the private half of the removal key?
fn key_is_valid(path: &str) -> bool {
    let Some(seed) = fs::read_to_string(path).ok().and_then(|t| from_hex(&t)) else { return false };
    let Ok(seed) = <[u8; 32]>::try_from(seed) else { return false };
    let public: String = SigningKey::from_bytes(&seed).verifying_key().as_bytes().iter().map(|b| format!("{:02x}", b)).collect();
    public == REMOVAL_PUB.trim()
}

/// Processes of the installed agent: its program name(s) in the install folder, plus the two known names.
fn agent_pids(except: u32, dir: &Path) -> Vec<u32> {
    // a test copy only ever looks for the programs in its own folder (never the real agent's name)
    let mut images: Vec<String> = if is_test_copy() { Vec::new() } else { vec!["logdriftagent.exe".into(), "legacyagent.exe".into()] };
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name.ends_with(".exe") && !images.contains(&name) {
            images.push(name);
        }
    }
    let mut pids = Vec::new();
    for image in &images {
        let (_, out) = run("tasklist.exe", &["/FI", &format!("IMAGENAME eq {}", image), "/FO", "CSV", "/NH"]);
        for line in out.lines() {
            let cells: Vec<&str> = line.split("\",\"").collect();
            if cells.len() > 1 {
                if let Ok(pid) = cells[1].trim_matches('"').parse::<u32>() {
                    if pid != except {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids
}

/// `logdriftagent --remove <key file> [install folder]`. Exit codes: 0 removed, 3 wrong key, 4 not removed.
pub fn remove_entry(args: &[String]) -> Option<i32> {
    if args.get(1).map(|s| s.as_str()) != Some("--remove") {
        return None;
    }
    let say = |m: &str| println!("{}", m);
    let Some(key_path) = args.get(2) else {
        say("Usage: logdriftagent --remove <removal key file>");
        return Some(2);
    };
    if !key_is_valid(key_path) {
        say("That is not the LogDrift removal key. Nothing was changed.");
        return Some(3);
    }
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
    let dir = args.get(3).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(&program_files).join("LogDriftAgent"));

    // tell the dashboard first, so this shows as a planned removal and not just a PC that went quiet
    if let Ok(cfg) = crate::config::Config::load(&dir.join("agent.toml").to_string_lossy()) {
        let _ = std::env::set_current_dir(&dir);
        let ca = if cfg.collector_url.starts_with("https://") { Some(cfg.ca_cert_path.as_str()) } else { None };
        if let Ok(sender) = Sender::new(&cfg.collector_url, &cfg.api_key, "removal-queue.tmp", 1, ca) {
            let ev = serde_json::json!({"type": "agent_removed", "host": cfg.host_name(), "ts": crate::fim::now(), "how": "removal key"});
            match sender.send_or_queue_once(&[ev]) {
                true => say("Told the dashboard this PC is being removed."),
                false => say("Could not reach the dashboard; removing anyway."),
            }
        }
        let _ = std::env::set_current_dir(std::env::temp_dir());
    }

    // the guard must go first, or it would put the agent straight back
    let me = std::process::id();
    let mut tasks = agent_tasks();
    tasks.sort_by_key(|n| !n.starts_with("LogDriftGuard")); // the guard first, or it would put the agent straight back
    for name in &tasks {
        let _ = run("schtasks.exe", &["/End", "/TN", name]);
        let _ = run("schtasks.exe", &["/Delete", "/TN", name, "/F"]);
    }
    for pid in agent_pids(me, &dir) {
        let _ = run("taskkill.exe", &["/F", "/PID", &pid.to_string()]);
    }
    std::thread::sleep(std::time::Duration::from_secs(2));

    for folder in [dir.clone(), PathBuf::from(&program_files).join("legacyagent")] {
        if !folder.exists() {
            continue;
        }
        let d = folder.to_string_lossy().to_string();
        // an administrator has to take the folder over first; this is the step the lock exists to make deliberate
        let _ = run("takeown.exe", &["/F", &d, "/R", "/D", "Y"]);
        let _ = run("icacls.exe", &[&d, "/setowner", ADMINS_SID, "/T", "/C"]);
        let _ = run("icacls.exe", &[&d, "/grant", &format!("{}:(OI)(CI)F", ADMINS_SID), "/T", "/C"]);
        let _ = fs::remove_dir_all(&folder);
    }
    let left = dir.exists() || !agent_tasks().is_empty() || !agent_pids(me, &dir).is_empty();
    if left {
        say("NOT FULLY REMOVED. Restart this PC and run the remover again.");
        Some(4)
    } else {
        say("The LogDrift agent is removed from this PC.");
        Some(0)
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;

    #[test]
    fn tells_isolated_from_normal_in_netsh_output() {
        let line = |v: &str| format!("Firewall Policy                       {}", v);
        let isolated = [line("BlockInbound,BlockOutbound"), line("BlockInbound,BlockOutbound")].join(&String::from(char::from(10)));
        let normal = [line("BlockInbound,AllowOutbound"), line("BlockInbound,AllowOutbound")].join(&String::from(char::from(10)));
        let mixed = [line("BlockInbound,AllowOutbound"), line("BlockInbound,BlockOutbound")].join(&String::from(char::from(10)));
        assert_eq!(policy_blocks_outbound(&isolated), Some(true));
        assert_eq!(policy_blocks_outbound(&normal), Some(false));
        assert_eq!(policy_blocks_outbound(&mixed), Some(true));
        assert_eq!(policy_blocks_outbound("The system cannot find the file"), None);
    }

    #[test]
    fn reads_the_real_firewall_policy_quickly() {
        let started = std::time::Instant::now();
        refresh_isolated();
        // a normal PC blocks inbound but allows outbound: "not isolated" (1). Never "isolated" (2) here, and never left unknown.
        assert_eq!(ISOLATED.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }
}
