//! The dashboard terminal. A typed line waits here until the admin approves it
//! in LogDrift Console, which then signs it. The dashboard and server can ask;
//! only the console can make a command an agent will run.

use crate::db::Db;
use serde_json::{json, Value};
use std::sync::Mutex;

const KEY: &str = "terminal";
const CONSOLE: &str = "console_state";
const KEEP: usize = 100;
/// Longest line the terminal takes. The fixed Isolate command alone is about 1900 characters.
const MAX_LINE: usize = 4000;
const WAIT_SECONDS: i64 = 300;
/// The console reports every couple of seconds while it is open.
const ALIVE_SECONDS: i64 = 10;

static LOCK: Mutex<()> = Mutex::new(());

fn load(db: &Db) -> Vec<Value> {
    db.kv_get(KEY).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(db: &Db, mut list: Vec<Value>) {
    let extra = list.len().saturating_sub(KEEP);
    list.drain(..extra);
    db.kv_set(KEY, &json!(list).to_string());
}

fn waiting(entry: &Value, now: i64) -> bool {
    entry["state"] == "approve" && now - entry["at"].as_i64().unwrap_or(0) < WAIT_SECONDS
}

/// A line typed in the dashboard, for one computer or (`hosts`, for an
/// incident affecting several at once) many. Either way the admin reviews the
/// exact text once in the console; every host still gets its own signature.
pub fn ask(db: &Db, body: &Value, who: &str, now: i64) -> Result<Value, String> {
    let hosts: Vec<String> = body["hosts"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec![body["host"].as_str().unwrap_or("").to_string()]);
    let shell = body["shell"].as_str().unwrap_or("");
    let text = body["text"].as_str().unwrap_or("").trim();
    let show = body["show"].as_bool().unwrap_or(false);
    if !["powershell", "cmd", "watch", "control", "sendfile"].contains(&shell) {
        return Err("Choose PowerShell, CMD, Watch, Control, or Send file.".into());
    }
    if shell == "sendfile" {
        // text is `name|size|sha256` of a file already uploaded to this server
        let (_, size, sha) = crate::files::parse(text)?;
        if crate::files::size(&sha) != Some(size) {
            return Err("That file is no longer on the server. Choose it again.".into());
        }
    } else if shell == "watch" || shell == "control" {
        // text is a duration in seconds here, not a line to run
        let seconds: u32 = text.parse().unwrap_or(0);
        let max = if shell == "control" { 1800 } else { 900 };
        if !(10..=max).contains(&seconds) {
            return Err(if shell == "control" {
                "Choose a control session length between 10 seconds and 30 minutes.".into()
            } else {
                "Choose a watch length between 10 seconds and 15 minutes.".into()
            });
        }
        if hosts.len() > 1 {
            return Err("Watch or control one computer at a time.".into());
        }
    } else {
        // one plain line: nothing that could look different from what it does
        let hidden = |c: char| c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
        if text.is_empty() || text.chars().count() > MAX_LINE || text.chars().any(hidden) {
            return Err("Type one line of up to 4000 ordinary characters.".into());
        }
    }
    if hosts.iter().any(|h| h.is_empty()) {
        return Err("Choose a computer.".into());
    }
    if hosts.len() > 20 {
        return Err("That is too many computers for one command.".into());
    }
    let known = db.list_agents().map_err(|e| e.to_string())?;
    for host in &hosts {
        if !known.iter().any(|a| a["host"] == host.as_str()) {
            return Err(format!("No agent on {}.", host));
        }
    }
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    let groups_waiting: std::collections::HashSet<String> =
        list.iter().filter(|e| waiting(e, now)).map(|e| e["group"].as_str().unwrap_or("").to_string()).collect();
    if groups_waiting.len() >= 3 {
        return Err("Approve or reject the commands already waiting first.".into());
    }
    let group: String = (0..8).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    let mut ids = Vec::new();
    for host in &hosts {
        let id: String = (0..8).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
        list.push(json!({"id": id, "group": group, "host": host, "shell": shell, "text": text, "show": show, "by": who, "at": now, "state": "approve"}));
        ids.push(json!(id));
    }
    save(db, list);
    Ok(json!({"ok": true, "id": ids[0], "ids": ids, "group": group}))
}

/// "Stop" pressed for a computer: any watch or control request still waiting for approval is cancelled, so it cannot be
/// approved later and start a session nobody is looking at any more.
pub fn cancel_sessions(db: &Db, host: &str) {
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    let mut changed = false;
    for e in list.iter_mut().filter(|e| e["host"] == host && e["state"] == "approve" && matches!(e["shell"].as_str(), Some("watch") | Some("control"))) {
        e["state"] = json!("rejected");
        changed = true;
    }
    if changed {
        save(db, list);
    }
}

/// Is a request of this kind for this computer waiting for approval right now? The console posts the signed command
/// before it records its decision, so a cancelled request must not be able to slip a command through.
pub fn session_waiting(db: &Db, host: &str, shell: &str) -> bool {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    load(db).iter().any(|e| e["host"] == host && e["shell"] == shell && waiting(e, now))
}

/// The console's answer: refused, or signed and sent as command `nonce`.
pub fn decide(db: &Db, body: &Value, now: i64) -> Result<(), String> {
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    let entry = list.iter_mut().find(|e| e["id"] == body["id"] && waiting(e, now)).ok_or("That request is gone.")?;
    if body["approved"] == true {
        entry["state"] = json!("sent");
        entry["command"] = json!(body["nonce"].as_str().unwrap_or(""));
    } else {
        entry["state"] = json!("rejected");
    }
    save(db, list);
    Ok(())
}

/// What the dashboard shows for one computer.
pub fn lines(db: &Db, host: &str, now: i64) -> Vec<Value> {
    load(db)
        .into_iter()
        .filter(|e| e["host"] == host)
        .map(|mut e| {
            if e["state"] == "approve" && !waiting(&e, now) {
                e["state"] = json!("expired");
            }
            if e["state"] == "sent" {
                let run = crate::commands::one(db, e["command"].as_str().unwrap_or(""));
                e["state"] = if run["state"].is_string() { run["state"].clone() } else { json!("sent") };
                e["output"] = run["output"].clone();
            }
            e
        })
        .collect()
}

pub fn pending(db: &Db, now: i64) -> Vec<Value> {
    load(db).into_iter().filter(|e| waiting(e, now)).collect()
}

/// The dashboard's "Commands" button.
pub fn want(db: &Db, host: &str) {
    let mut state: Value = db.kv_get(CONSOLE).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    state["wanted"] = json!(host);
    db.kv_set(CONSOLE, &state.to_string());
}

/// The console reporting that it is open, and until when it is unlocked.
pub fn report(db: &Db, body: &Value, now: i64) {
    let mut state: Value = db.kv_get(CONSOLE).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    state["seen"] = json!(now);
    state["unlocked_until"] = json!(body["unlocked_until"].as_i64().unwrap_or(0));
    db.kv_set(CONSOLE, &state.to_string());
}

pub fn console(db: &Db, now: i64) -> Value {
    let state: Value = db.kv_get(CONSOLE).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    let open = now - state["seen"].as_i64().unwrap_or(0) < ALIVE_SECONDS;
    json!({"open": open, "unlocked": open && state["unlocked_until"].as_i64().unwrap_or(0) > now, "wanted": state["wanted"]})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_line_waits_for_the_console() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.set_agent_host("agent-a", "ONE");
        let line = |text: &str| json!({"host": "ONE", "shell": "powershell", "text": text});
        assert!(ask(&db, &line("a\nb"), "me", 100).is_err());
        assert!(ask(&db, &line("echo \u{202E}x"), "me", 100).is_err());
        assert!(ask(&db, &json!({"host": "ONE", "shell": "bash", "text": "ls"}), "me", 100).is_err());
        let id = ask(&db, &line("ipconfig /all"), "me", 100).unwrap()["id"].clone();
        assert_eq!(pending(&db, 110).len(), 1);
        decide(&db, &json!({"id": id, "approved": false}), 110).unwrap();
        assert!(pending(&db, 110).is_empty());
        assert_eq!(lines(&db, "ONE", 110)[0]["state"], "rejected");
        assert!(decide(&db, &json!({"id": id, "approved": true}), 111).is_err());
        ask(&db, &line("whoami"), "me", 100).unwrap();
        assert!(pending(&db, 100 + WAIT_SECONDS).is_empty());

        want(&db, "ONE");
        report(&db, &json!({"unlocked_until": 500}), 200);
        assert_eq!(console(&db, 205), json!({"open": true, "unlocked": true, "wanted": "ONE"}));
        assert_eq!(console(&db, 300)["unlocked"], false);
    }

    #[test]
    fn stop_cancels_a_waiting_session_request_for_good() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.set_agent_host("agent-a", "ONE");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let id = ask(&db, &json!({"host": "ONE", "shell": "control", "text": "600"}), "me", now).unwrap()["id"].clone();
        assert!(session_waiting(&db, "ONE", "control"));
        assert!(!session_waiting(&db, "ONE", "watch"));
        assert!(!session_waiting(&db, "TWO", "control"));
        cancel_sessions(&db, "ONE");
        assert!(!session_waiting(&db, "ONE", "control"));
        // approving it afterwards finds nothing
        assert!(decide(&db, &json!({"id": id, "approved": true, "nonce": "n"}), now).is_err());
        // an ordinary command waiting is not touched by a stop
        ask(&db, &json!({"host": "ONE", "shell": "powershell", "text": "whoami"}), "me", now).unwrap();
        cancel_sessions(&db, "ONE");
        assert_eq!(pending(&db, now).len(), 1);
    }

    #[test]
    fn the_real_isolate_and_unisolate_lines_get_through() {
        // the exact texts the dashboard sends, read from the page itself
        let page = include_str!("../dashboard.html");
        let text_of = |name: &str| {
            let head = format!("const {} = \"", name);
            let line = page.lines().find(|l| l.starts_with(&head)).expect("constant in dashboard.html");
            line[head.len()..line.rfind('"').unwrap()].replace("\\\\", "\\")
        };
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.set_agent_host("agent-a", "ONE");
        for name in ["ISOLATE_TEXT", "UNISOLATE_TEXT"] {
            let text = text_of(name);
            if name == "ISOLATE_TEXT" {
                assert!(text.chars().count() > 1500, "Isolate is the one that used to be refused");
            }
            let id = ask(&db, &json!({"host": "ONE", "shell": "powershell", "text": text}), "me", 100).unwrap()["id"].clone();
            decide(&db, &json!({"id": id, "approved": false}), 101).unwrap();
        }
        // and an over-long line is still refused
        assert!(ask(&db, &json!({"host": "ONE", "shell": "powershell", "text": "a".repeat(MAX_LINE + 1)}), "me", 100).is_err());
        // a signed command carrying the long text is accepted by the queue
        let long = text_of("ISOLATE_TEXT");
        let command = format!("LOGDRIFT-CMD-1
ONE
powershell
{}
0
1
idlong1234567890123", long);
        assert!(crate::commands::queue(&db, &json!({"command": command, "signature": "s", "pass": "p"}), "me", "2026-12-01T10:00:00Z").is_ok());
    }
}
