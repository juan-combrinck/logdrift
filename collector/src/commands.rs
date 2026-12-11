//! Carries signed commands to agents and keeps the history. The server cannot
//! create or alter a command: agents check the signature themselves.

use crate::db::Db;
use serde_json::{json, Value};
use std::sync::Mutex;

const KEY: &str = "commands";
const KEEP: usize = 100;
/// A command nobody collected is dropped after this long.
const WAIT_SECONDS: i64 = 300;

static LOCK: Mutex<()> = Mutex::new(());

fn load(db: &Db) -> Vec<Value> {
    db.kv_get(KEY).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(db: &Db, mut list: Vec<Value>) {
    let extra = list.len().saturating_sub(KEEP);
    list.drain(..extra);
    db.kv_set(KEY, &json!(list).to_string());
}

fn seconds(stamp: &str) -> i64 {
    crate::rules::seconds(stamp).unwrap_or(0)
}

/// Queues a signed command for the computer written inside it.
pub fn queue(db: &Db, body: &Value, who: &str, now: &str) -> Result<Value, String> {
    let field = |name: &str, max: usize| body[name].as_str().filter(|v| !v.is_empty() && v.len() < max).map(str::to_string).ok_or("Incomplete command.".to_string());
    // the command carries the typed line (up to 4000 characters, which can be 3 bytes each), the rest are short
    let (command, signature, pass) = (field("command", 14_000)?, field("signature", 2000)?, field("pass", 2000)?);
    let parts: Vec<&str> = command.split('\n').collect();
    if parts.len() != 7 {
        return Err("Not a command.".into());
    }
    let (host, action, argument, id) = (parts[1], parts[2], parts[3], parts[6]);
    if !db.list_agents().map_err(|e| e.to_string())?.iter().any(|a| a["host"] == host) {
        return Err("No agent on that computer.".into());
    }
    // a watch/control session only goes out while someone is actually waiting to approve it (see terminal::cancel_sessions)
    if matches!(action, "watch" | "control") && !crate::terminal::session_waiting(db, host, action) {
        return Err("That session request was cancelled or has expired. Ask again.".into());
    }
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    if list.iter().any(|c| c["id"] == id) {
        return Err("That command was already sent.".into());
    }
    let waiting = list.iter().filter(|c| c["host"] == host && c["state"] == "waiting" && seconds(now) - seconds(c["queued"].as_str().unwrap_or("")) < WAIT_SECONDS).count();
    if waiting >= 5 {
        return Err("That computer already has commands waiting.".into());
    }
    list.push(json!({"id": id, "host": host, "action": action, "argument": argument, "state": "waiting", "queued": now,
        "by": who, "command": command, "signature": signature, "pass": pass}));
    save(db, list);
    Ok(json!({"ok": true, "id": id}))
}

/// What to hand this agent with its heartbeat; each command is handed out once.
pub fn collect(db: &Db, agent: &str, now: &str) -> Vec<Value> {
    let agents = db.list_agents().unwrap_or_default();
    let Some(host) = agents.iter().find(|a| a["name"] == agent).and_then(|a| a["host"].as_str()) else { return Vec::new() };
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    let mut out = Vec::new();
    let mut changed = false;
    for c in list.iter_mut().filter(|c| c["host"] == host && c["state"] == "waiting") {
        if seconds(now) - seconds(c["queued"].as_str().unwrap_or("")) >= WAIT_SECONDS {
            c["state"] = json!("not collected");
            changed = true;
            continue;
        }
        c["state"] = json!("sent");
        out.push(json!({"id": c["id"], "command": c["command"], "signature": c["signature"], "pass": c["pass"]}));
    }
    if changed || !out.is_empty() {
        save(db, list);
    }
    out
}

/// The agent's answer. Every command is recorded as an event; only a refusal or the
/// last-ditch key becomes a ticket (marked high).
pub fn finish(db: &Db, agent: &str, body: &Value, now: &str) -> Result<(), String> {
    let agents = db.list_agents().map_err(|e| e.to_string())?;
    let host = agents.iter().find(|a| a["name"] == agent).and_then(|a| a["host"].as_str()).ok_or("unknown computer")?.to_string();
    let _one = LOCK.lock().unwrap();
    let mut list = load(db);
    let entry = list
        .iter_mut()
        .find(|c| c["id"] == body["id"] && c["host"] == host.as_str() && c["state"] == "sent")
        .ok_or("no such command")?;
    let refused = body["refused"] == true;
    let key = body["key"].as_str().unwrap_or("");
    entry["state"] = json!(if refused { "refused" } else if body["ok"] == true { "done" } else { "failed" });
    entry["finished"] = json!(now);
    entry["key"] = json!(key);
    entry["output"] = json!(body["output"].as_str().unwrap_or("").chars().take(20_000).collect::<String>());
    let (action, argument) = (entry["action"].as_str().unwrap_or("").to_string(), entry["argument"].as_str().unwrap_or("").to_string());
    save(db, list);

    // Only what deserves a person's attention becomes a ticket. Every command (watch, control, file, shell) is still
    // recorded as an event and stays in the PC's command history, but an ordinary one is routine: the admin typed it
    // and approved it in the Console. A command that expired while it waited ("too old") is a clock or queue matter,
    // not an attack. A refused signature, an unknown session or the last-ditch key are worth a ticket.
    let output = body["output"].as_str().unwrap_or("");
    let ticket = if refused && !output.contains("too old") {
        Some(("command-refused", "high", "An agent refused a command"))
    } else if !refused && key == "lastditch" {
        Some(("command-run", "high", "A command ran with the LAST-DITCH key"))
    } else {
        None
    };
    let data = json!({"type": "command", "host": host, "ts": now, "action": action, "argument": argument, "key": key,
        "result": if refused { "refused" } else if body["ok"] == true { "done" } else { "failed" }});
    if let Ok(event) = db.insert_event(now, &host, "command", &data.to_string()) {
        if let Some((rule, severity, words)) = ticket {
            // one ticket per computer for a sitting at the terminal; each line is an event
            let message = format!("{} from the terminal ({})", words, host);
            if db.raise_alert(now, rule, severity, &host, &message, event).unwrap_or(false) {
                eprintln!("{}", message);
            }
        }
    }
    Ok(())
}

/// A command the agent took but never answered (the PC restarted, lost power, or the agent was replaced) would
/// read "sent" for ever. After the longest it could legitimately run, it is shown as lost instead.
fn lost(c: &Value) -> bool {
    if c["state"] != "sent" {
        return false;
    }
    let limit = if matches!(c["action"].as_str(), Some("watch") | Some("control")) { 2100 } else { 900 };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let queued = seconds(c["queued"].as_str().unwrap_or(""));
    queued > 0 && now - queued > limit
}

fn public(c: &Value) -> Value {
    let mut c = c.clone();
    if lost(&c) {
        c["state"] = json!("no answer");
        c["output"] = json!("The PC took this command but never answered (it restarted, lost power, or was replaced). It may not have run.");
    }
    if let Some(map) = c.as_object_mut() {
        for hidden in ["command", "signature", "pass"] {
            map.remove(hidden);
        }
    }
    c
}

pub fn one(db: &Db, id: &str) -> Value {
    load(db).iter().find(|c| c["id"] == id).map(public).unwrap_or(Value::Null)
}

pub fn history(db: &Db) -> Vec<Value> {
    load(db).iter().rev().take(100).map(public).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hands_each_command_to_its_own_pc_once() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.add_agent("2", "agent-b", "b").unwrap();
        db.set_agent_host("agent-a", "ONE");
        db.set_agent_host("agent-b", "TWO");
        let now = "2026-12-01T10:00:00Z";
        let body = |host: &str, id: &str| json!({"command": format!("LOGDRIFT-CMD-1\n{}\nclear-queue\nP\n0\n1\n{}", host, id), "signature": "s", "pass": "p"});
        assert!(queue(&db, &body("NOPE", "id1"), "me", now).is_err());
        queue(&db, &body("ONE", "id1"), "me", now).unwrap();
        assert!(queue(&db, &body("ONE", "id1"), "me", now).is_err());
        assert!(collect(&db, "agent-b", now).is_empty());
        assert_eq!(collect(&db, "agent-a", now).len(), 1);
        assert!(collect(&db, "agent-a", now).is_empty());
        // another PC cannot answer for it
        assert!(finish(&db, "agent-b", &json!({"id": "id1", "ok": true}), now).is_err());
        finish(&db, "agent-a", &json!({"id": "id1", "ok": true, "key": "everyday", "output": "fine"}), now).unwrap();
        assert_eq!(one(&db, "id1")["state"], "done");
        assert!(history(&db)[0]["pass"].is_null());
        // an ordinary command leaves a record but no ticket
        assert!(db.recent_alerts(5).unwrap().is_empty());
        assert!(db.hosts().unwrap().iter().any(|h| h["host"] == "ONE"));
        queue(&db, &body("ONE", "id2"), "me", now).unwrap();
        assert!(collect(&db, "agent-a", "2026-12-01T10:06:00Z").is_empty());
        assert_eq!(one(&db, "id2")["state"], "not collected");
    }

    #[test]
    fn a_session_command_needs_a_request_that_is_still_waiting() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.set_agent_host("agent-a", "ONE");
        let now = "2026-12-01T10:00:00Z";
        let epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let command = |action: &str, id: &str| json!({"command": format!("LOGDRIFT-CMD-1
ONE
{}
600
0
1
{}", action, id), "signature": "s", "pass": "p"});
        // nobody asked for a session: a signed one is refused (this is what a cancelled or old request looks like)
        assert!(queue(&db, &command("control", "sess-aaaaaaaaaaaaaaaa"), "me", now).is_err());
        // someone is waiting to approve one: it goes through, but only a control one
        crate::terminal::ask(&db, &json!({"host": "ONE", "shell": "control", "text": "600"}), "me", epoch).unwrap();
        assert!(queue(&db, &command("watch", "sess-bbbbbbbbbbbbbbbb"), "me", now).is_err());
        assert!(queue(&db, &command("control", "sess-cccccccccccccccc"), "me", now).is_ok());
        // pressing Stop cancels the waiting request, so the next attempt is refused again
        crate::terminal::ask(&db, &json!({"host": "ONE", "shell": "control", "text": "600"}), "me", epoch).unwrap();
        crate::terminal::cancel_sessions(&db, "ONE");
        assert!(queue(&db, &command("control", "sess-dddddddddddddddd"), "me", now).is_err());
    }

    #[test]
    fn only_what_matters_becomes_a_ticket() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.set_agent_host("agent-a", "ONE");
        let now = "2026-12-01T10:00:00Z";
        let mut n = 0;
        let mut run = |answer: serde_json::Value| {
            n += 1;
            let id = format!("cmd-{:016}", n);
            let command = ["LOGDRIFT-CMD-1", "ONE", "clear-queue", "P", "0", "1", id.as_str()].join(&String::from(char::from(10)));
            let body = json!({"command": command, "signature": "s", "pass": "p"});
            queue(&db, &body, "me", now).unwrap();
            assert_eq!(collect(&db, "agent-a", now).len(), 1);
            let mut answer = answer;
            answer["id"] = json!(id);
            finish(&db, "agent-a", &answer, now).unwrap();
        };
        let tickets = |db: &Db| db.recent_alerts(20).unwrap().len();
        run(json!({"ok": true, "key": "everyday", "output": "fine"}));
        run(json!({"ok": false, "key": "backup", "output": "it failed"}));
        // a command that expired while it waited is a clock or queue matter
        run(json!({"ok": false, "refused": true, "key": "", "output": "Refused: too old, or the clocks differ by more than five minutes"}));
        assert_eq!(tickets(&db), 0, "routine commands and expired ones are not tickets");
        // but every one of them is still recorded
        let events = db.hosts().unwrap().iter().find(|h| h["host"] == "ONE").map(|h| h["events"].as_i64().unwrap()).unwrap();
        assert_eq!(events, 3);
        // a refused signature, and the last-ditch key, are
        run(json!({"ok": false, "refused": true, "key": "", "output": "Refused: the command signature does not match"}));
        assert_eq!(tickets(&db), 1);
        run(json!({"ok": true, "key": "lastditch", "output": "done"}));
        assert_eq!(tickets(&db), 2);
    }
}
