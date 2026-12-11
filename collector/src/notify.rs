//! Notifications (Telegram or a Microsoft Teams / webhook address) and the
//! watch for agents that stop reporting.
//!
//! A message carries only the rule name, computer and severity, never event
//! contents: it leaves the office network.

use crate::db::Db;
use rusqlite::params;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const KEY: &str = "notify";
const PER_HOUR: usize = 20;
static SENT: Mutex<Vec<Instant>> = Mutex::new(Vec::new());

pub fn config(db: &Db) -> Value {
    db.kv_get(KEY).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}

fn silent_minutes(c: &Value) -> i64 {
    c["silent_minutes"].as_i64().unwrap_or(1)
}

/// The stored settings without the secrets in them.
pub fn public(db: &Db) -> Value {
    let c = config(db);
    json!({
        "channel": c["channel"].as_str().unwrap_or("off"),
        "chat_id": c["chat_id"],
        "has_token": c["token"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
        "has_webhook": c["webhook"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
        "min_severity": c["min_severity"].as_str().unwrap_or("high"),
        "silent_minutes": silent_minutes(&c),
        "last_error": db.kv_get("notify_error"),
    })
}

pub fn save(db: &Db, input: &Value) -> Result<(), String> {
    let old = config(db);
    // a blank secret box means "keep the one already saved"
    let secret = |name: &str| -> String {
        let new = input[name].as_str().unwrap_or("").trim();
        if new.is_empty() { old[name].as_str().unwrap_or("").to_string() } else { new.to_string() }
    };
    let channel = input["channel"].as_str().unwrap_or("off");
    let (token, webhook) = (secret("token"), secret("webhook"));
    let chat_id = input["chat_id"].as_str().unwrap_or("").trim().to_string();
    match channel {
        "off" => {}
        "telegram" => {
            if token.is_empty() || chat_id.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric() || ":_-".contains(c)) {
                return Err("Telegram needs the bot token and the chat id.".into());
            }
        }
        "teams" => {
            if !webhook.starts_with("https://") {
                return Err("The webhook address must start with https://".into());
            }
        }
        _ => return Err("Choose a channel.".into()),
    }
    let min = input["min_severity"].as_str().filter(|s| ["low", "medium", "high"].contains(s)).unwrap_or("high");
    let value = json!({
        "channel": channel, "token": token, "chat_id": chat_id, "webhook": webhook, "min_severity": min,
        "silent_minutes": input["silent_minutes"].as_i64().unwrap_or(1).clamp(0, 10_080),
    });
    db.kv_set(KEY, &value.to_string());
    Ok(())
}

pub fn send(db: &Db, message: &str) -> Result<(), String> {
    let c = config(db);
    let request = match c["channel"].as_str() {
        Some("telegram") => ureq::post(&format!("https://api.telegram.org/bot{}/sendMessage", c["token"].as_str().unwrap_or("")))
            .timeout(Duration::from_secs(10))
            .send_string(&json!({"chat_id": c["chat_id"], "text": message}).to_string()),
        Some("teams") => ureq::post(c["webhook"].as_str().unwrap_or(""))
            .timeout(Duration::from_secs(10))
            .set("Content-Type", "application/json")
            .send_string(&json!({"text": message}).to_string()),
        _ => return Err("Notifications are off.".into()),
    };
    // never include the address in an error: it contains the token
    match request {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, _)) => Err(format!("The service answered with error {}.", code)),
        Err(_) => Err("Could not reach the service. Check the server's internet connection.".into()),
    }
}

fn rank(severity: &str) -> u8 {
    match severity {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

/// Called for each new incident. Sends in the background so agents never wait.
pub fn incident(db: &std::sync::Arc<Db>, severity: &str, message: &str) {
    let c = config(db);
    let below = severity != "info" && rank(severity) < rank(c["min_severity"].as_str().unwrap_or("high"));
    if c["channel"].as_str().unwrap_or("off") == "off" || below {
        return;
    }
    {
        let mut sent = SENT.lock().unwrap();
        sent.retain(|t| t.elapsed() < Duration::from_secs(3600));
        if sent.len() >= PER_HOUR {
            return;
        }
        sent.push(Instant::now());
    }
    let (db, text) = (db.clone(), format!("LogDrift [{}] {}", severity.to_uppercase(), message));
    std::thread::spawn(move || match send(&db, &text) {
        Ok(()) => db.kv_set("notify_error", ""),
        Err(e) => db.kv_set("notify_error", &e),
    });
}

struct Silent {
    agent: String,
    host: String,
    since: String,
}

/// Agents that have not checked in, and have not been reported since they last did:
/// one report for every time a computer goes quiet, at any hour.
fn silent_agents(db: &Db, minutes: i64) -> rusqlite::Result<Vec<Silent>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT a.name, COALESCE(a.host, a.name), a.last_seen FROM agents a
         WHERE a.enabled = 1 AND a.last_seen IS NOT NULL
         AND a.last_seen < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)
         AND (COALESCE(a.version, '') >= '0.7.2' OR a.last_seen < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-5 minutes'))
         AND NOT EXISTS (SELECT 1 FROM events e WHERE e.etype = 'agent_silent' AND e.host = COALESCE(a.host, a.name) AND e.ts >= a.last_seen)",
    )?;
    let rows = stmt.query_map(params![format!("-{} minutes", minutes)], |r| {
        Ok(Silent { agent: r.get(0)?, host: r.get(1)?, since: r.get(2)? })
    })?;
    rows.collect()
}

/// This many found at one check (the server restarted, the network dropped) become a single notice.
const GROUP_AT: usize = 3;

pub fn check_silent(db: &std::sync::Arc<Db>, now: &str) -> rusqlite::Result<()> {
    let c = config(db);
    let minutes = silent_minutes(&c);
    if minutes == 0 {
        return Ok(());
    }
    let silent = silent_agents(db, minutes)?;
    // every quiet computer still gets its own record, so none is reported twice
    let mut events = Vec::new();
    for s in &silent {
        let data = json!({"type": "agent_silent", "host": s.host, "ts": now, "agent": s.agent, "last_check_in": s.since});
        events.push(db.insert_event(now, &s.host, "agent_silent", &data.to_string())?);
    }
    // A quiet agent is information, not a ticket: it is recorded as an event (the Agents page shows who is quiet and
    // since when) and the phone alert is sent once, but nothing is added to the Incidents tab.
    if silent.len() >= GROUP_AT {
        let mut hosts: Vec<&str> = silent.iter().map(|s| s.host.as_str()).collect();
        hosts.sort_unstable();
        incident(db, "info", &format!("{} agents stopped reporting at the same time ({})", silent.len(), hosts.join(", ")));
    } else {
        for s in &silent {
            incident(db, "info", &format!("Agent stopped reporting ({})", s.host));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_secrets_and_flags_a_silent_agent_once() {
        let db = std::sync::Arc::new(Db::open(":memory:").unwrap());
        save(&db, &json!({"channel": "telegram", "token": "12:abc", "chat_id": "5"})).unwrap();
        save(&db, &json!({"channel": "telegram", "token": "", "chat_id": "6", "work_hours_only": false, "silent_minutes": 30})).unwrap();
        assert_eq!(config(&db)["token"], "12:abc");
        assert!(!public(&db).to_string().contains("12:abc"));
        assert!(save(&db, &json!({"channel": "teams", "webhook": "http://x"})).is_err());

        save(&db, &json!({"channel": "off", "work_hours_only": false, "silent_minutes": 30})).unwrap();
        db.add_agent("1", "agent-a", "k").unwrap();
        db.add_agent("2", "agent-b", "k2").unwrap();
        db.touch_agent("agent-a", "2000-01-01T00:00:00Z");
        check_silent(&db, "2099-01-01T00:00:00Z").unwrap();
        check_silent(&db, "2099-01-01T00:01:00Z").unwrap();
        // information only: one event, never a ticket
        assert!(db.recent_alerts(10).unwrap().is_empty());
        let events: i64 = db.0.lock().unwrap().query_row("SELECT COUNT(*) FROM events WHERE etype = 'agent_silent'", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 1);
    }

    #[test]
    fn computers_going_quiet_together_are_only_information() {
        let db = std::sync::Arc::new(Db::open(":memory:").unwrap());
        save(&db, &json!({"channel": "off", "work_hours_only": false, "silent_minutes": 30})).unwrap();
        for (n, name) in ["agent-a", "agent-b", "agent-c", "agent-d"].iter().enumerate() {
            db.add_agent(&n.to_string(), name, &format!("k{}", n)).unwrap();
            db.touch_agent(name, "2000-01-01T00:00:00Z");
        }
        let other = db.insert_event("2099-01-01T00:00:00Z", "agent-a", "logon", "{}").unwrap();
        db.raise_alert("2099-01-01T00:00:00Z", "logon-failure", "low", "agent-a", "something else", other).unwrap();
        check_silent(&db, "2099-01-01T00:00:00Z").unwrap();
        check_silent(&db, "2099-01-01T00:01:00Z").unwrap();
        // four quiet PCs: four events, no ticket, the unrelated ticket untouched
        let after = db.recent_alerts(10).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0]["rule_id"], "logon-failure");
        assert_eq!(after[0]["status"], "new");
        let events: i64 = db.0.lock().unwrap().query_row("SELECT COUNT(*) FROM events WHERE etype = 'agent_silent'", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 4);
    }
}
