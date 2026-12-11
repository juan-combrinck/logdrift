//! Problem reports fetched on demand: the dashboard asks, the agent answers on
//! its next heartbeat with what Windows recorded (crashes, printing, services,
//! disks). Only this one fixed report can be asked for.

use crate::baseline::scrub;
use crate::db::Db;
use serde_json::{json, Value};

/// A request nobody answered is dropped after this long.
const WAIT_SECONDS: i64 = 300;

fn age(db: &Db, host: &str, now: i64) -> Option<i64> {
    let asked: i64 = db.kv_get(&format!("ask:{}", host))?.parse().ok()?;
    Some(now - asked).filter(|a| *a < WAIT_SECONDS)
}

pub fn ask(db: &Db, host: &str, now: i64) -> Result<(), String> {
    if !db.list_agents().map_err(|e| e.to_string())?.iter().any(|a| a["host"] == host) {
        return Err("No agent on that computer.".into());
    }
    db.kv_set(&format!("ask:{}", host), &now.to_string());
    Ok(())
}

/// Is this agent's computer being asked for a report?
pub fn wanted(db: &Db, agent: &str, now: i64) -> bool {
    db.list_agents()
        .unwrap_or_default()
        .iter()
        .find(|a| a["name"] == agent)
        .and_then(|a| a["host"].as_str())
        .map(|host| age(db, host, now).is_some())
        .unwrap_or(false)
}

/// Stores the answer under the computer that agent belongs to.
pub fn store(db: &Db, agent: &str, mut data: Value, stamp: &str) -> Result<(), String> {
    let host = db
        .list_agents()
        .map_err(|e| e.to_string())?
        .iter()
        .find(|a| a["name"] == agent)
        .and_then(|a| a["host"].as_str().map(str::to_string))
        .ok_or("unknown computer")?;
    for e in data["events"].as_array_mut().into_iter().flatten() {
        if let Some(text) = e["message"].as_str() {
            e["message"] = json!(scrub(text));
        }
    }
    db.kv_set(&format!("problems:{}", host), &json!({"received": stamp, "report": data}).to_string());
    db.kv_set(&format!("ask:{}", host), "");
    Ok(())
}

pub fn get(db: &Db, host: &str, now: i64) -> Value {
    let stored: Value = db.kv_get(&format!("problems:{}", host)).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
    json!({"waiting": age(db, host, now), "received": stored["received"], "report": stored["report"]})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_once_and_keeps_the_answer() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "k").unwrap();
        db.set_agent_host("agent-a", "PC");
        assert!(ask(&db, "OTHER", 100).is_err());
        assert!(!wanted(&db, "agent-a", 100));
        ask(&db, "PC", 100).unwrap();
        assert!(wanted(&db, "agent-a", 110));
        assert!(!wanted(&db, "agent-a", 100 + WAIT_SECONDS));
        store(&db, "agent-a", json!({"events": [{"message": "login password=hunter2 failed"}]}), "now").unwrap();
        assert!(!wanted(&db, "agent-a", 120));
        let got = get(&db, "PC", 120);
        assert_eq!(got["received"], "now");
        assert!(!got.to_string().contains("hunter2"));
    }
}
