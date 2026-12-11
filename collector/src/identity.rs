//! Ties each agent key to one computer, so a stolen or spare key cannot post
//! events as somebody else's PC.

use crate::db::Db;
use serde_json::{json, Value};

const UNVERIFIED: &str = " (unverified)";
/// An agent heard from this recently is still alive on its computer.
const ALIVE_MINUTES: i64 = 10;

fn alive_elsewhere(agents: &[Value], agent: &str, host: &str, now: &str) -> bool {
    let Some(now) = crate::rules::seconds(now) else { return false };
    agents.iter().any(|a| {
        a["name"] != agent
            && a["host"].as_str().map(|h| h.eq_ignore_ascii_case(host)).unwrap_or(false)
            && a["last_seen"].as_str().and_then(crate::rules::seconds).map(|seen| now - seen < ALIVE_MINUTES * 60).unwrap_or(false)
    })
}

fn report(db: &Db, host: &str, severity: &str, message: &str, now: &str) {
    let data = json!({"type": "agent_identity", "host": host, "ts": now, "detail": message});
    if let Ok(event) = db.insert_event(now, host, "agent_identity", &data.to_string()) {
        if let Ok(true) = db.raise_alert(now, "agent-identity", severity, host, message, event) {
            eprintln!("{}", message);
        }
    }
}

/// The computer name to file this agent's data under, whatever it claims.
pub fn host_for(db: &Db, agent: &str, claimed: &str, now: &str) -> String {
    let agents = db.list_agents().unwrap_or_default();
    let bound = agents.iter().find(|a| a["name"] == agent).and_then(|a| a["host"].as_str()).map(str::to_string);
    match bound {
        Some(host) if host.eq_ignore_ascii_case(claimed) => host,
        // a newcomer that clashed earlier, now that the other one has gone quiet
        Some(host) if host.strip_suffix(UNVERIFIED).map(|b| b.eq_ignore_ascii_case(claimed)).unwrap_or(false) => {
            if alive_elsewhere(&agents, agent, claimed, now) {
                return host;
            }
            db.set_agent_host(agent, claimed);
            claimed.to_string()
        }
        Some(host) => {
            report(db, &host, "high", &format!("Agent {} says it is a different computer: {} (kept as {})", agent, claimed, host), now);
            host
        }
        None if alive_elsewhere(&agents, agent, claimed, now) => {
            let marked = format!("{}{}", claimed, UNVERIFIED);
            db.set_agent_host(agent, &marked);
            report(db, &marked, "high", &format!("A second agent ({}) claims to be {} while the first is running", agent, claimed), now);
            marked
        }
        None => {
            if agents.iter().any(|a| a["name"] != agent && a["host"].as_str() == Some(claimed)) {
                report(db, claimed, "info", &format!("{} now reports with a new agent key ({})", claimed, agent), now);
            }
            db.set_agent_host(agent, claimed);
            claimed.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_key_one_computer() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "a").unwrap();
        db.add_agent("2", "agent-b", "b").unwrap();
        let now = "2026-12-01T10:00:00Z";
        assert_eq!(host_for(&db, "agent-a", "FRONTDESK", now), "FRONTDESK");
        assert_eq!(host_for(&db, "agent-a", "frontdesk", now), "FRONTDESK");
        assert!(db.recent_alerts(10).unwrap().is_empty());
        // claiming to be someone else changes nothing and raises a ticket
        assert_eq!(host_for(&db, "agent-a", "OTHERPC", now), "FRONTDESK");
        assert_eq!(db.recent_alerts(10).unwrap()[0]["severity"], "high");

        // a second key claiming a running computer is set apart
        db.touch_agent("agent-a", "2026-12-01T09:59:00Z");
        assert_eq!(host_for(&db, "agent-b", "FRONTDESK", now), "FRONTDESK (unverified)");
        assert_eq!(host_for(&db, "agent-b", "FRONTDESK", now), "FRONTDESK (unverified)");
        // once the first is gone for a while, it is accepted as a reinstall
        assert_eq!(host_for(&db, "agent-b", "FRONTDESK", "2026-12-01T11:00:00Z"), "FRONTDESK");
    }
}
