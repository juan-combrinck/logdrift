//! The facts an incident ticket shows: what it is about, the events around it,
//! and who and which PC are involved.

use crate::db::Db;
use crate::entity;
use rusqlite::{params, Row};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const TRIGGERS: &str = "id IN (SELECT event_id FROM alert_events WHERE alert_id = ?1
    UNION SELECT event_id FROM alerts WHERE id = ?1)";

fn event(r: &Row) -> rusqlite::Result<Value> {
    let data: String = r.get(3)?;
    Ok(json!({"id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "type": r.get::<_, String>(2)?,
        "data": serde_json::from_str::<Value>(&data).unwrap_or(Value::Null)}))
}

fn find(db: &Db, filter: &str, args: &[&dyn rusqlite::ToSql]) -> rusqlite::Result<Vec<Value>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare(&format!("SELECT id, ts, etype, data FROM events WHERE {}", filter))?;
    let rows = stmt.query_map(args, event)?;
    rows.collect()
}

pub fn context(db: &Db, alert: i64, host: &str) -> rusqlite::Result<Value> {
    let first = find(db, &format!("{} ORDER BY ts LIMIT 3", TRIGGERS), params![alert])?;
    let last = find(db, &format!("{} ORDER BY ts DESC LIMIT 3", TRIGGERS), params![alert])?;
    let (first_ts, last_ts) = (
        first.first().and_then(|e| e["ts"].as_str()).unwrap_or("").to_string(),
        last.first().and_then(|e| e["ts"].as_str()).unwrap_or("").to_string(),
    );
    // what the ticket is about, taken from the newest triggering event
    let subject = last.first().map(|e| e["data"].clone()).unwrap_or(Value::Null);
    let user = subject["user"].as_str().filter(|u| !u.is_empty() && *u != "-").unwrap_or("").to_string();

    // a counting rule fires only from the fifth failure on: count them all
    let mut failures = 0;
    if last.first().map(|e| e["type"] == "logon").unwrap_or(false) && subject["outcome"] == "failure" && !user.is_empty() {
        let conn = db.0.lock().unwrap();
        failures = conn.query_row("SELECT COUNT(*) FROM events WHERE host = ?1 AND etype = 'logon'
            AND json_extract(data,'$.outcome') = 'failure' AND json_extract(data,'$.user') = ?2
            AND ts >= strftime('%Y-%m-%dT%H:%M:%S', ?3, '-10 minutes') AND ts <= ?4",
            params![host, user, first_ts, last_ts], |r| r.get::<_, i64>(0))?;
    }

    // keyed by time so the list reads in order and nothing appears twice
    let mut related: BTreeMap<(String, i64), Value> = BTreeMap::new();
    let mut add = |list: &[Value], trigger: bool| {
        for e in list {
            let key = (e["ts"].as_str().unwrap_or("").to_string(), e["id"].as_i64().unwrap_or(0));
            let mut e = e.clone();
            e["trigger"] = json!(trigger);
            related.entry(key).or_insert(e);
        }
    };
    add(&first, true);
    add(&last, true);

    let (mut success, mut lockout) = (Value::Null, Value::Null);
    if !user.is_empty() && !first_ts.is_empty() {
        let after = find(db, "host = ?1 AND etype = 'logon' AND json_extract(data,'$.outcome') = 'success'
            AND json_extract(data,'$.user') = ?2 AND ts >= ?3 ORDER BY ts LIMIT 1", params![host, user, first_ts])?;
        let changes = find(db, "host = ?1 AND etype IN ('account_lockout','new_user','group_change')
            AND json_extract(data,'$.user') = ?2 AND ts >= strftime('%Y-%m-%dT%H:%M:%S', ?3, '-1 days') ORDER BY ts LIMIT 5",
            params![host, user, first_ts])?;
        success = after.first().cloned().unwrap_or(Value::Null);
        lockout = changes.iter().find(|e| e["type"] == "account_lockout").cloned().unwrap_or(Value::Null);
        add(&after, false);
        add(&changes, false);
    }

    let nick = db.nicknames()?.get(host).cloned();
    let all = entity::inventories(db)?;
    let inventory = all.get(host).map(|(_, v)| v.clone()).unwrap_or(Value::Null);
    let admin = !user.is_empty()
        && inventory["admins"].as_array().into_iter().flatten().filter_map(Value::as_str)
            .any(|a| a.rsplit('\\').next().unwrap_or(a).eq_ignore_ascii_case(&user));
    let card = json!({"nick": nick, "ips": entity::ips_of(&inventory), "os": inventory["os"],
        "last_user": inventory["last_user"], "user_is_admin": admin, "known": !inventory.is_null()});

    Ok(json!({"first_ts": first_ts, "last_ts": last_ts, "subject": subject, "user": user,
        "related": related.into_values().collect::<Vec<_>>(), "success": success, "lockout": lockout, "failures": failures, "host": card}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_a_failed_logon_ticket() {
        let db = Db::open(":memory:").unwrap();
        let add = |ts: &str, data: &str| db.insert_event(ts, "pc", "logon", data).unwrap();
        let failure = r#"{"outcome":"failure","user":"carol","sub_status":"0xc000006a"}"#;
        for n in 0..10 {
            let id = add(&format!("2099-01-01T00:00:0{}Z", n), failure);
            db.raise_alert("2099-01-01T00:01:00Z", "r", "low", "pc", "m", id).unwrap();
        }
        add("2099-01-01T00:05:00Z", r#"{"outcome":"success","user":"carol"}"#);
        let t = context(&db, 1, "pc").unwrap();
        assert_eq!(t["user"], "carol");
        assert_eq!(t["failures"], 10);
        assert_eq!(t["first_ts"], "2099-01-01T00:00:00Z");
        assert_eq!(t["last_ts"], "2099-01-01T00:00:09Z");
        assert_eq!(t["success"]["ts"], "2099-01-01T00:05:00Z");
        // three oldest, three newest and the success
        assert_eq!(t["related"].as_array().unwrap().len(), 7);
        assert_eq!(t["related"][6]["trigger"], false);
    }
}
