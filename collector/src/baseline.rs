//! What "normal" looks like per PC, and an export for tuning rules.
//!
//! The export is meant to be handed to someone else, so it leaves out script
//! text and blanks anything in a command line that looks like a password.

use crate::db::Db;
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Windows' own per-session accounts (desktop window manager, user-mode font driver): a new
/// number appears whenever someone signs in, so they are never news.
fn windows_virtual_account(name: &str) -> bool {
    ["DWM-", "UMFD-"]
        .iter()
        .any(|p| name.strip_prefix(p).map(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).unwrap_or(false))
}

/// Something is "new" if it was first seen within this many hours.
const NEW_HOURS: i64 = 24;
const PROGRAMS_PER_PC: usize = 1000;

/// Folder names that change every time (ids, version numbers) are replaced, so
/// the same program is not counted as new each day.
pub fn normalise(path: &str) -> String {
    path.split('\\')
        .map(|part| {
            let bare = part.trim_matches(['{', '}']);
            let hexish = bare.chars().filter(|c| *c != '-').collect::<String>();
            let guid = bare.len() >= 32 && hexish.len() >= 32 && hexish.chars().all(|c| c.is_ascii_hexdigit());
            let version = part.contains('.') && part.len() > 3 && part.chars().all(|c| c.is_ascii_digit() || c == '.');
            if guid {
                "{id}".to_string()
            } else if version {
                "{version}".to_string()
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\\")
}

/// Best effort: hides the value after anything that names a password or token.
pub fn scrub(text: &str) -> String {
    const NAMES: [&str; 7] = ["password", "passwd", "pwd", "secret", "token", "apikey", "key="];
    let mut hide_next = false;
    let words: Vec<String> = text
        .split(' ')
        .map(|word| {
            let low = word.to_lowercase();
            if hide_next && !word.is_empty() {
                hide_next = false;
                return "<hidden>".to_string();
            }
            if let Some(at) = word.find(['=', ':']) {
                if NAMES.iter().any(|n| low[..=at.min(low.len() - 1)].contains(n)) {
                    return format!("{}<hidden>", &word[..=at]);
                }
            }
            let flag = low.starts_with('-') || low.starts_with('/');
            if (flag && NAMES.iter().any(|n| low.contains(n))) || low == "-p" || low == "/p" {
                hide_next = true;
            }
            // credentials inside an address: scheme://user:pass@host
            if let (Some(scheme), Some(at)) = (word.find("://"), word.rfind('@')) {
                if at > scheme + 3 {
                    return format!("{}<hidden>{}", &word[..scheme + 3], &word[at..]);
                }
            }
            word.to_string()
        })
        .collect();
    words.join(" ")
}

fn query(db: &Db, sql: &str, since: &str) -> rusqlite::Result<Vec<Value>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let rows = stmt.query_map(params![since], |r| {
        let mut o = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match r.get_ref(i)? {
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                _ => Value::Null,
            };
            o.insert(name.clone(), v);
        }
        Ok(Value::Object(o))
    })?;
    rows.collect()
}

fn since(db: &Db, days: i64) -> rusqlite::Result<String> {
    let conn = db.0.lock().unwrap();
    conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%S', 'now', ?1)", params![format!("-{} days", days.clamp(1, 90))], |r| r.get(0))
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").to_string()
}

pub fn report(db: &Db, days: i64) -> rusqlite::Result<Value> {
    let from = since(db, days)?;
    let new_after = {
        let conn = db.0.lock().unwrap();
        conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%S', 'now', ?1)", params![format!("-{} hours", NEW_HOURS)], |r| r.get::<_, String>(0))?
    };
    let nicks = db.nicknames()?;
    let mut hosts: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    let mut history: BTreeMap<String, String> = BTreeMap::new();

    for row in query(db, "SELECT host, etype AS type, COUNT(*) AS count, MIN(ts) AS first FROM events WHERE ts >= ?1 GROUP BY 1, 2 ORDER BY 1, 3 DESC", &from)? {
        let host = text(&row, "host");
        let first = text(&row, "first");
        let earliest = history.entry(host.clone()).or_insert_with(|| first.clone());
        if first < *earliest {
            *earliest = first;
        }
        let entry = hosts.entry(host.clone()).or_insert_with(|| {
            let v = json!({"host": host, "nick": nicks.get(&host), "event_types": {}, "accounts": [], "sources": [],
                "programs": [], "changes": [], "logon_hours_utc": vec![0; 24]});
            v.as_object().cloned().unwrap_or_default()
        });
        entry["event_types"][text(&row, "type")] = row["count"].clone();
    }
    // "new" only means something once there is older history to compare with
    let is_new = |host: &str, first: &str| first >= new_after.as_str() && history.get(host).map(|h| h < &new_after).unwrap_or(false);

    for row in query(db, "SELECT host, json_extract(data,'$.user') AS user, json_extract(data,'$.logon_type') AS logon_type,
            json_extract(data,'$.outcome') AS outcome, COUNT(*) AS count, MIN(ts) AS first, MAX(ts) AS last
            FROM events WHERE etype = 'logon' AND ts >= ?1 GROUP BY 1,2,3,4 ORDER BY count DESC", &from)? {
        if let Some(h) = hosts.get_mut(&text(&row, "host")) {
            let mut row = row.clone();
            row["new"] = json!(is_new(&text(&row, "host"), &text(&row, "first")) && !windows_virtual_account(&text(&row, "user")));
            if let Some(a) = h["accounts"].as_array_mut() {
                a.push(row);
            }
        }
    }
    for row in query(db, "SELECT host, json_extract(data,'$.src_ip') AS ip, json_extract(data,'$.src_host') AS computer,
            json_extract(data,'$.outcome') AS outcome, COUNT(*) AS count, MIN(ts) AS first FROM events
            WHERE etype = 'logon' AND ts >= ?1 AND COALESCE(json_extract(data,'$.src_ip'),'-') NOT IN ('-','','127.0.0.1','::1')
            GROUP BY 1,2,3,4 ORDER BY count DESC", &from)? {
        let host = text(&row, "host");
        if let Some(h) = hosts.get_mut(&host) {
            let mut row = row.clone();
            row["new"] = json!(is_new(&host, &text(&row, "first")));
            if let Some(a) = h["sources"].as_array_mut() {
                a.push(row);
            }
        }
    }
    for row in query(db, "SELECT host, strftime('%H', substr(ts,1,19)) AS hour, COUNT(*) AS count FROM events
            WHERE etype = 'logon' AND ts >= ?1 AND json_extract(data,'$.outcome') = 'success' GROUP BY 1,2", &from)? {
        let hour: usize = text(&row, "hour").parse().unwrap_or(0);
        if let Some(h) = hosts.get_mut(&text(&row, "host")) {
            h["logon_hours_utc"][hour.min(23)] = row["count"].clone();
        }
    }

    // programs, merged after normalising their paths
    let mut programs: BTreeMap<(String, String, String), (i64, String, String)> = BTreeMap::new();
    for row in query(db, "SELECT host, json_extract(data,'$.image') AS image, json_extract(data,'$.parent') AS parent,
            COUNT(*) AS count, MIN(ts) AS first, MAX(ts) AS last FROM events WHERE etype = 'process' AND ts >= ?1 GROUP BY 1,2,3", &from)? {
        let key = (text(&row, "host"), normalise(&text(&row, "image")), normalise(&text(&row, "parent")));
        let (first, last) = (text(&row, "first"), text(&row, "last"));
        let e = programs.entry(key).or_insert((0, first.clone(), last.clone()));
        e.0 += row["count"].as_i64().unwrap_or(0);
        if first < e.1 {
            e.1 = first;
        }
        if last > e.2 {
            e.2 = last;
        }
    }
    let mut per_host: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for ((host, image, parent), (count, first, last)) in programs {
        let new = is_new(&host, &first);
        per_host.entry(host).or_default().push(json!({"image": image, "parent": parent, "count": count, "first": first, "last": last, "new": new}));
    }
    for (host, mut list) in per_host {
        // busiest first
        list.sort_by_key(|p| std::cmp::Reverse(p["count"].as_i64().unwrap_or(0)));
        if let Some(h) = hosts.get_mut(&host) {
            h.insert("programs_total".into(), json!(list.len()));
            list.truncate(PROGRAMS_PER_PC);
            h["programs"] = Value::Array(list);
        }
    }

    for row in query(db, "SELECT host, etype AS type, COALESCE(json_extract(data,'$.service_name'), json_extract(data,'$.task_name'),
            json_extract(data,'$.path'), json_extract(data,'$.user')) AS name, COUNT(*) AS count, MIN(ts) AS first FROM events
            WHERE etype IN ('service_install','scheduled_task','new_user','group_change','file_change','log_cleared','account_lockout')
            AND ts >= ?1 GROUP BY 1,2,3 ORDER BY first DESC LIMIT 400", &from)? {
        if let Some(h) = hosts.get_mut(&text(&row, "host")) {
            if let Some(a) = h["changes"].as_array_mut() {
                a.push(row);
            }
        }
    }
    {
        let conn = db.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT host, data FROM inventory")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (host, data) = row?;
            if let (Some(h), Ok(inv)) = (hosts.get_mut(&host), serde_json::from_str::<Value>(&data)) {
                h.insert("administrators".into(), inv["admins"].clone());
                h.insert("windows".into(), inv["os"].clone());
                h.insert("apps".into(), json!(inv["apps"].as_array().map(|a| a.iter().map(|x| x["name"].clone()).collect::<Vec<_>>())));
            }
        }
    }
    Ok(json!({"from": from, "days": days, "new_means_first_seen_within_hours": NEW_HOURS,
        "hosts": hosts.into_values().map(Value::Object).collect::<Vec<_>>()}))
}

/// The baseline plus every incident, the rules and the exceptions.
pub fn export(db: &Db, days: i64, builtin: &[crate::rules::Rule], now: &str) -> rusqlite::Result<Value> {
    let from = since(db, days)?;
    let alerts = query(db, "SELECT id, rule_id, severity, host, message, status, verdict, count, ts AS first, COALESCE(last_ts, ts) AS last
        FROM alerts WHERE COALESCE(last_ts, ts) >= ?1 ORDER BY id DESC LIMIT 400", &from)?;
    let notes = query(db, "SELECT alert_id, ts, text FROM notes WHERE ts >= ?1 ORDER BY id LIMIT 500", &from)?;
    let mut incidents = Vec::new();
    for a in alerts {
        let id = a["id"].as_i64().unwrap_or(0);
        let detail = db.alert_detail(id)?;
        // a few distinct examples are enough to tune a rule
        let examples: Vec<Value> = detail["events"]
            .as_array()
            .into_iter()
            .flatten()
            .take(3)
            .map(|g| {
                let mut data = g["data"].clone();
                if let Some(o) = data.as_object_mut() {
                    if o.remove("script").is_some() {
                        o.insert("script".into(), json!("<left out of export>"));
                    }
                    for v in o.values_mut() {
                        if let Some(s) = v.as_str() {
                            *v = json!(scrub(s).chars().take(300).collect::<String>());
                        }
                    }
                }
                json!({"count": g["count"], "type": g["type"], "data": data})
            })
            .collect();
        let mut a = a;
        a["message"] = json!(scrub(a["message"].as_str().unwrap_or("")));
        a["notes"] = json!(notes.iter().filter(|n| n["alert_id"] == id).map(|n| scrub(n["text"].as_str().unwrap_or(""))).collect::<Vec<_>>());
        a["examples"] = Value::Array(examples);
        incidents.push(a);
    }
    let volume = query(db, "SELECT substr(ts,1,10) AS day, etype AS type, COUNT(*) AS count FROM events WHERE ts >= ?1 GROUP BY 1,2 ORDER BY 1,2", &from)?;
    let rules: Vec<Value> = builtin
        .iter()
        .map(|r| (r, false))
        .map(|(r, custom)| json!({"custom": custom, "rule": r}))
        .chain(crate::custom::load(db).iter().map(|r| json!({"custom": true, "rule": r})))
        .collect();
    Ok(json!({
        "logdrift_export": 1, "made": now, "days": days,
        "about": "For tuning detection rules. Times are UTC. Script text is left out and password-like values are hidden (best effort).",
        "agents": db.list_agents()?, "volume": volume, "incidents": incidents, "rules": rules,
        "exceptions": crate::custom::exceptions(db), "baseline": report(db, days)?,
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_session_accounts_are_not_news() {
        use super::windows_virtual_account as v;
        assert!(v("DWM-19") && v("UMFD-8") && v("UMFD-0"));
        assert!(!v("DWM-") && !v("DWM-1x") && !v("Carol") && !v("UMFD") && !v("dwm-19x") && !v("xDWM-1"));
    }

    use super::*;

    #[test]
    fn normalises_paths_and_hides_secrets() {
        assert_eq!(normalise(r"C:\Temp\70B67A2E-313F-4FE8-893E-04FE28FB53DF\DismHost.exe"), r"C:\Temp\{id}\DismHost.exe");
        assert_eq!(normalise(r"C:\Edge\158.0.4370.33\msedge.exe"), r"C:\Edge\{version}\msedge.exe");
        assert_eq!(scrub("net use x: /user:bob -password hunter2 ok"), "net use x: /user:bob -password <hidden> ok");
        assert_eq!(scrub("a PWD=hunter2 token:abc"), "a PWD=<hidden> token:<hidden>");
        assert_eq!(scrub("curl https://me:pw@host/x"), "curl https://<hidden>@host/x");
        assert_eq!(scrub("mysql -p hunter2"), "mysql -p <hidden>");
    }

    #[test]
    fn marks_new_things_and_exports_without_script_text() {
        let db = Db::open(":memory:").unwrap();
        let now: String = db.0.lock().unwrap().query_row("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')", [], |r| r.get(0)).unwrap();
        let old: String = db.0.lock().unwrap().query_row("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now','-3 days')", [], |r| r.get(0)).unwrap();
        db.insert_event(&old, "pc", "process", r#"{"image":"C:\\a.exe","parent":"C:\\p.exe"}"#).unwrap();
        db.insert_event(&now, "pc", "process", r#"{"image":"C:\\new.exe","parent":"C:\\p.exe"}"#).unwrap();
        db.insert_event(&now, "pc", "process", r#"{"image":"C:\\new.exe","parent":"C:\\p.exe"}"#).unwrap();
        let id = db.insert_event(&now, "pc", "posh", r#"{"script":"$password = 'topsecret'"}"#).unwrap();
        db.raise_alert(&now, "r", "low", "pc", "m", id).unwrap();
        let r = report(&db, 7).unwrap();
        let programs = r["hosts"][0]["programs"].as_array().unwrap();
        assert_eq!(programs.len(), 2);
        // busiest first, each still marked as new or not
        assert_eq!((programs[0]["count"].as_i64(), programs[0]["new"].as_bool()), (Some(2), Some(true)));
        assert_eq!((programs[1]["count"].as_i64(), programs[1]["new"].as_bool()), (Some(1), Some(false)));
        let out = export(&db, 7, &[], &now).unwrap().to_string();
        assert!(out.contains("left out of export") && !out.contains("topsecret"));
    }
}
