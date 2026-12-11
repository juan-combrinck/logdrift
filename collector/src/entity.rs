//! Entity views (PC, IP address), PC inventory, and grouping of repeated events.

use crate::db::Db;
use rusqlite::params;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Collapses events that are identical apart from their time.
pub fn group(events: &[Value]) -> Vec<Value> {
    let mut groups: Vec<Value> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for e in events {
        let mut data = e["data"].clone();
        if let Some(o) = data.as_object_mut() {
            o.remove("ts");
        }
        let key = format!("{}|{}|{}", e["host"], e["type"], data);
        match seen.get(&key) {
            Some(&i) => {
                let g = &mut groups[i];
                g["count"] = json!(g["count"].as_u64().unwrap_or(0) + 1);
                if e["ts"].as_str() < g["first"].as_str() {
                    g["first"] = e["ts"].clone();
                }
                if e["ts"].as_str() > g["last"].as_str() {
                    g["last"] = e["ts"].clone();
                }
            }
            None => {
                seen.insert(key, groups.len());
                groups.push(json!({"count": 1, "first": e["ts"], "last": e["ts"], "host": e["host"], "type": e["type"], "data": data}));
            }
        }
    }
    groups
}

/// Strips the port (and brackets) from "1.2.3.4:443" or "[fe80::1]:445".
fn address_of(endpoint: &str) -> &str {
    let host = endpoint.rsplit_once(':').map(|(h, _)| h).unwrap_or(endpoint);
    host.trim_start_matches('[').trim_end_matches(']')
}

pub fn store_inventory(db: &Db, agent: &str, data: &Value, now: &str) -> Result<(), String> {
    let claimed = data["host"].as_str().filter(|h| !h.is_empty() && h.len() < 100).ok_or("missing host")?;
    let host = crate::identity::host_for(db, agent, claimed, now);
    let mut data = data.clone();
    data["host"] = json!(host);
    let conn = db.0.lock().unwrap();
    conn.execute("INSERT OR REPLACE INTO inventory (host, ts, data) VALUES (?1, ?2, ?3)", params![host, now, data.to_string()])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn inventories(db: &Db) -> rusqlite::Result<BTreeMap<String, (String, Value)>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare("SELECT host, ts, data FROM inventory")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (host, ts, data) = row?;
        out.insert(host, (ts, serde_json::from_str(&data).unwrap_or(Value::Null)));
    }
    Ok(out)
}

/// IPv4 addresses first, link-local noise left out.
pub(crate) fn ips_of(inventory: &Value) -> Vec<String> {
    let mut ips: Vec<String> = inventory["network"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|n| n["ips"].as_array().into_iter().flatten())
        .filter_map(|v| v.as_str())
        .filter(|ip| !ip.starts_with("fe80") && !ip.starts_with("169.254."))
        .map(String::from)
        .collect();
    ips.sort_by_key(|ip| ip.contains(':'));
    ips
}

/// Which known PC owns an address.
fn owner<'a>(all: &'a BTreeMap<String, (String, Value)>, ip: &str) -> Option<&'a str> {
    all.iter()
        .find(|(_, (_, inv))| {
            inv["network"].as_array().into_iter().flatten().any(|n| n["ips"].as_array().into_iter().flatten().any(|v| v == ip))
        })
        .map(|(host, _)| host.as_str())
}

/// 0-100 from what happened in the last day and is still open. Each rule counts
/// once per computer, so one noisy rule cannot fill the score by itself.
fn risk_scores(db: &Db) -> rusqlite::Result<BTreeMap<String, i64>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT host, MIN(100, SUM(points)) FROM (
           SELECT host, rule_id, MAX(CASE severity WHEN 'high' THEN 40 WHEN 'medium' THEN 20 WHEN 'info' THEN 0 ELSE 5 END) AS points
           FROM alerts WHERE status != 'closed' AND COALESCE(last_ts, ts) >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
           GROUP BY host, rule_id) GROUP BY host",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

/// Every PC known from an agent, an event or an inventory.
pub fn entities(db: &Db) -> rusqlite::Result<Value> {
    let events = db.hosts()?;
    let agents = db.list_agents()?;
    let inventory = inventories(db)?;
    let nicks = db.nicknames()?;
    let mut all: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut entry = |host: &str| {
        all.entry(host.to_string())
            .or_insert_with(|| {
                let v = json!({"host": host, "nick": nicks.get(host), "events": 0, "last_event": null, "last_checkin": null, "os": null, "ips": [], "open": 0, "risk": 0});
                v.as_object().cloned().unwrap_or_default()
            })
            .clone()
    };
    let mut out: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for a in &agents {
        let Some(host) = a["host"].as_str() else { continue };
        let row = out.entry(host.to_string()).or_insert_with(|| entry(host));
        if a["last_seen"].as_str() > row["last_checkin"].as_str() {
            row.insert("last_checkin".into(), a["last_seen"].clone());
        }
    }
    for e in &events {
        let Some(host) = e["host"].as_str() else { continue };
        let row = out.entry(host.to_string()).or_insert_with(|| entry(host));
        row.insert("events".into(), e["events"].clone());
        row.insert("last_event".into(), e["last_seen"].clone());
    }
    for (host, (_, inv)) in &inventory {
        let row = out.entry(host.clone()).or_insert_with(|| entry(host));
        row.insert("os".into(), inv["os"].clone());
        row.insert("ips".into(), json!(ips_of(inv)));
    }
    for (host, score) in risk_scores(db)? {
        if let Some(e) = out.get_mut(&host) {
            e.insert("risk".into(), json!(score));
        }
    }
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare("SELECT host, COUNT(*) FROM alerts WHERE status != 'closed' GROUP BY host")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (host, n) = row?;
        if let Some(e) = out.get_mut(&host) {
            e.insert("open".into(), json!(n));
        }
    }
    Ok(Value::Array(out.into_values().map(Value::Object).collect()))
}

fn counted(db: &Db, sql: &str, args: &[&str]) -> rusqlite::Result<Vec<Value>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
        let mut o = Map::new();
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

/// What each agent last said about being isolated, with the time it said so: (is isolated, epoch seconds).
static LIVE_ISOLATED: std::sync::Mutex<std::collections::BTreeMap<String, (bool, i64)>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
const LIVE_SECONDS: i64 = 60;

pub fn note_isolated(agent: &str, isolated: bool) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    LIVE_ISOLATED.lock().unwrap().insert(agent.to_string(), (isolated, now));
}

/// The live answer for a computer, if one of its agents reported within the last minute.
pub fn live_isolated(db: &Db, host: &str) -> Option<bool> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let names: Vec<String> = db.list_agents().ok()?.into_iter().filter(|a| a["host"] == host).filter_map(|a| a["name"].as_str().map(str::to_string)).collect();
    let live = LIVE_ISOLATED.lock().unwrap();
    names.iter().filter_map(|n| live.get(n)).filter(|(_, at)| now - at <= LIVE_SECONDS).max_by_key(|(_, at)| *at).map(|(v, _)| *v)
}

pub fn host_detail(db: &Db, host: &str) -> rusqlite::Result<Value> {
    let all = inventories(db)?;
    let mut inventory = all.get(host).map(|(_, v)| v.clone()).unwrap_or(Value::Null);
    // the agent's own word from the last minute beats the inventory, which can be 15 minutes old
    if let Some(live) = live_isolated(db, host) {
        if !inventory.is_object() {
            inventory = json!({});
        }
        inventory["isolated"] = json!(live);
    }
    // name the other end of each connection when it is one of our own PCs
    if let Some(list) = inventory["connections"].as_array_mut() {
        for c in list {
            let ip = address_of(c["remote"].as_str().unwrap_or("")).to_string();
            c["remote_ip"] = json!(ip);
            c["remote_host"] = json!(owner(&all, &ip));
        }
    }
    let users = counted(db, "SELECT json_extract(data,'$.user') AS user, json_extract(data,'$.outcome') AS outcome,
        COUNT(*) AS count, MAX(ts) AS last FROM events WHERE host = ?1 AND etype = 'logon' GROUP BY 1, 2 ORDER BY count DESC LIMIT 40", &[host])?;
    let mut sources = counted(db, "SELECT json_extract(data,'$.src_ip') AS ip, json_extract(data,'$.outcome') AS outcome,
        json_extract(data,'$.user') AS user, COUNT(*) AS count, MAX(ts) AS last FROM events WHERE host = ?1 AND etype = 'logon'
        AND COALESCE(json_extract(data,'$.src_ip'),'-') NOT IN ('-','','127.0.0.1','::1') GROUP BY 1, 2, 3 ORDER BY count DESC LIMIT 40", &[host])?;
    for s in &mut sources {
        let ip = s["ip"].as_str().unwrap_or("").to_string();
        s["from_host"] = json!(owner(&all, &ip));
    }
    let types = counted(db, "SELECT etype AS type, COUNT(*) AS count FROM events WHERE host = ?1 GROUP BY 1 ORDER BY 2 DESC", &[host])?;
    let alerts = counted(db, "SELECT id, rule_id, severity, message, status, count, COALESCE(last_ts, ts) AS last FROM alerts
        WHERE host = ?1 ORDER BY (status = 'closed'), last DESC LIMIT 30", &[host])?;
    let agents: Vec<Value> = db.list_agents()?.into_iter().filter(|a| a["host"] == host).collect();
    Ok(json!({
        "host": host, "nick": db.nicknames()?.get(host), "agents": agents,
        "inventory": inventory, "inventory_time": all.get(host).map(|(t, _)| t.clone()), "ips": all.get(host).map(|(_, v)| ips_of(v)),
        "users": users, "sources": sources, "types": types, "alerts": alerts,
    }))
}

pub fn ip_detail(db: &Db, ip: &str) -> rusqlite::Result<Value> {
    let all = inventories(db)?;
    let logons = counted(db, "SELECT host, json_extract(data,'$.user') AS user, json_extract(data,'$.outcome') AS outcome,
        COUNT(*) AS count, MIN(ts) AS first, MAX(ts) AS last FROM events WHERE etype = 'logon' AND json_extract(data,'$.src_ip') = ?1
        GROUP BY 1, 2, 3 ORDER BY count DESC LIMIT 60", &[ip])?;
    let mut connections = Vec::new();
    for (host, (ts, inv)) in &all {
        for c in inv["connections"].as_array().into_iter().flatten() {
            if address_of(c["remote"].as_str().unwrap_or("")) == ip {
                connections.push(json!({"host": host, "process": c["process"], "remote": c["remote"], "seen": ts}));
            }
        }
    }
    Ok(json!({
        "ip": ip, "owner": owner(&all, ip), "public": crate::intel::classify(ip) == Some(crate::intel::Kind::Ip),
        "logons": logons, "connections": connections, "nicks": db.nicknames()?,
    }))
}

/// Only what leads to the incident: for each triggering program its chain of
/// parents and what it started, instead of everything the PC was doing.
pub fn story(db: &Db, host: &str, triggers: &[Value]) -> rusqlite::Result<Value> {
    let conn = db.0.lock().unwrap();
    let row = |r: &rusqlite::Row| -> rusqlite::Result<Value> {
        let data: String = r.get(2)?;
        Ok(json!({"id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "type": "process", "data": serde_json::from_str::<Value>(&data).unwrap_or(Value::Null)}))
    };
    // Windows reuses process ids, so the program path must match too.
    let mut parent = conn.prepare(
        "SELECT id, ts, data FROM events WHERE host = ?1 AND etype = 'process' AND json_extract(data,'$.pid') = ?2
         AND json_extract(data,'$.image') = ?3 AND ts <= ?4 ORDER BY ts DESC, id DESC LIMIT 1",
    )?;
    let mut children = conn.prepare(
        "SELECT id, ts, data FROM events WHERE host = ?1 AND etype = 'process' AND json_extract(data,'$.ppid') = ?2
         AND json_extract(data,'$.parent') = ?3 AND ts >= ?4 AND ts <= strftime('%Y-%m-%dT%H:%M:%S', ?4, '+60 minutes')
         AND json_extract(data,'$.image') NOT LIKE '%\\conhost.exe' ORDER BY ts LIMIT 25",
    )?;
    let mut chain: BTreeMap<i64, Value> = BTreeMap::new();
    let mut hits = Vec::new();
    // newest first: the latest activity is what is being investigated
    let mut programs: Vec<&Value> = triggers.iter().filter(|g| g["type"] == "process").collect();
    programs.sort_by(|a, b| b["first"].as_str().cmp(&a["first"].as_str()));
    for group in programs.into_iter().take(3) {
        let data = &group["data"];
        let (Some(pid), Some(image), Some(ts)) = (data["pid"].as_str(), data["image"].as_str(), group["first"].as_str()) else { continue };
        let Some(start) = parent.query_row(params![host, pid, image, format!("{}~", ts)], row).ok() else { continue };
        hits.push(start["id"].clone());
        // up: who started it, and who started that
        let mut current = start.clone();
        for _ in 0..8 {
            let d = &current["data"];
            let (Some(ppid), Some(path)) = (d["ppid"].as_str(), d["parent"].as_str()) else { break };
            let Some(found) = parent.query_row(params![host, ppid, path, current["ts"].as_str()], row).ok() else { break };
            if chain.insert(found["id"].as_i64().unwrap_or(0), found.clone()).is_some() {
                break;
            }
            current = found;
        }
        // down: what it started
        let mut waiting = vec![start];
        while let Some(node) = waiting.pop() {
            let d = node["data"].clone();
            let id = node["id"].as_i64().unwrap_or(0);
            let since = node["ts"].as_str().unwrap_or("").to_string();
            chain.insert(id, node);
            if chain.len() >= 40 {
                break;
            }
            let (Some(pid), Some(image)) = (d["pid"].as_str(), d["image"].as_str()) else { continue };
            for child in children.query_map(params![host, pid, image, since], row)? {
                let child = child?;
                if !chain.contains_key(&child["id"].as_i64().unwrap_or(0)) {
                    waiting.push(child);
                }
            }
        }
    }
    // names those programs looked up (only PCs with Sysmon report this)
    let mut lookups: Vec<Value> = Vec::new();
    let mut dns = conn.prepare(
        "SELECT DISTINCT json_extract(data,'$.query') FROM events WHERE host = ?1 AND etype = 'dns' AND json_extract(data,'$.image') = ?2
         AND ts >= strftime('%Y-%m-%dT%H:%M:%S', ?3, '-1 minutes') AND ts <= strftime('%Y-%m-%dT%H:%M:%S', ?3, '+5 minutes') LIMIT 15",
    )?;
    for node in chain.values() {
        for name in dns.query_map(params![host, node["data"]["image"].as_str(), node["ts"].as_str()], |r| r.get::<_, String>(0))? {
            let found = json!({"program": node["data"]["image"], "query": name?});
            if !lookups.contains(&found) {
                lookups.push(found);
            }
        }
    }
    // did any of the failing accounts get in from the same place?
    let mut got_in = Vec::new();
    let mut ok = conn.prepare(
        "SELECT COUNT(*), MAX(ts) FROM events WHERE host = ?1 AND etype = 'logon' AND json_extract(data,'$.outcome') = 'success'
         AND json_extract(data,'$.user') = ?2 AND json_extract(data,'$.src_ip') = ?3",
    )?;
    let mut asked = std::collections::BTreeSet::new();
    for g in triggers.iter().filter(|g| g["type"] == "logon").take(50) {
        let (Some(user), Some(ip)) = (g["data"]["user"].as_str(), g["data"]["src_ip"].as_str()) else { continue };
        if asked.insert((user.to_string(), ip.to_string())) {
            let (n, last): (i64, Option<String>) = ok.query_row(params![host, user, ip], |r| Ok((r.get(0)?, r.get(1)?)))?;
            got_in.push(json!({"user": user, "ip": ip, "successes": n, "last": last}));
        }
    }
    let chain: Vec<Value> = chain.into_values().collect();
    Ok(json!({"chain": chain, "hits": hits, "lookups": lookups, "logons": got_in}))
}

/// Trees for the programs a log search found. A match that was started by
/// another match belongs to that one's tree, so only the topmost are used.
pub fn chains(db: &Db, ids: &[i64]) -> rusqlite::Result<Vec<Value>> {
    let mut found: Vec<(String, String, Value)> = Vec::new();
    {
        let conn = db.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT host, ts, data FROM events WHERE id = ?1 AND etype = 'process'")?;
        for id in ids.iter().take(300) {
            if let Ok(row) = stmt.query_row(params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))) {
                found.push((row.0, row.1, serde_json::from_str(&row.2).unwrap_or(Value::Null)));
            }
        }
    }
    let started: std::collections::HashSet<String> =
        found.iter().map(|(h, _, d)| format!("{}|{}|{}", h, d["pid"], d["image"])).collect();
    let mut top: Vec<&(String, String, Value)> =
        found.iter().filter(|(h, _, d)| !started.contains(&format!("{}|{}|{}", h, d["ppid"], d["parent"]))).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    let mut out = Vec::new();
    for (host, ts, data) in top.into_iter().take(3) {
        let trigger = json!({"type": "process", "first": ts, "data": data});
        let mut tree = story(db, host, std::slice::from_ref(&trigger))?;
        tree["host"] = json!(host);
        out.push(tree);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn story_keeps_only_the_chain_that_matters() {
        let db = Db::open(":memory:").unwrap();
        let add = |s: u32, image: &str, parent: &str, pid: &str, ppid: &str| {
            let d = json!({"image": image, "parent": parent, "pid": pid, "ppid": ppid});
            db.insert_event(&format!("2099-01-01T00:00:{:02}Z", s), "h", "process", &d.to_string()).unwrap();
        };
        add(1, "outlook.exe", "explorer.exe", "0x1", "0x0");
        add(2, "browser.exe", "outlook.exe", "0x2", "0x1");
        add(3, "scam.exe", "browser.exe", "0x3", "0x2");
        add(4, "cmd.exe", "scam.exe", "0x4", "0x3");
        add(5, "unrelated.exe", "services.exe", "0x9", "0x8");
        add(6, "C:\\w\\conhost.exe", "cmd.exe", "0x5", "0x4");
        let trigger = json!({"type": "process", "first": "2099-01-01T00:00:03Z", "data": {"image": "scam.exe", "pid": "0x3"}});
        let s = story(&db, "h", &[trigger]).unwrap();
        let names: Vec<&str> = s["chain"].as_array().unwrap().iter().map(|e| e["data"]["image"].as_str().unwrap()).collect();
        assert_eq!(names, ["outlook.exe", "browser.exe", "scam.exe", "cmd.exe"]);
        assert_eq!(s["hits"].as_array().unwrap().len(), 1);
        // a search that finds scam.exe and what it started gives one tree, from scam.exe
        let ids: Vec<i64> = db.search_events(50, None, None, Some("scam.exe"), None).unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect();
        let trees = chains(&db, &ids).unwrap();
        assert_eq!(trees.len(), 1);
        assert_eq!(trees[0]["chain"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn groups_repeats_and_links_pcs_by_address() {
        let ev = |ts: &str, user: &str| json!({"ts": ts, "host": "a", "type": "logon", "data": {"ts": ts, "user": user}});
        let g = group(&[ev("1", "x"), ev("2", "x"), ev("3", "y")]);
        assert_eq!(g.len(), 2);
        assert_eq!((g[0]["count"].as_u64(), g[0]["last"].as_str()), (Some(2), Some("2")));
        assert_eq!(address_of("[fe80::1]:445"), "fe80::1");
        assert_eq!(address_of("10.0.0.2:80"), "10.0.0.2");

        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "k").unwrap();
        db.add_agent("2", "agent-b", "k2").unwrap();
        store_inventory(&db, "agent-a", &json!({"host": "A", "os": "Windows", "network": [{"ips": ["10.0.0.1"]}],
            "connections": [{"remote": "10.0.0.2:445", "process": "System"}]}), "t").unwrap();
        store_inventory(&db, "agent-b", &json!({"host": "B", "network": [{"ips": ["10.0.0.2"]}]}), "t").unwrap();
        db.insert_event("2099-01-01T00:00:00Z", "A", "logon", r#"{"src_ip":"10.0.0.2","user":"carol","outcome":"failure"}"#).unwrap();
        assert_eq!(entities(&db).unwrap().as_array().unwrap().len(), 2);
        let a = host_detail(&db, "A").unwrap();
        assert_eq!(a["inventory"]["connections"][0]["remote_host"], "B");
        assert_eq!(a["sources"][0]["from_host"], "B");
        let ip = ip_detail(&db, "10.0.0.2").unwrap();
        assert_eq!(ip["owner"], "B");
        assert_eq!(ip["logons"][0]["count"], 1);
        assert_eq!(ip["connections"][0]["host"], "A");
    }
}
