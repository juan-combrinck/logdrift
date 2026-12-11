use rusqlite::{params, Connection};
use std::sync::Mutex;

/// The connection (one at a time: every query waits its turn) and the last answer of `hosts()`, which has to count
/// every event and is asked for by every dashboard page every 10 seconds.
pub struct Db(pub Mutex<Connection>, Mutex<Option<(std::time::Instant, Vec<serde_json::Value>)>>);

/// How long `hosts()` may repeat its last answer. The counts are for display; a few seconds old is fine.
const HOSTS_FRESH: std::time::Duration = std::time::Duration::from_secs(20);

impl Db {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS agents (
                id       TEXT PRIMARY KEY,
                name     TEXT NOT NULL,
                key      TEXT NOT NULL UNIQUE,
                enabled  INTEGER NOT NULL DEFAULT 1,
                last_seen TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                ts       TEXT NOT NULL,
                host     TEXT NOT NULL,
                etype    TEXT NOT NULL,
                data     TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(etype);
            -- with ~1 million events, counting per computer or looking at one computer's logons/types without these
            -- scans the whole table (2-3 s each time, with every other request waiting behind it)
            CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, ts);
            CREATE INDEX IF NOT EXISTS idx_events_host_etype ON events(host, etype);
            CREATE TABLE IF NOT EXISTS alerts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        TEXT NOT NULL,
                rule_id   TEXT NOT NULL,
                severity  TEXT NOT NULL,
                host      TEXT NOT NULL,
                message   TEXT NOT NULL,
                event_id  INTEGER,
                ack       INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
            "#,
        )?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS alert_events (alert_id INTEGER NOT NULL, event_id INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_alert_events ON alert_events(alert_id);
            CREATE INDEX IF NOT EXISTS idx_alert_events_ev ON alert_events(event_id);
            CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL, ts TEXT NOT NULL, text TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS nicknames (host TEXT PRIMARY KEY, nick TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS inventory (host TEXT PRIMARY KEY, ts TEXT NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, who TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS vt_cache (indicator TEXT PRIMARY KEY, ts INTEGER NOT NULL, result TEXT NOT NULL);
            "#,
        )?;
        for column in [
            "status TEXT NOT NULL DEFAULT 'new'",
            "verdict TEXT NOT NULL DEFAULT ''",
            "count INTEGER NOT NULL DEFAULT 1",
            "last_ts TEXT",
        ] {
            // Fails harmlessly when the column already exists.
            let _ = conn.execute(&format!("ALTER TABLE alerts ADD COLUMN {}", column), []);
        }
        // which computer each agent key is running on; fails harmlessly if present
        let _ = conn.execute("ALTER TABLE agents ADD COLUMN host TEXT", []);
        for column in ["version TEXT", "update_state TEXT", "arch TEXT"] {
            let _ = conn.execute(&format!("ALTER TABLE agents ADD COLUMN {}", column), []);
        }
        conn.execute("UPDATE alerts SET status = 'closed' WHERE ack = 1 AND status = 'new'", [])?;
        Ok(Db(Mutex::new(conn), Mutex::new(None)))
    }

    pub fn insert_event(&self, ts: &str, host: &str, etype: &str, data: &str) -> rusqlite::Result<i64> {
        let conn = self.0.lock().unwrap();
        conn.execute(
            "INSERT INTO events (ts, host, etype, data) VALUES (?1, ?2, ?3, ?4)",
            params![ts, host, etype, data],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Records a detection. A repeat of the same rule on the same host within
    /// an hour is added to the open incident instead of creating a new one.
    /// Returns true only when a new incident was created.
    pub fn raise_alert(&self, ts: &str, rule_id: &str, severity: &str, host: &str, message: &str, event_id: i64) -> rusqlite::Result<bool> {
        let conn = self.0.lock().unwrap();
        let existing: Option<i64> = conn
            .query_row(
                "SELECT id FROM alerts WHERE rule_id = ?1 AND host = ?2 AND message = ?4 AND status != 'closed'
                 AND COALESCE(last_ts, ts) >= strftime('%Y-%m-%dT%H:%M:%SZ', ?3, '-60 minutes')
                 ORDER BY id DESC LIMIT 1",
                params![rule_id, host, ts, message],
                |r| r.get(0),
            )
            .ok();
        let (alert_id, created) = match existing {
            Some(id) => {
                conn.execute("UPDATE alerts SET count = count + 1, last_ts = ?1 WHERE id = ?2", params![ts, id])?;
                (id, false)
            }
            None => {
                conn.execute(
                    "INSERT INTO alerts (ts, rule_id, severity, host, message, event_id, last_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?1)",
                    params![ts, rule_id, severity, host, message, event_id],
                )?;
                (conn.last_insert_rowid(), true)
            }
        };
        conn.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?1, ?2)", params![alert_id, event_id])?;
        Ok(created)
    }

    pub fn check_agent_key(&self, key: &str) -> Option<String> {
        let conn = self.0.lock().unwrap();
        conn.query_row(
            "SELECT name FROM agents WHERE key = ?1 AND enabled = 1",
            params![key],
            |r| r.get::<_, String>(0),
        )
        .ok()
    }

    pub fn touch_agent(&self, name: &str, ts: &str) {
        let conn = self.0.lock().unwrap();
        let _ = conn.execute(
            "UPDATE agents SET last_seen = ?1 WHERE name = ?2",
            params![ts, name],
        );
    }

    pub fn set_agent_host(&self, name: &str, host: &str) {
        let conn = self.0.lock().unwrap();
        let _ = conn.execute("UPDATE agents SET host = ?1 WHERE name = ?2", params![host, name]);
    }

    /// An empty nickname removes it.
    pub fn set_nickname(&self, host: &str, nick: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap();
        let nick: String = nick.trim().chars().take(40).collect();
        if nick.is_empty() {
            conn.execute("DELETE FROM nicknames WHERE host = ?1", params![host])?;
        } else {
            conn.execute("INSERT OR REPLACE INTO nicknames (host, nick) VALUES (?1, ?2)", params![host, nick])?;
        }
        *self.1.lock().unwrap() = None; // a new name shows at once
        Ok(())
    }

    pub fn set_agent_version(&self, name: &str, version: &str, state: &str, arch: &str) {
        let conn = self.0.lock().unwrap();
        let _ = conn.execute("UPDATE agents SET version = ?1, update_state = ?2, arch = ?3 WHERE name = ?4", params![version, state, arch, name]);
    }

    pub fn kv_get(&self, key: &str) -> Option<String> {
        let conn = self.0.lock().unwrap();
        conn.query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| r.get(0)).ok()
    }

    pub fn kv_set(&self, key: &str, value: &str) {
        let conn = self.0.lock().unwrap();
        let _ = conn.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2)", params![key, value]);
    }

    pub fn nicknames(&self) -> rusqlite::Result<std::collections::BTreeMap<String, String>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT host, nick FROM nicknames")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    pub fn add_agent(&self, id: &str, name: &str, key: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap();
        conn.execute(
            "INSERT INTO agents (id, name, key, enabled) VALUES (?1, ?2, ?3, 1)",
            params![id, name, key],
        )?;
        Ok(())
    }

    pub fn search_events(
        &self,
        limit: i64,
        host: Option<&str>,
        etype: Option<&str>,
        q: Option<&str>,
        hours: Option<i64>,
    ) -> rusqlite::Result<Vec<serde_json::Value>> {
        let mut sql = String::from("SELECT id, ts, host, etype, data FROM events WHERE 1=1");
        let mut args: Vec<String> = Vec::new();
        if let Some(h) = host.filter(|s| !s.is_empty()) {
            sql.push_str(" AND host = ?");
            args.push(h.to_string());
        }
        if let Some(t) = etype.filter(|s| !s.is_empty()) {
            sql.push_str(" AND etype = ?");
            args.push(t.to_string());
        }
        if let Some(h) = hours.filter(|h| *h > 0) {
            sql.push_str(" AND ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)");
            args.push(format!("-{} hours", h));
        }
        for term in parse_query(q.unwrap_or("")) {
            let not = if term.negate { "NOT " } else { "" };
            if term.field.as_deref() == Some("is") && term.value == "flagged" {
                sql.push_str(&format!(" AND id {}IN (SELECT event_id FROM alert_events)", not));
                continue;
            }
            match term.field {
                // field names are restricted to letters and underscores by parse_query
                Some(f) => {
                    sql.push_str(&format!(" AND {}(COALESCE(json_extract(data, '$.{}'), '') LIKE ?)", not, f));
                    args.push(format!("%{}%", term.value));
                }
                None => {
                    sql.push_str(&format!(" AND {}(data LIKE ?)", not));
                    // the stored JSON writes one backslash as two
                    args.push(format!("%{}%", term.value.replace('\\', "\\\\")));
                }
            }
        }
        sql.push_str(&format!(" ORDER BY ts DESC, id DESC LIMIT {}", limit.clamp(1, 2000)));
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), event_row)?;
        rows.collect()
    }

    /// Marks each event that belongs to an incident with the highest severity.
    pub fn annotate(&self, events: &mut [serde_json::Value]) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT a.severity FROM alert_events e JOIN alerts a ON a.id = e.alert_id WHERE e.event_id = ?1
             ORDER BY CASE a.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END LIMIT 1",
        )?;
        for event in events {
            let Some(id) = event["id"].as_i64() else { continue };
            if let Ok(severity) = stmt.query_row(params![id], |r| r.get::<_, String>(0)) {
                event["flag"] = serde_json::json!(severity);
            }
        }
        Ok(())
    }

    /// Everything needed to investigate one incident.
    pub fn alert_detail(&self, id: i64) -> rusqlite::Result<serde_json::Value> {
        let conn = self.0.lock().unwrap();
        let sql = format!("SELECT {} FROM alerts WHERE id = ?1", ALERT_COLUMNS);
        let alert = conn.query_row(&sql, params![id], alert_row)?;
        let host = alert["host"].as_str().unwrap_or("").to_string();

        let mut stmt = conn.prepare(
            "SELECT id, ts, host, etype, data FROM events WHERE id IN
             (SELECT event_id FROM alert_events WHERE alert_id = ?1
              UNION SELECT event_id FROM alerts WHERE id = ?1)
             ORDER BY ts LIMIT 5000",
        )?;
        let events: Vec<serde_json::Value> = stmt.query_map(params![id], event_row)?.collect::<rusqlite::Result<_>>()?;

        // What else happened on that host five minutes either side.
        let anchor = events.last().and_then(|e| e["ts"].as_str()).unwrap_or("").to_string();
        let mut stmt = conn.prepare(
            "SELECT id, ts, host, etype, data FROM events WHERE host = ?1
             AND ts >= strftime('%Y-%m-%dT%H:%M:%S', ?2, '-5 minutes')
             AND ts <= strftime('%Y-%m-%dT%H:%M:%S', ?2, '+5 minutes')
             ORDER BY ts LIMIT 3000",
        )?;
        let timeline: Vec<serde_json::Value> = stmt.query_map(params![host, anchor], event_row)?.collect::<rusqlite::Result<_>>()?;

        let sql = format!("SELECT {} FROM alerts WHERE host = ?1 AND id != ?2 ORDER BY id DESC LIMIT 20", ALERT_COLUMNS);
        let mut stmt = conn.prepare(&sql)?;
        let related: Vec<serde_json::Value> = stmt.query_map(params![host, id], alert_row)?.collect::<rusqlite::Result<_>>()?;

        let mut stmt = conn.prepare("SELECT ts, text FROM notes WHERE alert_id = ?1 ORDER BY id")?;
        let notes: Vec<serde_json::Value> = stmt
            .query_map(params![id], |r| Ok(serde_json::json!({"ts": r.get::<_, String>(0)?, "text": r.get::<_, String>(1)?})))?
            .collect::<rusqlite::Result<_>>()?;

        let (events, timeline) = (crate::entity::group(&events), crate::entity::group(&timeline));
        Ok(serde_json::json!({"alert": alert, "events": events, "timeline": timeline, "related": related, "notes": notes}))
    }

    /// Updates status / verdict and optionally appends a note. Every status
    /// change is itself recorded as a note, so there is a history.
    pub fn update_alert(&self, id: i64, status: Option<&str>, verdict: Option<&str>, note: Option<&str>, ts: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap();
        let log = |text: String| conn.execute("INSERT INTO notes (alert_id, ts, text) VALUES (?1, ?2, ?3)", params![id, ts, text]);
        if let Some(s) = status.filter(|s| ["new", "investigating", "escalated", "closed"].contains(s)) {
            conn.execute("UPDATE alerts SET status = ?1, ack = ?2 WHERE id = ?3", params![s, (s == "closed") as i64, id])?;
            log(format!("Status set to {}", s))?;
        }
        if let Some(v) = verdict.filter(|v| ["", "true positive", "false positive", "expected activity"].contains(v)) {
            conn.execute("UPDATE alerts SET verdict = ?1 WHERE id = ?2", params![v, id])?;
            log(format!("Verdict set to {}", if v.is_empty() { "none" } else { v }))?;
        }
        if let Some(n) = note.map(str::trim).filter(|n| !n.is_empty()) {
            log(n.chars().take(2000).collect())?;
        }
        Ok(())
    }

    /// Closes every open "agent stopped reporting" ticket, single or grouped. Only those:
    /// it does not touch agents, the silence check or any other rule, so a PC that is still
    /// quiet is not re-reported. Returns how many tickets it closed.
    pub fn close_agent_silent(&self, ts: &str) -> rusqlite::Result<usize> {
        let conn = self.0.lock().unwrap();
        let ids: Vec<i64> = {
            let mut stmt = conn.prepare("SELECT id FROM alerts WHERE rule_id = 'agent-silent' AND status != 'closed'")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<i64>>>()?
        };
        let tx = conn.unchecked_transaction()?;
        for id in &ids {
            tx.execute("UPDATE alerts SET status = 'closed', ack = 1 WHERE id = ?1", params![id])?;
            tx.execute(
                "INSERT INTO notes (alert_id, ts, text) VALUES (?1, ?2, ?3)",
                params![id, ts, "Status set to closed (cleared in bulk with Clear agent arguments)"],
            )?;
        }
        tx.commit()?;
        Ok(ids.len())
    }

    /// Deletes events older than `days`, keeping any that belong to an incident.
    pub fn purge_events(&self, days: i64) -> rusqlite::Result<usize> {
        let conn = self.0.lock().unwrap();
        conn.execute(
            "DELETE FROM events WHERE ts < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?1)
             AND id NOT IN (SELECT event_id FROM alert_events)
             AND id NOT IN (SELECT event_id FROM alerts WHERE event_id IS NOT NULL)",
            params![format!("-{} days", days)],
        )
    }

    pub fn cached_lookup(&self, indicator: &str, newer_than: i64) -> Option<String> {
        let conn = self.0.lock().unwrap();
        conn.query_row(
            "SELECT result FROM vt_cache WHERE indicator = ?1 AND ts >= ?2",
            params![indicator, newer_than],
            |r| r.get(0),
        )
        .ok()
    }

    pub fn store_lookup(&self, indicator: &str, ts: i64, result: &str) {
        let conn = self.0.lock().unwrap();
        let _ = conn.execute("INSERT OR REPLACE INTO vt_cache (indicator, ts, result) VALUES (?1, ?2, ?3)", params![indicator, ts, result]);
    }

    pub fn hosts(&self) -> rusqlite::Result<Vec<serde_json::Value>> {
        if let Some((at, list)) = self.1.lock().unwrap().as_ref() {
            if at.elapsed() < HOSTS_FRESH {
                return Ok(list.clone());
            }
        }
        let list = self.hosts_now()?;
        *self.1.lock().unwrap() = Some((std::time::Instant::now(), list.clone()));
        Ok(list)
    }

    fn hosts_now(&self) -> rusqlite::Result<Vec<serde_json::Value>> {
        // No JOIN here: with one, SQLite reads every event row (3 s on a million events); counting straight off the
        // (host, ts) index takes about 0.15 s. The nicknames are added afterwards.
        let nicks = self.nicknames()?;
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT host, COUNT(*), MAX(ts) FROM events GROUP BY host")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let host: String = row.get(0)?;
            out.push(serde_json::json!({
                "nick": nicks.get(&host),
                "host": host,
                "events": row.get::<_, i64>(1)?,
                "last_seen": row.get::<_, Option<String>>(2)?,
            }));
        }
        out.sort_by(|a, b| b["last_seen"].as_str().cmp(&a["last_seen"].as_str()));
        Ok(out)
    }

    /// Hourly event counts for the last `hours` hours, oldest first,
    /// including hours with zero events so the chart has no gaps.
    pub fn timeseries(&self, hours: i64) -> rusqlite::Result<Vec<serde_json::Value>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT substr(ts,1,13) AS hr, COUNT(*) FROM events WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?1) GROUP BY hr",
        )?;
        let window = format!("-{} hours", hours);
        let mut rows = stmt.query(params![window])?;
        let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        while let Some(row) = rows.next()? {
            counts.insert(row.get::<_, String>(0)?, row.get::<_, i64>(1)?);
        }
        drop(rows);
        drop(stmt);
        // Build the full hour range so empty hours show as zero, not a gap.
        let now_key: String = conn.query_row("SELECT strftime('%Y-%m-%dT%H', 'now')", [], |r| r.get(0))?;
        let mut out = Vec::new();
        // Walk back `hours` hour-keys from now using SQLite's own date math per step.
        let mut stmt2 = conn.prepare("SELECT strftime('%Y-%m-%dT%H', 'now', ?1)")?;
        for i in (0..hours).rev() {
            let offset = format!("-{} hours", i);
            let key: String = stmt2.query_row(params![offset], |r| r.get(0))?;
            let count = counts.get(&key).copied().unwrap_or(0);
            out.push(serde_json::json!({"hour": key, "count": count}));
        }
        let _ = now_key;
        Ok(out)
    }

    pub fn recent_alerts(&self, limit: i64) -> rusqlite::Result<Vec<serde_json::Value>> {
        let conn = self.0.lock().unwrap();
        let sql = format!("SELECT {} FROM alerts ORDER BY COALESCE(last_ts, ts) DESC, id DESC LIMIT ?1", ALERT_COLUMNS);
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit], alert_row)?;
        rows.collect()
    }

    pub fn list_agents(&self) -> rusqlite::Result<Vec<serde_json::Value>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT a.name, a.enabled, a.last_seen, a.host, n.nick, a.version, a.update_state, a.arch FROM agents a
             LEFT JOIN nicknames n ON n.host = a.host ORDER BY a.last_seen IS NULL, a.name")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(serde_json::json!({
                "name": row.get::<_, String>(0)?,
                "enabled": row.get::<_, i64>(1)? != 0,
                "last_seen": row.get::<_, Option<String>>(2)?,
                "host": row.get::<_, Option<String>>(3)?,
                "nick": row.get::<_, Option<String>>(4)?,
                "version": row.get::<_, Option<String>>(5)?,
                "update_state": row.get::<_, Option<String>>(6)?,
                "arch": row.get::<_, Option<String>>(7)?,
            }));
        }
        Ok(out)
    }

    pub fn stats(&self) -> rusqlite::Result<serde_json::Value> {
        let conn = self.0.lock().unwrap();
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        let alerts: i64 = conn.query_row("SELECT COUNT(*) FROM alerts WHERE status != 'closed' AND rule_id != 'agent-silent' AND NOT (rule_id = 'command-run' AND severity = 'info')", [], |r| r.get(0))?;
        let hosts: i64 = conn.query_row("SELECT COUNT(DISTINCT host) FROM events", [], |r| r.get(0))?;
        Ok(serde_json::json!({"events": events, "open_alerts": alerts, "hosts": hosts}))
    }
}

const ALERT_COLUMNS: &str = "id, ts, rule_id, severity, host, message, ack, status, verdict, count, last_ts";

fn alert_row(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "rule_id": r.get::<_, String>(2)?,
        "severity": r.get::<_, String>(3)?, "host": r.get::<_, String>(4)?, "message": r.get::<_, String>(5)?,
        "ack": r.get::<_, i64>(6)?, "status": r.get::<_, String>(7)?, "verdict": r.get::<_, String>(8)?,
        "count": r.get::<_, i64>(9)?, "last_ts": r.get::<_, Option<String>>(10)?,
    }))
}

fn event_row(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    let data: String = r.get(4)?;
    let data: serde_json::Value = serde_json::from_str(&data).unwrap_or(serde_json::json!({}));
    Ok(serde_json::json!({
        "id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "host": r.get::<_, String>(2)?,
        "type": r.get::<_, String>(3)?, "data": data,
    }))
}

struct Term {
    field: Option<String>,
    value: String,
    negate: bool,
}

/// Splits a search like `user:admin -logon_type:5 "net user"` into terms.
fn parse_query(q: &str) -> Vec<Term> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in q.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => words.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    words.push(cur);

    words
        .into_iter()
        .filter_map(|w| {
            let (negate, w) = match w.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest.to_string()),
                _ => (false, w),
            };
            if w.is_empty() {
                return None;
            }
            // A one-letter prefix is a drive letter (C:\...), not a field name.
            if let Some((f, v)) = w.split_once(':') {
                if f.len() > 1 && !v.starts_with("//") && f.chars().all(|c| c.is_ascii_alphabetic() || c == '_') {
                    return Some(Term { field: Some(f.to_string()), value: v.to_string(), negate });
                }
            }
            Some(Term { field: None, value: w, negate })
        })
        .take(12)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_triage_grouping_and_retention() {
        let db = Db::open(":memory:").unwrap();
        let ev = r#"{"type":"process","image":"C:\\Windows\\cmd.exe","user":"bob"}"#;
        let id = db.insert_event("2020-01-01T00:00:00Z", "pc1", "process", ev).unwrap();
        db.insert_event("2020-01-01T00:00:01Z", "pc1", "logon", r#"{"user":"alice"}"#).unwrap();
        let find = |q: &str| db.search_events(50, None, None, Some(q), None).unwrap().len();
        assert_eq!(find("user:bob"), 1);
        assert_eq!(find("-user:bob"), 1);
        assert_eq!(find(r"C:\Windows\cmd.exe"), 1);
        assert_eq!(find("image:cmd.exe user:alice"), 0);

        let now = "2099-01-01T00:00:00Z";
        assert!(db.raise_alert(now, "r1", "high", "pc1", "m", id).unwrap());
        assert!(!db.raise_alert(now, "r1", "high", "pc1", "m", id).unwrap());
        db.update_alert(1, Some("closed"), Some("false positive"), Some("checked"), now).unwrap();
        let detail = db.alert_detail(1).unwrap();
        assert_eq!(detail["alert"]["count"], 2);
        assert_eq!(detail["alert"]["status"], "closed");
        assert_eq!(detail["notes"].as_array().unwrap().len(), 3);
        assert_eq!(detail["timeline"].as_array().unwrap().len(), 2);

        db.add_agent("i", "agent-a", "k").unwrap();
        db.set_agent_host("agent-a", "pc1");
        db.set_nickname("pc1", "  Front desk ").unwrap();
        assert_eq!(db.list_agents().unwrap()[0]["nick"], "Front desk");
        assert_eq!(db.hosts().unwrap()[0]["nick"], "Front desk");
        db.set_nickname("pc1", "").unwrap();
        assert!(db.hosts().unwrap()[0]["nick"].is_null());

        assert_eq!(find("is:flagged"), 1);
        assert_eq!(find("-is:flagged"), 1);
        let mut marked = db.search_events(50, None, None, Some("is:flagged"), None).unwrap();
        db.annotate(&mut marked).unwrap();
        assert_eq!(marked[0]["flag"], "high");

        // old events go, except the one an incident points at
        assert_eq!(db.purge_events(30).unwrap(), 1);
        assert_eq!(find(""), 1);
    }
}
