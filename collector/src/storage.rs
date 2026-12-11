//! How full the server is, and when old logs are deleted. Two limits, whichever
//! is reached first: an age in days, and a size for the log database.
//!
//! Logs are removed oldest-first to make room; the database is never emptied.

use crate::db::Db;
use rusqlite::params;
use serde_json::{json, Value};
use std::process::Command;

pub const DEFAULT_MAX_GB: u64 = 200;
pub const DEFAULT_DAYS: i64 = 30;
const GB: u64 = 1024 * 1024 * 1024;
/// Delete in small steps so agents can keep sending while it runs.
const BATCH: i64 = 5000;
/// Never let logs fill the disk, whatever the limit says.
const MIN_DISK_FREE: u64 = 10 * GB;

pub fn policy(db: &Db) -> (u64, i64) {
    let v: Value = db.kv_get("retention").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
    (v["max_gb"].as_u64().unwrap_or(DEFAULT_MAX_GB), v["days"].as_i64().unwrap_or(DEFAULT_DAYS))
}

pub fn set_policy(db: &Db, max_gb: u64, days: i64) -> Result<(), String> {
    if !(1..=2000).contains(&max_gb) || !(1..=730).contains(&days) {
        return Err("Size must be 1 to 2000 GB and age 1 to 730 days.".into());
    }
    if let Some((total, _)) = disk() {
        if max_gb * GB > total {
            return Err(format!("The disk is only {} GB.", total / GB));
        }
    }
    db.kv_set("retention", &json!({"max_gb": max_gb, "days": days}).to_string());
    Ok(())
}

/// (total, available) bytes of the disk holding the database.
fn disk() -> Option<(u64, u64)> {
    let out = Command::new("df").args(["-B1", "--output=size,avail", "."]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut numbers = text.lines().nth(1)?.split_whitespace().map(|n| n.parse::<u64>().ok());
    Some((numbers.next()??, numbers.next()??))
}

/// Space the stored data occupies. Deleted rows leave free pages inside the
/// file that new logs reuse, so those are not counted.
fn used_bytes(db: &Db) -> rusqlite::Result<u64> {
    let conn = db.0.lock().unwrap();
    let read = |p: &str| conn.query_row(&format!("PRAGMA {}", p), [], |r| r.get::<_, i64>(0));
    Ok(((read("page_count")? - read("freelist_count")?) * read("page_size")?).max(0) as u64)
}

fn delete_oldest(db: &Db, keep_incident_events: bool, limit: i64) -> rusqlite::Result<usize> {
    let conn = db.0.lock().unwrap();
    let filter = if keep_incident_events { "WHERE id NOT IN (SELECT event_id FROM alert_events)" } else { "" };
    conn.execute(&format!("DELETE FROM events WHERE id IN (SELECT id FROM events {} ORDER BY id LIMIT ?1)", filter), params![limit])
}

/// Removes the oldest events until the data fits. Events behind incidents are
/// kept for as long as there is anything else to remove.
fn shrink_to(db: &Db, max_bytes: u64, batch: i64) -> rusqlite::Result<usize> {
    if used_bytes(db)? <= max_bytes {
        return Ok(0);
    }
    // go a bit under, so this does not run again at once
    let target = max_bytes / 10 * 9;
    let mut removed = 0;
    while used_bytes(db)? > target {
        let mut n = delete_oldest(db, true, batch)?;
        if n == 0 {
            n = delete_oldest(db, false, batch)?;
        }
        if n == 0 {
            break;
        }
        removed += n;
    }
    Ok(removed)
}

pub fn cleanup(db: &Db, now: &str) -> rusqlite::Result<()> {
    let (max_gb, days) = policy(db);
    let mut removed = db.purge_events(days)?;
    let mut limit = max_gb * GB;
    if let Some((_, free)) = disk() {
        if free < MIN_DISK_FREE {
            limit = limit.min(used_bytes(db)?.saturating_sub(MIN_DISK_FREE - free));
        }
    }
    removed += shrink_to(db, limit, BATCH)?;
    if removed > 0 {
        println!("cleanup: removed {} old event(s)", removed);
        db.kv_set("last_cleanup", &json!({"time": now, "removed": removed}).to_string());
    }
    Ok(())
}

pub fn overview(db: &Db) -> rusqlite::Result<Value> {
    let (max_gb, days) = policy(db);
    let used = used_bytes(db)?;
    let last: Value = db.kv_get("last_cleanup").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
    let (events, oldest, per_day) = {
        let conn = db.0.lock().unwrap();
        let (events, oldest) = conn.query_row("SELECT COUNT(*), MIN(ts) FROM events", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)))?;
        let per_day: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-1 day')", [], |r| r.get(0))?;
        (events, oldest, per_day)
    };
    let disk = disk();
    Ok(json!({
        "used": used, "limit": max_gb * GB, "max_gb": max_gb, "days": days,
        "disk_total": disk.map(|d| d.0), "disk_free": disk.map(|d| d.1),
        "events": events, "oldest": oldest, "events_last_day": per_day, "last_cleanup": last,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_oldest_first_and_spares_incident_events() {
        let db = Db::open(":memory:").unwrap();
        let data = format!(r#"{{"x":"{}"}}"#, "a".repeat(2000));
        let first = db.insert_event("2099-01-01T00:00:00Z", "h", "logon", &data).unwrap();
        for _ in 0..500 {
            db.insert_event("2099-01-01T00:00:01Z", "h", "logon", &data).unwrap();
        }
        db.raise_alert("2099-01-01T00:00:00Z", "r", "low", "h", "m", first).unwrap();
        let before = used_bytes(&db).unwrap();
        assert_eq!(shrink_to(&db, before * 2, 20).unwrap(), 0);
        let removed = shrink_to(&db, before / 2, 20).unwrap();
        assert!(removed > 100 && removed < 500, "{}", removed);
        assert!(used_bytes(&db).unwrap() <= before / 2);
        let left = db.search_events(2000, None, None, None, None).unwrap();
        assert!(left.iter().any(|e| e["id"] == first));

        assert_eq!(policy(&db), (DEFAULT_MAX_GB, DEFAULT_DAYS));
        db.kv_set("retention", r#"{"max_gb":5,"days":14}"#);
        assert_eq!(policy(&db), (5, 14));
        assert!(set_policy(&db, 0, 14).is_err());
        assert!(set_policy(&db, 5, 0).is_err());
    }
}
