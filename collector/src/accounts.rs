//! Personal logins, a record of who changed what, and backups.

use crate::db::Db;
use rusqlite::params;
use serde_json::{json, Value};
use sha2::Sha256;

const USERS: &str = "users";
const ROUNDS: u32 = 200_000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn derive(password: &str, salt: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), ROUNDS, &mut out);
    hex(&out)
}

fn users(db: &Db) -> serde_json::Map<String, Value> {
    db.kv_get(USERS).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn names(db: &Db) -> Vec<String> {
    users(db).keys().cloned().collect()
}

/// Adds a person, or changes their password.
pub fn set_user(db: &Db, name: &str, password: &str) -> Result<(), String> {
    let name = name.trim().to_lowercase();
    if name.is_empty() || name.len() > 40 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err("Use letters, numbers, dot, dash or underscore for the name.".into());
    }
    if password.chars().count() < 8 {
        return Err("The password must be at least 8 characters.".into());
    }
    let salt = hex(&rand::random::<[u8; 16]>());
    let mut all = users(db);
    all.insert(name, json!(format!("{}:{}", salt, derive(password, &salt))));
    db.kv_set(USERS, &Value::Object(all).to_string());
    Ok(())
}

pub fn delete_user(db: &Db, name: &str) -> Result<(), String> {
    let mut all = users(db);
    if all.remove(name).is_none() {
        return Err("No such person.".into());
    }
    db.kv_set(USERS, &Value::Object(all).to_string());
    crate::auth::forget(db, name);
    Ok(())
}

pub fn password_matches(db: &Db, name: &str, password: &str) -> bool {
    users(db)
        .get(name)
        .and_then(|v| v.as_str())
        .and_then(|s| s.split_once(':'))
        .map(|(salt, hash)| derive(password, salt) == hash)
        .unwrap_or(false)
}

pub fn record(db: &Db, now: &str, who: &str, action: &str, detail: &str) {
    let conn = db.0.lock().unwrap();
    let detail: String = detail.chars().take(300).collect();
    let _ = conn.execute("INSERT INTO audit (ts, who, action, detail) VALUES (?1, ?2, ?3, ?4)", params![now, who, action, detail]);
}

pub fn history(db: &Db) -> rusqlite::Result<Vec<Value>> {
    let conn = db.0.lock().unwrap();
    let mut stmt = conn.prepare("SELECT ts, who, action, detail FROM audit ORDER BY id DESC LIMIT 200")?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({"ts": r.get::<_, String>(0)?, "who": r.get::<_, String>(1)?, "action": r.get::<_, String>(2)?, "detail": r.get::<_, String>(3)?}))
    })?;
    rows.collect()
}

/// A copy of everything that cannot be recreated: settings, rules, logins,
/// agent keys, incidents with their events and notes. Not the bulk of the logs.
pub fn backup(db: &Db, path: &str) -> rusqlite::Result<()> {
    let _ = std::fs::remove_file(path);
    let conn = db.0.lock().unwrap();
    conn.execute("ATTACH DATABASE ?1 AS copy", params![path])?;
    let result = conn.execute_batch(
        "CREATE TABLE copy.agents AS SELECT * FROM main.agents;
         CREATE TABLE copy.kv AS SELECT * FROM main.kv;
         CREATE TABLE copy.nicknames AS SELECT * FROM main.nicknames;
         CREATE TABLE copy.alerts AS SELECT * FROM main.alerts;
         CREATE TABLE copy.alert_events AS SELECT * FROM main.alert_events;
         CREATE TABLE copy.notes AS SELECT * FROM main.notes;
         CREATE TABLE copy.audit AS SELECT * FROM main.audit;
         CREATE TABLE copy.events AS SELECT * FROM main.events WHERE id IN (SELECT event_id FROM main.alert_events) LIMIT 50000;",
    );
    conn.execute("DETACH DATABASE copy", [])?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_audit_and_backup() {
        let db = Db::open(":memory:").unwrap();
        assert!(set_user(&db, "bad name", "longenough").is_err());
        assert!(set_user(&db, "Alice", "short").is_err());
        set_user(&db, "Alice", "correct horse").unwrap();
        assert!(password_matches(&db, "alice", "correct horse") && !password_matches(&db, "alice", "wrong password"));
        delete_user(&db, "alice").unwrap();
        assert!(!password_matches(&db, "alice", "correct horse"));

        record(&db, "t", "alice", "rule added", "x");
        assert_eq!(history(&db).unwrap()[0]["who"], "alice");

        let path = std::env::temp_dir().join(format!("logdrift-backup-test-{}.db", std::process::id()));
        let path = path.to_str().unwrap();
        backup(&db, path).unwrap();
        let copy = rusqlite::Connection::open(path).unwrap();
        assert_eq!(copy.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        drop(copy);
        std::fs::remove_file(path).unwrap();
    }
}
