//! Agent updates and pushed settings. Agents pull; the server never connects
//! to a PC. Changing anything needs the update password as well as the
//! dashboard key.

use crate::db::Db;
use serde_json::{json, Value};
use sha2::Sha256;
use std::fs;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PASSWORD_PATH: &str = "update.pw";

/// Agents are either 64-bit or 32-bit Windows; each architecture needs its
/// own signed binary, since a program built for one will not run on the
/// other at all (not a security boundary, just reality). Anything other
/// than exactly "x86" is treated as "x64" - the architecture almost every
/// agent is, and the only one that existed before this distinction did.
fn norm_arch(arch: &str) -> &'static str {
    if arch == "x86" { "x86" } else { "x64" }
}

pub fn binary_path(arch: &str) -> String {
    format!("release-{}.bin", norm_arch(arch))
}
const ROUNDS: u32 = 200_000;
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(300);
static FAILURES: Mutex<(u32, Option<Instant>)> = Mutex::new((0, None));

const EVENT_TYPES: [&str; 11] = ["logon", "process", "posh", "new_user", "group_change", "scheduled_task",
    "service_install", "account_lockout", "log_cleared", "file_change", "dns"];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn derive(password: &str, salt: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), ROUNDS, &mut out);
    hex(&out)
}

pub fn set_password(password: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("The password must be at least 8 characters.".into());
    }
    let salt = hex(&rand::random::<[u8; 16]>());
    fs::write(PASSWORD_PATH, format!("{}:{}", salt, derive(password, &salt))).map_err(|e| e.to_string())?;
    crate::restrict_to_owner(PASSWORD_PATH);
    Ok(())
}

pub fn check_password(given: &str) -> Result<(), String> {
    let stored = fs::read_to_string(PASSWORD_PATH).map_err(|_| "No password has been set on the server.".to_string())?;
    let mut failures = FAILURES.lock().unwrap();
    if let Some(since) = failures.1 {
        if since.elapsed() < LOCKOUT {
            return Err("Too many wrong passwords. Wait five minutes.".into());
        }
        *failures = (0, None);
    }
    let (salt, hash) = stored.trim().split_once(':').ok_or("The stored password is damaged.")?;
    if derive(given, salt) == hash {
        *failures = (0, None);
        Ok(())
    } else {
        failures.0 += 1;
        if failures.0 >= MAX_FAILURES {
            failures.1 = Some(Instant::now());
        }
        Err("Wrong password.".into())
    }
}

fn stored(db: &Db, key: &str) -> Value {
    db.kv_get(key).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}

fn targets(entry: &Value, agent: &str) -> bool {
    entry["target"] == "all" || entry["target"] == agent
}

/// What one agent should be told when it asks, for its own architecture.
pub fn offer(db: &Db, agent: &str, arch: &str) -> Value {
    let release = stored(db, "release");
    let settings = stored(db, "settings");
    let variant = &release[norm_arch(arch)];
    json!({
        "release": if targets(&release, agent) && variant.is_object() { json!({"version": variant["version"], "signature": variant["signature"]}) } else { Value::Null },
        "settings": if targets(&settings, agent) { settings["values"].clone() } else { Value::Null },
    })
}

/// Stores a new signed build for one architecture. It is not offered to
/// anyone until pushed from the dashboard: publishing CLEARS the push target (a target left over from
/// an earlier push would otherwise hand the new build to that PC the moment it is uploaded). The other
/// architecture's build (if any) is left as it was.
pub fn publish(db: &Db, password: &str, version: &str, signature: &str, program: &[u8], arch: &str) -> Result<(), String> {
    check_password(password)?;
    let version_ok = !version.is_empty() && version.len() < 20 && version.chars().all(|c| c.is_ascii_digit() || c == '.');
    if !version_ok || signature.len() != 128 || !signature.chars().all(|c| c.is_ascii_hexdigit()) || program.len() < 1000 {
        return Err("That does not look like a signed agent build.".into());
    }
    let arch = norm_arch(arch);
    fs::write(binary_path(arch), program).map_err(|e| e.to_string())?;
    let mut release = stored(db, "release");
    release[arch] = json!({"version": version, "signature": signature});
    release["target"] = Value::Null;
    db.kv_set("release", &release.to_string());
    Ok(())
}

pub fn push(db: &Db, body: &Value) -> Result<(), String> {
    check_password(body["password"].as_str().unwrap_or(""))?;
    let target = body["target"].as_str().unwrap_or("");
    let known = db.list_agents().map_err(|e| e.to_string())?.iter().any(|a| a["name"] == target);
    if target != "all" && !known {
        return Err("Choose a PC.".into());
    }
    match body["what"].as_str() {
        Some("version") => {
            let mut release = stored(db, "release");
            if !release.is_object() {
                return Err("No version has been published yet.".into());
            }
            release["target"] = json!(target);
            db.kv_set("release", &release.to_string());
        }
        Some("settings") => {
            let s = &body["settings"];
            let disabled: Vec<&str> = s["disabled"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).filter(|t| EVENT_TYPES.contains(t)).collect())
                .unwrap_or_default();
            let values = json!({
                "interval": s["interval"].as_u64().map(|v| v.clamp(5, 300)),
                "disabled": disabled,
                "process_logging": s["process_logging"].as_bool(),
            });
            db.kv_set("settings", &json!({"target": target, "values": values}).to_string());
        }
        _ => return Err("Unknown change.".into()),
    }
    Ok(())
}

pub fn overview(db: &Db) -> rusqlite::Result<Value> {
    let release = stored(db, "release");
    Ok(json!({
        "release": if release.is_object() {
            json!({"x64_version": release["x64"]["version"], "x86_version": release["x86"]["version"], "target": release["target"]})
        } else { Value::Null },
        "settings": stored(db, "settings"),
        "password_set": fs::metadata(PASSWORD_PATH).is_ok(),
        "event_types": EVENT_TYPES,
        "agents": db.list_agents()?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_targeted_agents_are_offered_changes() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "k1").unwrap();
        assert!(offer(&db, "agent-a", "x64")["release"].is_null());
        db.kv_set("release", r#"{"x64":{"version":"0.3.0","signature":"s"},"target":null}"#);
        assert!(offer(&db, "agent-a", "x64")["release"].is_null());
        db.kv_set("release", r#"{"x64":{"version":"0.3.0","signature":"s"},"target":"agent-a"}"#);
        assert_eq!(offer(&db, "agent-a", "x64")["release"]["version"], "0.3.0");
        assert!(offer(&db, "agent-b", "x64")["release"].is_null());
        // a 32-bit agent is not offered the 64-bit build, even when targeted
        assert!(offer(&db, "agent-a", "x86")["release"].is_null());
        db.kv_set("release", r#"{"x64":{"version":"0.3.0","signature":"s"},"x86":{"version":"0.3.0","signature":"t"},"target":"agent-a"}"#);
        assert_eq!(offer(&db, "agent-a", "x86")["release"]["signature"], "t");
        db.kv_set("settings", r#"{"target":"all","values":{"interval":30}}"#);
        assert_eq!(offer(&db, "agent-b", "x64")["settings"]["interval"], 30);
    }
}
