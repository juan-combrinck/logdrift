//! Watches a few places that attackers use to stay on a PC, and reports files
//! that appear, change or disappear. Read-only; compares size and change time.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const STATE: &str = "files.json";
const LIMIT: usize = 2000;

type Snapshot = BTreeMap<String, (u64, u64)>;

fn watched() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    out.push(PathBuf::from(&root).join(r"System32\drivers\etc\hosts"));
    if let Ok(data) = std::env::var("ProgramData") {
        out.push(PathBuf::from(data).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    let users = PathBuf::from(format!(r"{}\Users", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())));
    for user in fs::read_dir(users).into_iter().flatten().flatten() {
        out.push(user.path().join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    out
}

fn add(path: &Path, into: &mut Snapshot, depth: u8) {
    if into.len() >= LIMIT {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_file() {
        let changed = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        into.insert(path.to_string_lossy().into_owned(), (meta.len(), changed));
    } else if meta.is_dir() && depth < 2 {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            add(&entry.path(), into, depth + 1);
        }
    }
}

fn snapshot(paths: &[PathBuf]) -> Snapshot {
    let mut out = Snapshot::new();
    for p in paths {
        add(p, &mut out, 0);
    }
    out
}

fn differences(old: &Snapshot, new: &Snapshot) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for (path, state) in new {
        match old.get(path) {
            None => out.push((path.clone(), "added")),
            Some(before) if before != state => out.push((path.clone(), "changed")),
            _ => {}
        }
    }
    out.extend(old.keys().filter(|p| !new.contains_key(*p)).map(|p| (p.clone(), "removed")));
    out
}

/// ISO time now, without a date library: Windows events use the same shape.
pub fn now() -> String {
    let secs = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    let r = secs.rem_euclid(86_400);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, r / 3600, r % 3600 / 60, r % 60)
}

/// Compares with last time. The very first run only records what is there.
pub fn check(host: &str) -> Vec<serde_json::Value> {
    let new = snapshot(&watched());
    let old: Option<Snapshot> = fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok());
    if let Ok(s) = serde_json::to_string(&new) {
        let _ = fs::write(STATE, s);
    }
    let Some(old) = old else { return Vec::new() };
    let ts = now();
    differences(&old, &new)
        .into_iter()
        .take(200)
        .map(|(path, change)| serde_json::json!({"type": "file_change", "host": host, "ts": ts, "path": path, "change": change}))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_added_changed_and_removed() {
        let dir = std::env::temp_dir().join(format!("logdrift-fim-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a"), "1").unwrap();
        fs::write(dir.join("b"), "1").unwrap();
        let before = snapshot(&[dir.clone()]);
        fs::write(dir.join("a"), "22").unwrap();
        fs::remove_file(dir.join("b")).unwrap();
        fs::write(dir.join("c"), "1").unwrap();
        let found: Vec<&str> = differences(&before, &snapshot(&[dir.clone()])).iter().map(|d| d.1).collect();
        assert_eq!(found, ["changed", "added", "removed"]);
        fs::remove_dir_all(dir).unwrap();
        assert!(now().starts_with("20"));
        assert!(watched().len() >= 2);
    }
}
