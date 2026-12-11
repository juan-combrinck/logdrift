//! Files waiting to be sent to a PC. The server only holds the bytes: what makes an agent accept one is the
//! admin's signed "sendfile" command, which carries the file's name, size and SHA-256. An agent that downloads
//! anything else (or something altered) refuses it, so this store cannot be used to push a file by itself.

use sha2::{Digest, Sha256};
use std::fs;
use std::time::{Duration, SystemTime};

/// Largest file that can be sent (the agent holds it in memory while it checks it).
pub const MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Uploaded files are deleted after this long, sent or not.
const KEEP: Duration = Duration::from_secs(24 * 3600);
const DIR: &str = "files";

pub fn is_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn path(sha: &str) -> Option<String> {
    is_sha(sha).then(|| format!("{}/{}", DIR, sha))
}

/// Stores the bytes under their own hash and drops anything old.
pub fn store(bytes: &[u8]) -> Result<(String, u64), String> {
    if bytes.is_empty() {
        return Err("That file is empty.".into());
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("That file is bigger than {} MB.", MAX_BYTES / 1024 / 1024));
    }
    fs::create_dir_all(DIR).map_err(|e| e.to_string())?;
    sweep();
    let sha: String = Sha256::digest(bytes).iter().map(|b| format!("{:02x}", b)).collect();
    fs::write(path(&sha).unwrap(), bytes).map_err(|e| e.to_string())?;
    Ok((sha, bytes.len() as u64))
}

fn sweep() {
    let Ok(entries) = fs::read_dir(DIR) else { return };
    for e in entries.flatten() {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok()).map(|age| age > KEEP).unwrap_or(false);
        if old {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// The size of a stored file, if it is there.
pub fn size(sha: &str) -> Option<u64> {
    path(sha).and_then(|p| fs::metadata(p).ok()).map(|m| m.len())
}

pub fn read(sha: &str) -> Option<Vec<u8>> {
    path(sha).and_then(|p| fs::read(p).ok())
}

/// A name that is only a file name, safe on Windows. The agent checks the same rules again.
pub fn good_name(name: &str) -> bool {
    let n = name.chars().count();
    if n == 0 || n > 120 || name.ends_with('.') || name.ends_with(' ') || name.starts_with(' ') || name == "." || name == ".." {
        return false;
    }
    if name.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c) || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"];
    !reserved.contains(&stem.as_str())
}

/// What a "sendfile" command's text must look like: `name|size|sha256`.
pub fn parse(text: &str) -> Result<(String, u64, String), String> {
    let parts: Vec<&str> = text.split('|').collect();
    if parts.len() != 3 {
        return Err("Not a file request.".into());
    }
    let size: u64 = parts[1].parse().map_err(|_| "Not a file request.".to_string())?;
    if !good_name(parts[0]) || !is_sha(parts[2]) || size == 0 || size > MAX_BYTES {
        return Err("That file name or size is not allowed.".into());
    }
    Ok((parts[0].to_string(), size, parts[2].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_requests_are_strict() {
        assert!(good_name("report 2026.pdf"));
        for bad in ["", "a/b", "..\\x", "con.txt", "NUL", "x.", "a|b", "a\u{202E}b", "COM1.log", "q?.txt"] {
            assert!(!good_name(bad), "{}", bad);
        }
        let sha = "a".repeat(64);
        assert!(parse(&format!("a.txt|10|{}", sha)).is_ok());
        assert!(parse(&format!("a.txt|0|{}", sha)).is_err());
        assert!(parse(&format!("a.txt|10|{}", "A".repeat(64))).is_err());
        assert!(parse("a.txt|10").is_err());
        assert!(path("../x").is_none());
    }
}
