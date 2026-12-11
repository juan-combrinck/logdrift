//! Self-update and pushed settings.
//!
//! A new program is only accepted when it carries a signature made with the
//! private key kept on the administrator's laptop, so a broken-into server
//! cannot push its own code. Settings are a fixed list of options; there is
//! deliberately no way for the server to run a command.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Told to the server so it offers the matching binary - a 64-bit build
/// will not run at all on a 32-bit Windows install, and vice versa.
pub const ARCH: &str = if cfg!(target_pointer_width = "64") { "x64" } else { "x86" };
// updates must be signed with one of the command keys: either stick, or the last-ditch password
const TRUSTED: [&str; 3] = [
    include_str!("../../signer/keys/everyday.pub"),
    include_str!("../../signer/keys/backup.pub"),
    include_str!("../../signer/keys/lastditch.pub"),
];
const SETTINGS_PATH: &str = "settings.json";

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub interval: Option<u64>,
    /// event types this PC should not send
    pub disabled: Vec<String>,
    /// None leaves Windows as it is
    pub process_logging: Option<bool>,
}

impl Settings {
    pub fn load() -> Settings {
        fs::read_to_string(SETTINGS_PATH).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    /// Saves and applies settings received from the server, if they changed.
    pub fn accept(&mut self, new: Settings, log: &dyn Fn(&str)) {
        if *self == new {
            return;
        }
        if new.process_logging != self.process_logging {
            if let Some(on) = new.process_logging {
                match set_process_logging(on) {
                    Ok(()) => log(&format!("process logging turned {}", if on { "on" } else { "off" })),
                    Err(e) => {
                        log(&format!("could not change process logging: {}", e));
                        return; // keep the old settings so it is tried again
                    }
                }
            }
        }
        if let Ok(s) = serde_json::to_string(&new) {
            let _ = fs::write(SETTINGS_PATH, s);
        }
        log("new settings applied");
        *self = new;
    }
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program).args(args).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{} failed: {}", program, String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Windows "Process Creation" auditing (event 4688), with command lines.
/// Takes effect immediately; no restart needed.
fn set_process_logging(on: bool) -> Result<(), String> {
    let state = if on { "enable" } else { "disable" };
    run("auditpol.exe", &["/set", "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}", &format!("/success:{}", state)])?;
    run(
        "reg.exe",
        &["add", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "/v",
          "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", if on { "1" } else { "0" }, "/f"],
    )
}

fn parts(v: &str) -> Option<Vec<u64>> {
    v.split('.').map(|p| p.parse().ok()).collect()
}

/// Only ever move forward, so an old signed build cannot be replayed.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parts(candidate), parts(current)), (Some(a), Some(b)) if a > b)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn verify(public_hex: &str, version: &str, program: &[u8], signature_hex: &str) -> Result<(), String> {
    let key: [u8; 32] = unhex(public_hex).and_then(|v| v.try_into().ok()).ok_or("bad public key")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "bad public key")?;
    let sig: [u8; 64] = unhex(signature_hex).and_then(|v| v.try_into().ok()).ok_or("bad signature")?;
    // the version number is part of what is signed
    let mut message = format!("legacyagent\n{}\n", version).into_bytes();
    message.extend_from_slice(program);
    key.verify_strict(&message, &Signature::from_bytes(&sig)).map_err(|_| "signature does not match".to_string())
}

fn verify_trusted(version: &str, program: &[u8], signature_hex: &str) -> Result<(), String> {
    if TRUSTED.iter().any(|public| verify(public.trim(), version, program, signature_hex).is_ok()) {
        Ok(())
    } else {
        Err("signature does not match".to_string())
    }
}

/// Verifies a downloaded program, checks that it starts and can reach the
/// server, and only then swaps it in. The caller should exit afterwards;
/// Windows Task Scheduler starts the new one within a minute.
pub fn install(version: &str, program: &[u8], signature_hex: &str) -> Result<(), String> {
    verify_trusted(version, program, signature_hex)?;

    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let new = current.with_extension("new.exe");
    let old = current.with_extension("old.exe");
    fs::write(&new, program).map_err(|e| format!("could not save: {}", e))?;
    let works = Command::new(&new).arg("--selfcheck").status().map(|s| s.success()).unwrap_or(false);
    if !works {
        let _ = fs::remove_file(&new);
        return Err("the new version failed its start-up check".into());
    }
    // Windows will not overwrite a running program, but it can be renamed.
    let _ = fs::remove_file(&old);
    fs::rename(&current, &old).map_err(|e| format!("could not set aside old version: {}", e))?;
    if let Err(e) = fs::rename(&new, &current) {
        let _ = fs::rename(&old, &current);
        return Err(format!("could not install new version: {}", e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn only_correctly_signed_newer_versions_pass() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = hex(key.verifying_key().as_bytes());
        let sig = hex(&key.sign(b"legacyagent\n0.3.0\nPROGRAM").to_bytes());
        assert!(verify(&public, "0.3.0", b"PROGRAM", &sig).is_ok());
        assert!(verify(&public, "0.3.0", b"TAMPERED", &sig).is_err());
        assert!(verify(&public, "0.4.0", b"PROGRAM", &sig).is_err());
        let other = hex(SigningKey::from_bytes(&[8u8; 32]).verifying_key().as_bytes());
        assert!(verify(&other, "0.3.0", b"PROGRAM", &sig).is_err());

        // a key that is not one of the three is refused
        assert!(verify_trusted("0.3.0", b"PROGRAM", &sig).is_err());
        assert!(TRUSTED.iter().all(|k| k.trim().len() == 64 && unhex(k.trim()).is_some()));

        assert!(is_newer("0.10.0", "0.9.1"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("junk", "0.2.0"));
    }
}
