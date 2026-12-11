//! One-time rename of installed agents from "legacyagent" to "LogDriftAgent".

use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = include_str!("migrate.ps1");

fn program_files(rest: &str) -> Option<PathBuf> {
    std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join(rest))
}

fn same(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Only a properly installed old agent is moved, never a copy run from elsewhere.
fn is_old_install(exe: &Path) -> bool {
    program_files(r"legacyagent\legacyagent.exe").map(|old| same(exe, &old)).unwrap_or(false)
}

/// Returns Ok(true) when the renamed agent has taken over and this one should exit.
pub fn run_if_needed() -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if !is_old_install(&exe) {
        return Ok(false);
    }
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(true)
    } else {
        Err(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

/// Deletes the old folder, but only once the old scheduled task is gone,
/// which happens only after a successful move.
pub fn clean_up_old() {
    let (Ok(exe), Some(old), Some(new)) = (std::env::current_exe(), program_files("legacyagent"), program_files("LogDriftAgent")) else {
        return;
    };
    if !exe.parent().map(|d| same(d, &new)).unwrap_or(false) || !old.exists() {
        return;
    }
    let task_left = Command::new("schtasks.exe").args(["/Query", "/TN", "legacyagent"]).output().map(|o| o.status.success()).unwrap_or(true);
    if !task_left {
        let _ = std::fs::remove_dir_all(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_installed_old_agent_moves() {
        let pf = std::env::var("ProgramFiles").unwrap();
        assert!(is_old_install(Path::new(&format!(r"{}\LegacyAgent\legacyagent.exe", pf))));
        assert!(!is_old_install(Path::new(&format!(r"{}\LogDriftAgent\logdriftagent.exe", pf))));
        assert!(!is_old_install(Path::new(&format!(r"{}\legacyagent\legacyagent.new.exe", pf))));
        assert!(!is_old_install(Path::new(r"C:\temp\legacyagent\legacyagent.exe")));
        assert!(!run_if_needed().unwrap());
    }
}
