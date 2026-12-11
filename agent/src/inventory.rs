//! A periodic snapshot of this PC: network, installed apps, connections, admins.

use std::process::Command;

pub const SCRIPT: &str = include_str!("inventory.ps1");
/// The only thing the dashboard can ask for: a fixed, read-only problem report.
pub const PROBLEMS: &str = include_str!("problems.ps1");

/// Sent ahead of each script, so messages in any language survive the pipe.
const UTF8: &str = "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n";

/// The script's own appearance in the PowerShell log is not news. Only an
/// exact piece of this program's script is skipped, so nothing else can hide
/// behind it.
pub fn is_own_script(script: &str) -> bool {
    let norm = |s: &str| s.replace('\r', "");
    let whole = norm(script);
    let logged = whole.strip_prefix(UTF8).unwrap_or(&whole);
    logged.trim().len() > 200 && [SCRIPT, PROBLEMS].iter().any(|own| norm(own).contains(logged.trim()))
}

pub fn collect(host: &str) -> Result<serde_json::Value, String> {
    run(SCRIPT, host)
}

pub fn problems(host: &str) -> Result<serde_json::Value, String> {
    run(PROBLEMS, host)
}

fn run(script: &str, host: &str) -> Result<serde_json::Value, String> {
    let command = format!("{}{}", UTF8, script);
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut data: serde_json::Value = serde_json::from_str(text.trim().trim_start_matches('\u{feff}'))
        .map_err(|e| format!("unreadable report: {}", e))?;
    data["host"] = serde_json::json!(host);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_problem_report_from_this_pc() {
        let data = problems("test-pc").unwrap();
        assert!(data["events"].is_array() && data["printers"].is_array());
        assert!(!data["drives"].as_array().unwrap().is_empty());
        println!("events={} printers={} bytes={}", data["events"].as_array().unwrap().len(),
            data["printers"].as_array().unwrap().len(), data.to_string().len());
        assert!(is_own_script(PROBLEMS));
        assert!(is_own_script(&format!("{}{}", UTF8, PROBLEMS)));
    }

    #[test]
    fn collects_from_this_pc_and_recognises_only_itself() {
        let data = collect("test-pc").unwrap();
        assert!(data["os"].as_str().unwrap().contains("Windows"));
        assert!(!data["network"].as_array().unwrap().is_empty());
        assert!(!data["apps"].as_array().unwrap().is_empty());
        println!(
            "os={} apps={} connections={} listening={} admins={} bytes={}",
            data["os"], data["apps"].as_array().unwrap().len(), data["connections"].as_array().unwrap().len(),
            data["listening"].as_array().unwrap().len(), data["admins"].as_array().unwrap().len(), data.to_string().len()
        );
        assert!(is_own_script(SCRIPT));
        assert!(!is_own_script(&format!("{}\nInvoke-Mimikatz", SCRIPT)));
        assert!(!is_own_script("$names = @{}"));
    }
}
