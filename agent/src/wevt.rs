// Reads Windows Event Log channels using the built-in `wevtutil.exe` tool,
// read-only. The agent never writes to, clears, or changes any event log
// or audit setting - it only asks Windows for events it already recorded.

use quick_xml::events::Event as XmlEvent;
use quick_xml::reader::Reader;
use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct RawEvent {
    pub record_id: u64,
    pub event_id: u32,
    pub time_created: String,
    pub computer: String,
    pub data: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Channel {
    pub name: &'static str,
    pub event_ids: &'static [u32],
}

pub const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";

pub const CHANNELS: &[Channel] = &[
    // 4624/4625 logons, 4688 process creation, 4720 new local user,
    // 4732 member added to a local security group (e.g. Administrators),
    // 4698 scheduled task created - a common persistence technique.
    Channel { name: "Security", event_ids: &[4624, 4625, 4688, 4720, 4732, 4698, 4740, 1102] },
    Channel { name: "Microsoft-Windows-PowerShell/Operational", event_ids: &[4104] },
    // 7045: a new Windows service was installed - another common
    // persistence technique, and usually a rare, noteworthy event.
    Channel { name: "System", event_ids: &[7045] },
    // 22: DNS lookups. Only exists on PCs where Microsoft Sysmon is installed.
    Channel { name: SYSMON, event_ids: &[22] },
];

/// Returns the highest EventRecordID currently in the channel, without
/// returning any events. Used on first run so the agent starts from "now"
/// instead of replaying the PC's entire history.
pub fn latest_record_id(channel: &str) -> Result<u64, String> {
    let out = run_wevtutil(&[
        "qe".to_string(),
        channel.to_string(),
        "/c:1".to_string(),
        "/rd:true".to_string(),
        "/f:xml".to_string(),
    ])?;
    let events = parse_events(&out);
    Ok(events.first().map(|e| e.record_id).unwrap_or(0))
}

/// Fetches events with EventRecordID > since, limited to `max` events,
/// restricted to the given event IDs, oldest-first.
pub fn query_new(channel: &str, event_ids: &[u32], since: u64, max: u32) -> Result<Vec<RawEvent>, String> {
    let id_clause = event_ids
        .iter()
        .map(|id| format!("EventID={}", id))
        .collect::<Vec<_>>()
        .join(" or ");
    let xpath = format!(
        "*[System[({}) and (EventRecordID>{})]]",
        id_clause, since
    );
    let out = run_wevtutil(&[
        "qe".to_string(),
        channel.to_string(),
        format!("/q:{}", xpath),
        format!("/c:{}", max),
        "/rd:false".to_string(),
        "/f:xml".to_string(),
    ])?;
    Ok(parse_events(&out))
}

fn run_wevtutil(args: &[String]) -> Result<String, String> {
    // DETACHED_PROCESS: no console, so Windows does not also start conhost.exe each time
    let output = Command::new("wevtutil.exe")
        .creation_flags(0x0000_0008)
        .args(args)
        .output()
        .map_err(|e| format!("could not run wevtutil.exe: {}", e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        // A missing/disabled channel or no matching events is common and not
        // a real problem - the caller treats an empty Ok as "nothing to do".
        if stderr.is_empty() {
            return Ok(String::new());
        }
        return Err(stderr);
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// wevtutil's XML output is a sequence of back-to-back <Event>...</Event>
/// blocks, not one well-formed document, so each one is parsed separately.
fn parse_events(raw: &str) -> Vec<RawEvent> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(s) = raw[start..].find("<Event ") .or_else(|| raw[start..].find("<Event>")) {
        let abs_start = start + s;
        let rel_end = match raw[abs_start..].find("</Event>") {
            Some(e) => e,
            None => break,
        };
        let abs_end = abs_start + rel_end + "</Event>".len();
        if let Some(ev) = parse_one_event(&raw[abs_start..abs_end]) {
            out.push(ev);
        }
        start = abs_end;
    }
    out
}

fn parse_one_event(xml: &str) -> Option<RawEvent> {
    let mut reader = Reader::from_str(xml);
    reader.trim_text(true);

    let mut record_id: u64 = 0;
    let mut event_id: u32 = 0;
    let mut time_created = String::new();
    let mut computer = String::new();
    let mut data: HashMap<String, String> = HashMap::new();

    let mut cur_tag = String::new();
    let mut cur_data_name: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) | Ok(XmlEvent::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                cur_tag = name.clone();
                if name == "TimeCreated" {
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == b"SystemTime" {
                            time_created = String::from_utf8_lossy(&a.value).to_string();
                        }
                    }
                }
                if name == "Data" {
                    cur_data_name = None;
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == b"Name" {
                            cur_data_name = Some(String::from_utf8_lossy(&a.value).to_string());
                        }
                    }
                }
            }
            Ok(XmlEvent::Text(t)) => {
                let text = t.unescape().unwrap_or_default().to_string();
                match cur_tag.as_str() {
                    "EventID" => event_id = text.trim().parse().unwrap_or(0),
                    "EventRecordID" => record_id = text.trim().parse().unwrap_or(0),
                    "Computer" => computer = text.trim().to_string(),
                    "Data" => {
                        let key = cur_data_name.clone().unwrap_or_else(|| "Data".to_string());
                        data.insert(key, text);
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(_) => break, // malformed fragment - skip rather than crash
        }
    }

    if record_id == 0 && event_id == 0 {
        return None;
    }
    Some(RawEvent { record_id, event_id, time_created, computer, data })
}
