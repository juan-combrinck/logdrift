// Sends events to the collector, with a bounded on-disk queue so a network
// or server outage never blocks collection and never grows without limit.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

/// Decodes a single PEM block's base64 body into raw DER bytes. Hand-rolled
/// so pinning the collector's certificate doesn't need an extra dependency
/// beyond what ureq's "tls" feature already pulls in.
fn decode_pem_cert(pem: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");

    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for b in b64.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = ALPHABET.iter().position(|&a| a == b)? as u32;
        buffer = (buffer << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Builds a TLS client config that trusts ONLY the collector's own
/// certificate (read from ca_cert_path) - not any public CA. This means a
/// rogue device on the LAN can't impersonate the collector even with a
/// certificate signed by a real CA, and traffic can't be read in transit.
fn pinned_tls_config(ca_cert_path: &str) -> Result<Arc<ureq::rustls::ClientConfig>, String> {
    let pem = fs::read_to_string(ca_cert_path)
        .map_err(|e| format!("could not read {}: {}", ca_cert_path, e))?;
    let der = decode_pem_cert(&pem).ok_or_else(|| format!("{} is not a valid PEM certificate", ca_cert_path))?;
    let cert = ureq::rustls::pki_types::CertificateDer::from(der);
    let mut roots = ureq::rustls::RootCertStore::empty();
    roots
        .add(cert)
        .map_err(|e| format!("could not pin certificate from {}: {}", ca_cert_path, e))?;

    let config = ureq::rustls::ClientConfig::builder_with_provider(
        ureq::rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&ureq::rustls::version::TLS12, &ureq::rustls::version::TLS13])
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Clone)]
pub struct Sender {
    url: String,
    api_key: String,
    queue_path: String,
    max_queue_bytes: u64,
    agent: ureq::Agent,
}

impl Sender {
    /// ca_cert_path: None uses ureq's normal public-CA trust (for plain
    /// http:// URLs or testing); Some(path) pins the collector's own cert.
    pub fn new(url: &str, api_key: &str, queue_path: &str, max_queue_kb: u64, ca_cert_path: Option<&str>) -> Result<Self, String> {
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(10));
        if let Some(path) = ca_cert_path {
            builder = builder.tls_config(pinned_tls_config(path)?);
        }
        let agent = builder.build();
        Ok(Sender {
            url: url.to_string(),
            api_key: api_key.to_string(),
            queue_path: queue_path.to_string(),
            max_queue_bytes: max_queue_kb * 1024,
            agent,
        })
    }

    /// Tries to flush anything queued from a previous outage, then sends
    /// the new batch. Anything that can't be sent right now is queued
    /// instead of being dropped or retried forever in a tight loop.
    pub fn send_or_queue(&self, events: &[serde_json::Value], log: &dyn Fn(&str)) {
        self.flush_queue(log);

        if events.is_empty() {
            return;
        }
        match self.try_send(events) {
            Ok(_) => {}
            Err(e) => {
                log(&format!("send failed, queuing {} event(s): {}", events.len(), e));
                self.enqueue(events, log);
            }
        }
    }

    /// One attempt, never queued: for a message that is only worth sending right now.
    pub fn send_or_queue_once(&self, events: &[serde_json::Value]) -> bool {
        self.try_send(events).is_ok()
    }

    /// An empty batch: the collector updates this agent's "last seen", and may
    /// answer that a problem report is wanted. Failures are ignored; real
    /// events have their own retry queue.
    pub fn heartbeat(&self) -> serde_json::Value {
        let mut request = self.agent.post(&self.url).set("X-Api-Key", &self.api_key).set("Content-Type", "application/json");
        match crate::protect::ISOLATED.load(std::sync::atomic::Ordering::SeqCst) {
            1 => request = request.set("X-Isolated", "0"),
            2 => request = request.set("X-Isolated", "1"),
            _ => {}
        }
        let answer = request
            .send_string("[]")
            .ok()
            .and_then(|r| r.into_string().ok())
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        answer.unwrap_or_default()
    }

    pub fn send_command_result(&self, data: &serde_json::Value) -> Result<(), String> {
        self.agent
            .post(&self.url.replace("/ingest", "/agent/command-result"))
            .set("X-Api-Key", &self.api_key)
            .set("Content-Type", "application/json")
            .send_string(&data.to_string())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Several finished video pictures at once, in order: `[u32 length][u8 key flag][picture]` each.
    pub fn send_video_frames(&self, records: &[u8]) -> Result<(), String> {
        self.agent
            .post(&self.url.replace("/ingest", "/agent/watch-frame"))
            .set("X-Api-Key", &self.api_key)
            .set("X-Video", "1")
            .set("Content-Type", "application/octet-stream")
            .send_bytes(records)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn send_watch_frame(&self, jpeg: &[u8]) -> Result<(), String> {
        self.agent
            .post(&self.url.replace("/ingest", "/agent/watch-frame"))
            .set("X-Api-Key", &self.api_key)
            .set("Content-Type", "application/octet-stream")
            .send_bytes(jpeg)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Drains whatever mouse/keyboard events the dashboard has queued for
    /// this host since the last call. Best effort: a failed poll just means
    /// no input this tick, not a reason to stop the session.
    pub fn poll_control_input(&self) -> Vec<serde_json::Value> {
        self.get("/agent/control-input?wait=400")
            .call()
            .ok()
            .and_then(|r| r.into_string().ok())
            .and_then(|t| serde_json::from_str::<Vec<serde_json::Value>>(&t).ok())
            .unwrap_or_default()
    }

    pub fn send_problems(&self, data: &serde_json::Value) -> Result<(), String> {
        self.agent
            .post(&self.url.replace("/ingest", "/agent/problems"))
            .set("X-Api-Key", &self.api_key)
            .set("Content-Type", "application/json")
            .send_string(&data.to_string())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn get(&self, path: &str) -> ureq::Request {
        self.agent.get(&self.url.replace("/ingest", path)).set("X-Api-Key", &self.api_key)
    }

    /// Tells the server what this PC is running and asks if anything is new.
    pub fn check_update(&self, version: &str, state: &str) -> Result<serde_json::Value, String> {
        let text = self
            .get("/agent/check")
            .set("X-Agent-Version", version)
            .set("X-Update-State", state)
            .set("X-Agent-Arch", crate::update::ARCH)
            .call()
            .map_err(|e| e.to_string())?
            .into_string()
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    pub fn download_update(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.get("/agent/binary")
            .set("X-Agent-Arch", crate::update::ARCH)
            .call()
            .map_err(|e| e.to_string())?
            .into_reader()
            .take(32 * 1024 * 1024)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// A file the admin chose to send to this PC. The caller checks it against the signed hash.
    pub fn download_file(&self, sha: &str, max: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.get(&format!("/agent/file?sha={}", sha))
            .timeout(Duration::from_secs(300))
            .call()
            .map_err(|e| e.to_string())?
            .into_reader()
            .take(max + 1)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn send_inventory(&self, data: &serde_json::Value) -> Result<(), String> {
        self.agent
            .post(&self.url.replace("/ingest", "/agent/inventory"))
            .set("X-Api-Key", &self.api_key)
            .set("Content-Type", "application/json")
            .send_string(&data.to_string())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn try_send(&self, events: &[serde_json::Value]) -> Result<(), String> {
        let body = serde_json::to_string(events).map_err(|e| e.to_string())?;
        self.agent
            .post(&self.url)
            .set("X-Api-Key", &self.api_key)
            .set("Content-Type", "application/json")
            .send_string(&body)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn enqueue(&self, events: &[serde_json::Value], log: &dyn Fn(&str)) {
        let mut lines = String::new();
        for ev in events {
            lines.push_str(&ev.to_string());
            lines.push('\n');
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.queue_path) {
            let _ = f.write_all(lines.as_bytes());
        }
        self.trim_queue(log);
    }

    fn flush_queue(&self, log: &dyn Fn(&str)) {
        let text = match fs::read_to_string(&self.queue_path) {
            Ok(t) if !t.trim().is_empty() => t,
            _ => return,
        };
        let all_lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        if all_lines.is_empty() {
            return;
        }

        const BATCH: usize = 100;
        let mut sent_count = 0usize;
        for chunk in all_lines.chunks(BATCH) {
            let parsed: Vec<serde_json::Value> = chunk
                .iter()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            if parsed.is_empty() {
                sent_count += chunk.len(); // drop unparsable lines rather than get stuck forever
                continue;
            }
            match self.try_send(&parsed) {
                Ok(_) => sent_count += chunk.len(),
                Err(e) => {
                    log(&format!("still can't reach collector, {} queued event(s) remain: {}", all_lines.len() - sent_count, e));
                    break; // stop here; leave the rest queued for next tick
                }
            }
        }

        if sent_count > 0 {
            let remaining = &all_lines[sent_count.min(all_lines.len())..];
            let _ = fs::write(&self.queue_path, remaining.join("\n") + if remaining.is_empty() { "" } else { "\n" });
            log(&format!("flushed {} queued event(s)", sent_count));
        }
    }

    /// Keeps the queue file from growing past the configured cap by
    /// dropping the oldest lines first - a long outage loses old events
    /// rather than filling the disk.
    fn trim_queue(&self, log: &dyn Fn(&str)) {
        let meta = match fs::metadata(&self.queue_path) {
            Ok(m) => m,
            Err(_) => return,
        };
        if meta.len() <= self.max_queue_bytes {
            return;
        }
        if let Ok(text) = fs::read_to_string(&self.queue_path) {
            let lines: Vec<&str> = text.lines().collect();
            let keep_from = lines.len() / 4; // drop the oldest quarter at a time
            let trimmed = lines[keep_from..].join("\n");
            let _ = fs::write(&self.queue_path, trimmed + "\n");
            log(&format!("local queue exceeded {} KB, dropped the oldest events", self.max_queue_bytes / 1024));
        }
    }

    pub fn health_check(&self) -> Result<(), String> {
        let health_url = self.url.replace("/ingest", "/healthz");
        self.agent
            .get(&health_url)
            .call()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
