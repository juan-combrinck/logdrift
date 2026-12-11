//! How the console talks to the server: pinned certificate, a look-only key,
//! and signed commands. Nothing secret about the stick keys is sent.

use crate::command;
use crate::session::Session;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const SERVER: &str = "https://10.0.0.20:8443";

/// A line typed in the dashboard, waiting for approval.
#[derive(Clone)]
pub struct Request {
    pub id: String,
    /// requests sharing a group were asked together (one incident, several hosts) -
    /// the console reviews the shared text once and sends it to each separately
    pub group: String,
    pub host: String,
    pub name: String,
    pub shell: String,
    pub text: String,
    pub by: String,
    /// run it on the signed-in user's own screen instead of hidden - they will
    /// see it happen while they work
    pub show: bool,
}

#[derive(Clone)]
pub struct Link {
    http: ureq::Agent,
    key: String,
}

/// The folder holding read.key and the server certificate.
pub fn home() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default()
}

/// Anything that could make text look different from what it does.
pub fn is_hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

impl Link {
    pub fn new(home: &Path) -> Result<Self, String> {
        let key = std::fs::read_to_string(home.join("read.key")).map_err(|_| "read.key was not found next to the console.")?;
        let pem = std::fs::read(home.join("agent").join("ca.pem")).map_err(|_| "The server certificate (agent\\ca.pem) was not found.")?;
        let mut roots = ureq::rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
        // only this one certificate is trusted
        let tls = ureq::rustls::ClientConfig::builder_with_provider(ureq::rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let http = ureq::AgentBuilder::new().tls_config(Arc::new(tls)).timeout(Duration::from_secs(10)).build();
        Ok(Link { http, key: key.trim().to_string() })
    }

    fn read(&self, response: Result<ureq::Response, ureq::Error>) -> Result<Value, String> {
        let text = match response {
            Ok(r) => r.into_string().map_err(|e| e.to_string())?,
            Err(ureq::Error::Status(code, _)) => return Err(format!("The server refused (error {}).", code)),
            Err(_) => return Err("Could not reach the server.".into()),
        };
        let value: Value = serde_json::from_str(&text).map_err(|_| "The server sent something unreadable.".to_string())?;
        match value["error"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(value),
        }
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        self.read(self.http.post(&format!("{}{}?key={}", SERVER, path, self.key)).send_string(&body.to_string()))
    }

    /// Says the console is open (and until when unlocked) and gets what waits.
    pub fn tick(&self, unlocked_until: i64) -> Result<Vec<Request>, String> {
        let answer = self.post("/api/console", &json!({"unlocked_until": unlocked_until}))?;
        Ok(answer["pending"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let field = |name: &str| r[name].as_str().unwrap_or("").to_string();
                Request {
                    id: field("id"),
                    group: field("group"),
                    host: field("host"),
                    name: field("name"),
                    shell: field("shell"),
                    text: field("text"),
                    by: field("by"),
                    show: r["show"].as_bool().unwrap_or(false),
                }
            })
            .collect())
    }

    /// Signs exactly what was shown and approved, and hands it over.
    pub fn approve(&self, session: &Session, request: &Request, now: i64) -> Result<(), String> {
        if !["powershell", "cmd", "watch", "control", "sendfile"].contains(&request.shell.as_str()) || request.text.chars().any(is_hidden) {
            return Err("That request contains something that cannot be shown properly. Not signed.".into());
        }
        let nonce: String = rand::random::<[u8; 16]>().iter().map(|b| format!("{:02x}", b)).collect();
        let (text, signature) = command::sign(&session.key, &request.host, &request.shell, &request.text, request.show, now, &nonce)?;
        self.post("/api/command", &json!({"command": text, "signature": signature, "pass": session.pass}))?;
        self.post("/api/terminal/decision", &json!({"id": request.id, "approved": true, "nonce": nonce}))?;
        Ok(())
    }

    pub fn reject(&self, request: &Request) -> Result<(), String> {
        self.post("/api/terminal/decision", &json!({"id": request.id, "approved": false})).map(|_| ())
    }
}
