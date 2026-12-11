use serde::Deserialize;
use std::fs;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub collector_url: String,
    pub api_key: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_max_queue_kb")]
    pub max_queue_kb: u64,
    #[serde(default = "default_batch")]
    pub events_per_tick: u32,
    #[serde(default = "default_ca_cert_path")]
    pub ca_cert_path: String,
}

fn default_poll_secs() -> u64 {
    10
}
fn default_max_queue_kb() -> u64 {
    10_240 // 10 MB cap on the local disk buffer, so a long outage can't fill the disk
}
fn default_batch() -> u32 {
    200
}
fn default_ca_cert_path() -> String {
    "ca.pem".to_string()
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {}", path, e))?;
        toml::from_str(&text).map_err(|e| format!("could not parse {}: {}", path, e))
    }

    pub fn host_name(&self) -> String {
        self.host
            .clone()
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .unwrap_or_else(|| "unknown-host".to_string())
    }
}

pub const EXAMPLE_TOML: &str = r#"# LogDrift agent configuration
# collector_url: where your LogDrift collector is listening
collector_url = "https://10.0.0.20:8443/ingest"

# api_key: the key printed when the server ran `logdrift-collector gen-agent <name>`
api_key = "PASTE-THE-AGENT-KEY-HERE"

# host: optional friendly name; defaults to this PC's Windows computer name
# host = "OFFICE-PC-01"

# ca_cert_path: the collector's own certificate (cert.pem copied from the server).
# The agent trusts ONLY this exact certificate - not any public CA - so a
# rogue device on the network can't pretend to be the collector.
ca_cert_path = "ca.pem"

poll_interval_secs = 10
max_queue_kb = 10240
events_per_tick = 200
"#;
