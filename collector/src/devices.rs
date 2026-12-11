//! Names for things on the network that run no agent: printers, copiers and the
//! like. Learnt from what the PCs report, and refreshed with every snapshot.
//!
//! In order of preference: a name typed on the dashboard, the driver of a
//! printer some PC has installed at that address, the maker of the network card.

use crate::db::Db;
use crate::entity;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const KEY: &str = "device_names";

/// First three bytes of the network card address, for makers of office devices.
const MAKERS: &[(&str, &str)] = &[
    ("0026ab", "Epson"), ("64eb8c", "Epson"), ("ac1826", "Epson"), ("b0e892", "Epson"), ("44d244", "Epson"), ("9caed3", "Epson"),
    ("001e8f", "Canon"), ("180cac", "Canon"), ("2c9efc", "Canon"), ("60128b", "Canon"), ("f48139", "Canon"), ("888717", "Canon"),
    ("001ba9", "Brother"), ("008077", "Brother"), ("30055c", "Brother"),
    ("002673", "Ricoh"), ("583879", "Ricoh"),
    ("9c934e", "Xerox"),
    ("0021b7", "Lexmark"),
];

fn maker(mac: &str) -> Option<&'static str> {
    let start: String = mac.chars().filter(char::is_ascii_hexdigit).take(6).collect::<String>().to_lowercase();
    MAKERS.iter().find(|(m, _)| *m == start).map(|(_, name)| *name)
}

fn manual(db: &Db) -> BTreeMap<String, String> {
    db.kv_get(KEY).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// An empty name goes back to the learnt one.
pub fn rename(db: &Db, ip: &str, name: &str) -> Result<(), String> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Not an address.".into());
    }
    let mut names = manual(db);
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if name.is_empty() {
        names.remove(ip);
    } else {
        names.insert(ip.to_string(), name);
    }
    db.kv_set(KEY, &serde_json::to_string(&names).map_err(|e| e.to_string())?);
    Ok(())
}

/// address -> {name, mac, how}. Computers with an agent are left out.
pub fn all(db: &Db) -> rusqlite::Result<BTreeMap<String, Value>> {
    let inventories = entity::inventories(db)?;
    let ours: std::collections::BTreeSet<String> = inventories.values().flat_map(|(_, v)| entity::ips_of(v)).collect();
    let mut macs: BTreeMap<String, String> = BTreeMap::new();
    let mut drivers: BTreeMap<String, String> = BTreeMap::new();
    for (_, inventory) in inventories.values() {
        for n in inventory["neighbors"].as_array().into_iter().flatten() {
            if let (Some(ip), Some(mac)) = (n["ip"].as_str(), n["mac"].as_str()) {
                macs.insert(ip.to_string(), mac.to_string());
            }
        }
        for p in inventory["net_printers"].as_array().into_iter().flatten() {
            let Some(ip) = p["address"].as_str().filter(|a| a.parse::<std::net::IpAddr>().is_ok()) else { continue };
            let driver = p["driver"].as_str().filter(|d| !d.is_empty()).or(p["name"].as_str()).unwrap_or("Printer");
            drivers.insert(ip.to_string(), driver.to_string());
        }
    }
    let typed = manual(db);
    let mut out = BTreeMap::new();
    let addresses: std::collections::BTreeSet<&String> = macs.keys().chain(drivers.keys()).chain(typed.keys()).collect();
    for ip in addresses {
        if ours.contains(ip) {
            continue;
        }
        let mac = macs.get(ip);
        let (name, how) = if let Some(n) = typed.get(ip) {
            (n.clone(), "named by you")
        } else if let Some(d) = drivers.get(ip) {
            (d.clone(), "printer installed on a PC")
        } else if let Some(m) = mac.and_then(|m| maker(m)) {
            (format!("{} device", m), "network card maker")
        } else {
            (String::new(), "unknown")
        };
        out.insert(ip.clone(), json!({"name": name, "mac": mac, "how": how}));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_names_and_lets_you_override_them() {
        let db = Db::open(":memory:").unwrap();
        db.add_agent("1", "agent-a", "k").unwrap();
        let inventory = json!({"host": "PC", "network": [{"ips": ["10.0.0.5"]}],
            "neighbors": [{"ip": "10.0.0.72", "mac": "00-1B-A9-00-00-02"}, {"ip": "10.0.0.10", "mac": "AA-BB-CC-00-00-01"},
                          {"ip": "10.0.0.5", "mac": "00-1B-A9-00-00-00"}],
            "net_printers": [{"name": "Office", "driver": "HP LaserJet Pro", "address": "10.0.0.10"},
                             {"name": "x", "driver": "y", "address": "USB002"}]});
        entity::store_inventory(&db, "agent-a", &inventory, "now").unwrap();
        let found = all(&db).unwrap();
        assert_eq!(found["10.0.0.72"]["name"], "Brother device");
        assert_eq!(found["10.0.0.10"]["name"], "HP LaserJet Pro");
        assert!(!found.contains_key("10.0.0.5") && !found.contains_key("USB002"));
        rename(&db, "10.0.0.72", " Front copier ").unwrap();
        assert_eq!(all(&db).unwrap()["10.0.0.72"]["name"], "Front copier");
        rename(&db, "10.0.0.72", "").unwrap();
        assert_eq!(all(&db).unwrap()["10.0.0.72"]["name"], "Brother device");
        assert!(rename(&db, "nonsense", "x").is_err());
    }
}
