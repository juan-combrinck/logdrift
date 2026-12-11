//! Detection rules added from the dashboard. They are kept in the database,
//! separate from the built-in rule files, and run alongside them.

use crate::db::Db;
use crate::rules::{self, Rule};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

const KEY: &str = "custom_rules";
const MAX_RULES: usize = 100;

pub fn load(db: &Db) -> Vec<Rule> {
    db.kv_get(KEY).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(db: &Db, list: &[Rule]) -> Result<(), String> {
    db.kv_set(KEY, &serde_json::to_string(list).map_err(|e| e.to_string())?);
    Ok(())
}

/// Checks what was typed into the form and turns it into a rule.
fn parse(input: &Value) -> Result<Rule, String> {
    let mut rule: Rule = serde_json::from_value(json!({
        "id": "custom",
        "description": input["description"].as_str().unwrap_or("").trim(),
        "severity": input["severity"],
        "type": input["type"],
        "conditions": input["conditions"],
        "count": input["count"].as_u64().unwrap_or(1).clamp(1, 1000),
        "minutes": input["minutes"].as_u64().unwrap_or(10).clamp(1, 1440),
        "group_by": input["group_by"].as_array().cloned().unwrap_or_default(),
        "technique": input["technique"].as_str().map(str::trim).filter(|t| !t.is_empty()),
    }))
    .map_err(|_| "The rule is incomplete.".to_string())?;
    if rule.description.is_empty() || rule.description.len() > 200 {
        return Err("Give the rule a name (up to 200 characters).".into());
    }
    if !["low", "medium", "high"].contains(&rule.severity.as_str()) {
        return Err("Choose a severity.".into());
    }
    if rule.etype.is_empty() {
        return Err("Choose an event type.".into());
    }
    rule.conditions.retain(|c| {
        c.contains.as_ref().or(c.equals.as_ref()).or(c.startswith.as_ref()).or(c.endswith.as_ref())
            .map(|v| !v.list().is_empty() && v.list().iter().all(|x| !x.is_empty()))
            .unwrap_or(false)
    });
    if rule.group_by.len() > 3 {
        return Err("Group by three fields at most.".into());
    }
    if rule.conditions.is_empty() || rule.conditions.len() > 8 {
        return Err("Add between one and eight conditions, each with a value.".into());
    }
    Ok(rule)
}

pub fn add(db: &Db, input: &Value, stamp: &str) -> Result<(), String> {
    let mut rule = parse(input)?;
    let mut list = load(db);
    if list.len() >= MAX_RULES {
        return Err("Too many custom rules.".into());
    }
    // unique even after deletions, so old incidents never point at a new rule
    let digits: String = stamp.chars().filter(char::is_ascii_digit).collect();
    let mut id = format!("custom-{}", digits);
    while list.iter().any(|r| r.id == id) {
        id.push('x');
    }
    rule.id = id;
    list.push(rule);
    save(db, &list)
}

pub fn delete(db: &Db, id: &str) -> Result<(), String> {
    let mut list = load(db);
    let before = list.len();
    list.retain(|r| r.id != id);
    if list.len() == before {
        return Err("Only rules you added can be deleted.".into());
    }
    save(db, &list)
}

/// How many stored events from the last week the rule would have matched.
pub fn try_out(db: &Db, input: &Value) -> Result<Value, String> {
    let rule = parse(input)?;
    let events = db
        .search_events(2000, None, Some(&rule.etype), None, Some(168))
        .map_err(|e| e.to_string())?;
    let one = [rule];
    // replay oldest first, so counting rules behave as they would live
    let tracker = rules::Tracker::default();
    let mut hits: Vec<&Value> = Vec::new();
    for e in events.iter().rev() {
        let at = e["ts"].as_str().and_then(rules::seconds).unwrap_or(0);
        let host = e["host"].as_str().unwrap_or("");
        if !tracker.process(&one, host, &one[0].etype, &e["data"], at).is_empty() {
            hits.push(e);
        }
    }
    Ok(json!({"checked": events.len(), "matched": hits.len(), "examples": hits.iter().rev().take(5).collect::<Vec<_>>()}))
}

// ---- exceptions: known-good activity on one computer that raises nothing ----
// The events are still stored and searchable.

const EXCEPTIONS: &str = "exceptions";

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Exception {
    pub host: String,
    /// quiet only up to this many matches in 10 minutes; above that, alert as usual
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_10min: Option<u32>,
    #[serde(flatten)]
    pub rule: Rule,
}

impl Exception {
    pub fn covers(&self, host: &str, etype: &str, data: &Value) -> bool {
        // an exception with no conditions would silence a whole computer
        self.host.eq_ignore_ascii_case(host)
            && !self.rule.conditions.is_empty()
            && !rules::evaluate(std::slice::from_ref(&self.rule), etype, data).is_empty()
    }
}

/// Recent matches of each limited exception, by the events' own times.
#[derive(Default)]
pub struct Rate(Mutex<HashMap<String, VecDeque<i64>>>);

impl Rate {
    /// Counts this match and says whether the exception is still within its limit.
    pub fn within(&self, exception: &Exception, at: i64) -> bool {
        let Some(limit) = exception.per_10min else { return true };
        let limit = limit as usize;
        let mut seen = self.0.lock().unwrap();
        let times = seen.entry(exception.rule.id.clone()).or_default();
        times.push_back(at);
        while times.front().map(|t| at - t >= 600).unwrap_or(false) || times.len() > limit + 1 {
            times.pop_front();
        }
        times.len() <= limit
    }
}

pub fn exceptions(db: &Db) -> Vec<Exception> {
    db.kv_get(EXCEPTIONS).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_exceptions(db: &Db, list: &[Exception]) -> Result<(), String> {
    db.kv_set(EXCEPTIONS, &serde_json::to_string(list).map_err(|e| e.to_string())?);
    Ok(())
}

pub fn add_exception(db: &Db, input: &Value, stamp: &str) -> Result<(), String> {
    let host = input["host"].as_str().unwrap_or("").trim().to_string();
    if host.is_empty() {
        return Err("Choose the computer this exception is for.".into());
    }
    let mut full = input.clone();
    full["severity"] = json!("low");
    let mut rule = parse(&full)?;
    let mut list = exceptions(db);
    if list.len() >= MAX_RULES {
        return Err("Too many exceptions.".into());
    }
    let digits: String = stamp.chars().filter(char::is_ascii_digit).collect();
    rule.id = format!("except-{}-{}", digits, list.len());
    let per_10min = input["per_10min"].as_u64().filter(|n| *n > 0).map(|n| n.min(100_000) as u32);
    list.push(Exception { host, per_10min, rule });
    save_exceptions(db, &list)
}

pub fn delete_exception(db: &Db, id: &str) -> Result<(), String> {
    let mut list = exceptions(db);
    let before = list.len();
    list.retain(|e| e.rule.id != id);
    if list.len() == before {
        return Err("No such exception.".into());
    }
    save_exceptions(db, &list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_tests_and_deletes_a_rule() {
        let db = Db::open(":memory:").unwrap();
        db.insert_event("2099-01-01T00:00:00Z", "h", "process", r#"{"image":"C:\\x\\AnyDesk.exe"}"#).unwrap();
        let input = json!({"description": "AnyDesk started", "severity": "medium", "type": "process",
            "conditions": [{"field": "image", "contains": "anydesk"}, {"field": "user", "contains": ""}]});
        assert_eq!(try_out(&db, &input).unwrap()["matched"], 1);
        add(&db, &input, "2026-11-30T10:00:00Z").unwrap();
        add(&db, &input, "2026-11-30T10:00:00Z").unwrap();
        let list = load(&db);
        assert_eq!(list.len(), 2);
        assert_ne!(list[0].id, list[1].id);
        assert_eq!(list[0].conditions.len(), 1);
        delete(&db, &list[0].id).unwrap();
        assert_eq!(load(&db).len(), 1);
        assert!(delete(&db, "logon-failure").is_err());
        assert!(add(&db, &json!({"description": "x", "severity": "high", "type": "logon", "conditions": []}), "1").is_err());

        let e = json!({"description": "my tool", "host": "PC1", "type": "process",
            "conditions": [{"field": "parent", "equals": "C:\\t\\claude.exe"}]});
        assert!(add_exception(&db, &json!({"description": "x", "type": "process", "conditions": [{"field": "user", "equals": "a"}]}), "1").is_err());
        add_exception(&db, &e, "1").unwrap();
        let x = &exceptions(&db)[0];
        let mine = json!({"parent": "c:\\t\\CLAUDE.exe"});
        assert!(x.covers("pc1", "process", &mine));
        assert!(!x.covers("pc2", "process", &mine));
        assert!(!x.covers("pc1", "posh", &mine));
        assert!(!x.covers("pc1", "process", &json!({"parent": "C:\\other\\claude.exe"})));
        delete_exception(&db, &x.rule.id).unwrap();
        assert!(exceptions(&db).is_empty());

        // a limited exception stops being quiet when the rate jumps, and recovers
        let mut limited = e.clone();
        limited["per_10min"] = json!(3);
        add_exception(&db, &limited, "2").unwrap();
        let x = &exceptions(&db)[0];
        let rate = Rate::default();
        assert!((0..3).all(|t| rate.within(x, t)));
        assert!(!rate.within(x, 3));
        assert!(!rate.within(x, 4));
        assert!(rate.within(x, 5000));
    }
}
