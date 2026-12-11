//! Imports the simple, common shape of Sigma rules: one selection, optionally
//! "and not" a single-field filter. Anything else is refused with a reason
//! rather than imported half-right.

use serde_json::{json, Value};

fn field_name(sigma: &str, etype: &str) -> Option<&'static str> {
    Some(match (etype, sigma) {
        ("process", "Image") => "image",
        ("process", "CommandLine") => "cmdline",
        ("process", "ParentImage") => "parent",
        ("process", "User") => "user",
        ("posh", "ScriptBlockText") => "script",
        ("posh", "Path") => "path",
        ("dns", "QueryName") => "query",
        ("dns", "Image") => "image",
        _ => return None,
    })
}

/// `Field|modifier: value or list` becomes one of our conditions.
fn conditions(block: &Value, etype: &str, negate: bool) -> Result<Vec<Value>, String> {
    let map = block.as_object().ok_or("Only selections written as field: value are supported.")?;
    if negate && map.len() != 1 {
        return Err("A filter with more than one field is not supported.".into());
    }
    map.iter()
        .map(|(key, value)| {
            let mut parts = key.split('|');
            let name = parts.next().unwrap_or("");
            let field = field_name(name, etype).ok_or_else(|| format!("LogDrift does not collect the field '{}'.", name))?;
            let (mut op, mut all) = ("equals", false);
            for modifier in parts {
                match modifier {
                    "contains" | "startswith" | "endswith" => op = modifier,
                    "all" => all = true,
                    other => return Err(format!("The modifier '{}' is not supported.", other)),
                }
            }
            let values: Vec<String> = match value {
                Value::Array(a) => a.iter().map(plain).collect::<Result<_, _>>()?,
                one => vec![plain(one)?],
            };
            if op == "equals" && values.iter().any(|v| v.contains('*') || v.contains('?')) {
                return Err("Wildcards are not supported.".into());
            }
            Ok(json!({"field": field, op: values, "all": all, "not": negate}))
        })
        .collect()
}

fn plain(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) if !s.is_empty() => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err("Empty or unusual values are not supported.".into()),
    }
}

pub fn convert(yaml: &str) -> Result<Value, String> {
    if yaml.len() > 20_000 {
        return Err("That is too long to be one rule.".into());
    }
    let doc: Value = serde_yaml::from_str(yaml).map_err(|_| "That is not valid YAML. Paste one Sigma rule.".to_string())?;
    let title = doc["title"].as_str().ok_or("The rule has no title.")?;
    let etype = match doc["logsource"]["category"].as_str() {
        Some("process_creation") => "process",
        Some("ps_script") => "posh",
        Some("dns_query") => "dns",
        _ => return Err("Only process_creation, ps_script and dns_query rules are supported.".into()),
    };
    let detection = doc["detection"].as_object().ok_or("The rule has no detection section.")?;
    let words: Vec<&str> = doc["detection"]["condition"].as_str().ok_or("The rule has no condition.")?.split_whitespace().collect();
    let (selection, filters): (&str, Vec<&str>) = match words.as_slice() {
        [s] => (s, vec![]),
        [s, "and", "not", f] => (s, vec![f]),
        _ => return Err("Only 'selection' or 'selection and not filter' conditions are supported.".into()),
    };
    let block = |name: &str| detection.get(name).ok_or_else(|| format!("'{}' is missing, or uses a form that is not supported.", name));
    let mut all = conditions(block(selection)?, etype, false)?;
    for f in filters {
        all.extend(conditions(block(f)?, etype, true)?);
    }
    let severity = match doc["level"].as_str() {
        Some("critical") | Some("high") => "high",
        Some("medium") => "medium",
        _ => "low",
    };
    let technique = doc["tags"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find_map(|t| t.strip_prefix("attack.t").map(|n| format!("T{}", n.to_uppercase())));
    // keep the author: the rule licence asks for it
    let author = doc["author"].as_str().map(|a| format!(" (Sigma, {})", a)).unwrap_or_else(|| " (Sigma)".into());
    let description: String = format!("{}{}", title, author).chars().take(200).collect();
    Ok(json!({"description": description, "severity": severity, "type": etype, "conditions": all, "technique": technique}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_the_supported_shape_and_refuses_the_rest() {
        let rule = r#"
title: Whoami run
author: someone
logsource: { category: process_creation, product: windows }
detection:
  selection:
    Image|endswith: '\whoami.exe'
  filter:
    ParentImage|endswith: ['\a.exe', '\b.exe']
  condition: selection and not filter
level: medium
tags: [attack.discovery, attack.t1033]
"#;
        let r = convert(rule).unwrap();
        assert_eq!((r["type"].as_str(), r["technique"].as_str()), (Some("process"), Some("T1033")));
        assert_eq!(r["conditions"][1]["not"], true);
        assert!(convert(&rule.replace("selection and not filter", "1 of selection*")).is_err());
        assert!(convert(&rule.replace("Image|endswith", "Hashes|contains")).is_err());
        assert!(convert(&rule.replace("process_creation", "registry_set")).is_err());
    }
}
