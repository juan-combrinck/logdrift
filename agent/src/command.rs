//! A signed command. The console builds it; the agent checks it. The server only
//! carries it and cannot make or change one.
//!
//! The same file is used by the agent (agent/src/command.rs). Keep them equal.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const COMMAND: &str = "LOGDRIFT-CMD-1";
const PASS: &str = "LOGDRIFT-SESSION-1";
/// How far a command's time may be from the PC's clock.
const FRESH_SECONDS: i64 = 300;

pub struct Command {
    pub host: String,
    pub action: String,
    pub argument: String,
    /// run it on the signed-in user's own visible desktop instead of hidden -
    /// part of what was signed, so the server cannot flip it after approval
    pub show: bool,
    pub nonce: String,
    /// which of the trusted master keys vouched for the session
    pub master: usize,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

fn public_key(text: &str) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(&<[u8; 32]>::try_from(unhex(text.trim())?).ok()?).ok()
}

fn verifies(key: &VerifyingKey, words: &str, signature_hex: &str) -> bool {
    unhex(signature_hex)
        .and_then(|b| Signature::from_slice(&b).ok())
        .map(|s| key.verify(words.as_bytes(), &s).is_ok())
        .unwrap_or(false)
}

/// The text that gets signed, and its signature.
#[allow(dead_code)]
pub fn sign(session: &SigningKey, host: &str, action: &str, argument: &str, show: bool, issued: i64, nonce: &str) -> Result<(String, String), String> {
    for field in [host, action, argument, nonce] {
        if field.chars().any(char::is_control) {
            return Err("Line breaks are not allowed in a command.".into());
        }
    }
    let text = [COMMAND, host, action, argument, if show { "1" } else { "0" }, &issued.to_string(), nonce].join("\n");
    let signature = hex(&session.sign(text.as_bytes()).to_bytes());
    Ok((text, signature))
}

/// Everything must hold: a genuine unexpired session pass, a signature by that
/// session, addressed to this computer, and recent.
#[allow(dead_code)]
pub fn check(pass: &str, text: &str, signature: &str, trusted: &[&str], this_host: &str, now: i64) -> Result<Command, &'static str> {
    let lines: Vec<&str> = pass.split('\n').collect();
    if lines.len() != 4 || lines[0] != PASS {
        return Err("no valid session");
    }
    let expires: i64 = lines[2].parse().map_err(|_| "no valid session")?;
    if expires <= now || expires - now > 25 * 3600 {
        return Err("the session has expired");
    }
    let statement = lines[..3].join("\n");
    let master = trusted
        .iter()
        .position(|k| public_key(k).map(|k| verifies(&k, &statement, lines[3])).unwrap_or(false))
        .ok_or("the session was not signed by a trusted key")?;
    let session = public_key(lines[1]).ok_or("no valid session")?;
    if !verifies(&session, text, signature) {
        return Err("the command signature does not match");
    }
    let parts: Vec<&str> = text.split('\n').collect();
    if parts.len() != 7 || parts[0] != COMMAND || parts[6].len() < 16 {
        return Err("not a command");
    }
    if !parts[1].eq_ignore_ascii_case(this_host) {
        return Err("addressed to a different computer");
    }
    let issued: i64 = parts[5].parse().map_err(|_| "not a command")?;
    if (now - issued).abs() > FRESH_SECONDS {
        return Err("too old, or the clocks differ by more than five minutes");
    }
    Ok(Command { host: parts[1].into(), action: parts[2].into(), argument: parts[3].into(), show: parts[4] == "1", nonce: parts[6].into(), master })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_untouched_fresh_command_for_this_pc_passes() {
        let master = SigningKey::from_bytes(&[3u8; 32]);
        let session = SigningKey::from_bytes(&[4u8; 32]);
        let trusted_key = hex(master.verifying_key().as_bytes());
        let trusted = [trusted_key.as_str()];
        let statement = format!("{}\n{}\n{}", PASS, hex(session.verifying_key().as_bytes()), 5_000);
        let pass = format!("{}\n{}", statement, hex(&master.sign(statement.as_bytes()).to_bytes()));
        let (text, sig) = sign(&session, "PC-1", "clear-queue", "Office printer", false, 1_000, "0123456789abcdef").unwrap();
        let ok = check(&pass, &text, &sig, &trusted, "pc-1", 1_010).map_err(|e| e.to_string()).unwrap();
        assert_eq!((ok.action.as_str(), ok.argument.as_str(), ok.show, ok.master), ("clear-queue", "Office printer", false, 0));
        let (shown_text, shown_sig) = sign(&session, "PC-1", "clear-queue", "Office printer", true, 1_000, "fedcba9876543210").unwrap();
        assert!(check(&pass, &shown_text, &shown_sig, &trusted, "pc-1", 1_010).unwrap().show);
        // wrong computer, altered text, stale, expired session, unknown master, other session key
        assert!(check(&pass, &text, &sig, &trusted, "PC-2", 1_010).is_err());
        assert!(check(&pass, &text.replace("Office", "Other"), &sig, &trusted, "PC-1", 1_010).is_err());
        assert!(check(&pass, &text, &sig, &trusted, "PC-1", 1_400).is_err());
        assert!(check(&pass, &text, &sig, &trusted, "PC-1", 5_001).is_err());
        let stranger = hex(SigningKey::from_bytes(&[9u8; 32]).verifying_key().as_bytes());
        assert!(check(&pass, &text, &sig, &[stranger.as_str()], "PC-1", 1_010).is_err());
        let (t2, s2) = sign(&SigningKey::from_bytes(&[8u8; 32]), "PC-1", "restart-spooler", "", false, 1_000, "0123456789abcdef").unwrap();
        assert!(check(&pass, &t2, &s2, &trusted, "PC-1", 1_010).is_err());
        assert!(sign(&session, "PC-1", "x", "a\nb", false, 1, "0123456789abcdef").is_err());
    }
}
