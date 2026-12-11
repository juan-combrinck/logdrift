//! A command session: the stick key signs a short-lived key that lives only in
//! the console's memory, so the stick can be removed straight away. An agent
//! accepts a command only if it is signed by a session key that one of the
//! three master keys vouched for and that has not expired.

use crate::{hex, new_key, unhex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const HEADER: &str = "LOGDRIFT-SESSION-1";

pub struct Session {
    pub key: SigningKey,
    /// seconds since 1970
    pub expires: i64,
    /// the statement and the master key's signature over it
    pub pass: String,
}

fn statement(session_public: &str, expires: i64) -> String {
    format!("{}\n{}\n{}", HEADER, session_public, expires)
}

pub fn start(master: &SigningKey, expires: i64) -> Session {
    let key = new_key();
    let words = statement(&hex(key.verifying_key().as_bytes()), expires);
    let pass = format!("{}\n{}", words, hex(&master.sign(words.as_bytes()).to_bytes()));
    Session { key, expires, pass }
}

/// What an agent will do: returns the session's public key if the pass is
/// genuine and still valid.
pub fn check(pass: &str, trusted: &[&str], now: i64) -> Option<String> {
    let lines: Vec<&str> = pass.lines().collect();
    if lines.len() != 4 || lines[0] != HEADER {
        return None;
    }
    let expires: i64 = lines[2].parse().ok()?;
    // never longer than a day and a bit, whatever the pass claims
    if expires <= now || expires - now > 25 * 3600 {
        return None;
    }
    let signature = Signature::from_slice(&unhex(lines[3]).ok()?).ok()?;
    let words = statement(lines[1], expires);
    trusted
        .iter()
        .filter_map(|public| VerifyingKey::from_bytes(&<[u8; 32]>::try_from(unhex(public.trim()).ok()?).ok()?).ok())
        .any(|master| master.verify(words.as_bytes(), &signature).is_ok())
        .then(|| lines[1].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_trusted_unexpired_untouched_pass_counts() {
        let master = new_key();
        let public = hex(master.verifying_key().as_bytes());
        let trusted = [public.as_str()];
        let session = start(&master, 10_000);
        let inner = hex(session.key.verifying_key().as_bytes());
        assert_eq!(check(&session.pass, &trusted, 9_000), Some(inner));
        assert_eq!(check(&session.pass, &trusted, 10_000), None);
        assert_eq!(check(&session.pass.replace("10000", "20000"), &trusted, 9_000), None);
        let stranger = hex(new_key().verifying_key().as_bytes());
        assert_eq!(check(&session.pass, &[stranger.as_str()], 9_000), None);
        assert_eq!(check(&start(&master, 9_000 + 200_000).pass, &trusted, 9_000), None);
    }
}
