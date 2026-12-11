//! Signing in: fingerprint (WebAuthn) or name and password, a lock after five
//! wrong passwords, recovery with an authenticator-app code, and sessions that
//! last a working day.

use crate::accounts;
use crate::db::Db;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ring::{digest, hmac, signature};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// The name fingerprints are tied to, and the only address they work from.
pub const SITE: &str = "logdrift.local";
const ORIGIN: &str = "https://logdrift.local:8443";

pub const SESSION_SECONDS: i64 = 12 * 3600;
const TRIES: u32 = 5;
const CODE_WAIT: i64 = 15 * 60;
const STATE: &str = "auth_state";
const SESSIONS: &str = "sessions";

static CHALLENGES: Mutex<Vec<(String, i64)>> = Mutex::new(Vec::new());
// one change to the stored state at a time
static LOCK: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Passkey {
    id: String,
    /// public key (SPKI, base64url) and its COSE algorithm number
    key: String,
    alg: i64,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct User {
    #[serde(default)]
    failed: u32,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    totp: Option<Vec<u8>>,
    #[serde(default)]
    totp_pending: Option<Vec<u8>>,
    #[serde(default)]
    totp_used: i64,
    #[serde(default)]
    code_failed: u32,
    #[serde(default)]
    code_blocked_until: i64,
    #[serde(default)]
    passkeys: Vec<Passkey>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Session {
    pub who: String,
    expires: i64,
    /// signed in with a recovery code: nothing but a new password is allowed
    pub change: bool,
}

fn load<T: serde::de::DeserializeOwned + Default>(db: &Db, key: &str) -> T {
    db.kv_get(key).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save<T: Serialize>(db: &Db, key: &str, value: &T) {
    if let Ok(text) = serde_json::to_string(value) {
        db.kv_set(key, &text);
    }
}

fn update<R>(db: &Db, name: &str, change: impl FnOnce(&mut User) -> R) -> R {
    let _one = LOCK.lock().unwrap();
    let mut all: BTreeMap<String, User> = load(db, STATE);
    let result = change(all.entry(name.to_string()).or_default());
    save(db, STATE, &all);
    result
}

fn user(db: &Db, name: &str) -> User {
    load::<BTreeMap<String, User>>(db, STATE).remove(name).unwrap_or_default()
}

fn exists(db: &Db, name: &str) -> bool {
    accounts::names(db).iter().any(|n| n == name)
}

fn clean(name: &str) -> String {
    name.trim().to_lowercase()
}

fn random<const N: usize>() -> [u8; N] where rand::distributions::Standard: rand::distributions::Distribution<[u8; N]> {
    rand::random()
}

// ---- sessions ----

fn fingerprint_of(token: &str) -> String {
    B64.encode(digest::digest(&digest::SHA256, token.as_bytes()))
}

/// Returns the token to put in the browser's cookie. Only its hash is stored.
fn start(db: &Db, who: &str, change: bool, now: i64) -> String {
    let token: String = random::<24>().iter().map(|b| format!("{:02x}", b)).collect();
    let _one = LOCK.lock().unwrap();
    let mut all: BTreeMap<String, Session> = load(db, SESSIONS);
    all.retain(|_, s| s.expires > now);
    all.insert(fingerprint_of(&token), Session { who: who.to_string(), expires: now + SESSION_SECONDS, change });
    save(db, SESSIONS, &all);
    token
}

pub fn session(db: &Db, token: &str, now: i64) -> Option<Session> {
    if token.len() != 48 {
        return None;
    }
    load::<BTreeMap<String, Session>>(db, SESSIONS).remove(&fingerprint_of(token)).filter(|s| s.expires > now)
}

pub fn logout(db: &Db, token: &str) {
    let _one = LOCK.lock().unwrap();
    let mut all: BTreeMap<String, Session> = load(db, SESSIONS);
    all.remove(&fingerprint_of(token));
    save(db, SESSIONS, &all);
}

/// Everything about a person: their sessions, lock, code app and fingerprints.
pub fn forget(db: &Db, name: &str) {
    let _one = LOCK.lock().unwrap();
    let mut sessions: BTreeMap<String, Session> = load(db, SESSIONS);
    sessions.retain(|_, s| s.who != name);
    save(db, SESSIONS, &sessions);
    let mut all: BTreeMap<String, User> = load(db, STATE);
    all.remove(name);
    save(db, STATE, &all);
}

// ---- password ----

pub enum Refused {
    Wrong,
    Locked,
}

pub fn login(db: &Db, name: &str, password: &str, now: i64) -> Result<String, Refused> {
    let name = clean(name);
    if !exists(db, &name) {
        return Err(Refused::Wrong);
    }
    if user(db, &name).locked {
        return Err(Refused::Locked);
    }
    if !accounts::password_matches(db, &name, password) {
        let locked = update(db, &name, |u| {
            u.failed += 1;
            u.locked = u.failed >= TRIES;
            u.locked
        });
        return Err(if locked { Refused::Locked } else { Refused::Wrong });
    }
    update(db, &name, |u| u.failed = 0);
    Ok(start(db, &name, false, now))
}

/// Sets a new password and lifts any lock.
pub fn set_password(db: &Db, name: &str, password: &str) -> Result<(), String> {
    accounts::set_user(db, name, password)?;
    update(db, &clean(name), |u| {
        u.failed = 0;
        u.locked = false;
    });
    Ok(())
}

pub fn change_password(db: &Db, token: &str, password: &str, now: i64) -> Result<(), String> {
    let current = session(db, token, now).ok_or("Sign in again.")?;
    if accounts::password_matches(db, &current.who, password) {
        return Err("Choose a password different from the old one.".into());
    }
    set_password(db, &current.who, password)?;
    let _one = LOCK.lock().unwrap();
    let mut all: BTreeMap<String, Session> = load(db, SESSIONS);
    // anyone else signed in as this person is signed out
    let mine = fingerprint_of(token);
    all.retain(|hash, s| s.who != current.who || *hash == mine);
    if let Some(s) = all.get_mut(&mine) {
        s.change = false;
    }
    save(db, SESSIONS, &all);
    Ok(())
}

// ---- authenticator app (TOTP, 6 digits every 30 seconds) ----

fn code_at(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mac = hmac::sign(&key, &(step as u64).to_be_bytes());
    let bytes = mac.as_ref();
    let at = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let number = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

/// The time step the code belongs to, allowing a clock 30 seconds out.
fn matching_step(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    (-1..=1).map(|d| now / 30 + d).find(|step| code_at(secret, *step) == code)
}

fn base32(data: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for byte in data {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ABC[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ABC[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn totp_start(db: &Db, name: &str) -> Result<Value, String> {
    let name = clean(name);
    if !exists(db, &name) {
        return Err("No such person.".into());
    }
    let secret = random::<20>().to_vec();
    let text = base32(&secret);
    update(db, &name, |u| u.totp_pending = Some(secret));
    Ok(json!({"ok": true, "secret": text,
        "uri": format!("otpauth://totp/LogDrift:{}?secret={}&issuer=LogDrift", name, text)}))
}

pub fn totp_confirm(db: &Db, name: &str, code: &str, now: i64) -> Result<(), String> {
    let name = clean(name);
    update(db, &name, |u| {
        let secret = u.totp_pending.clone().ok_or("Start the setup first.")?;
        let step = matching_step(&secret, code, now).ok_or("That code does not match. Check the app and try the newest code.")?;
        u.totp = Some(secret);
        u.totp_pending = None;
        u.totp_used = step;
        u.code_failed = 0;
        u.code_blocked_until = 0;
        Ok(())
    })
}

/// Forgotten or locked: a right code gives a session that can only set a new password.
pub fn recover(db: &Db, name: &str, code: &str, now: i64) -> Result<String, String> {
    let name = clean(name);
    const NO: &str = "That did not work. Check the name and the newest code.";
    if !exists(db, &name) {
        return Err(NO.into());
    }
    update(db, &name, |u| {
        if u.code_blocked_until > now {
            return Err("Too many wrong codes. Wait fifteen minutes.".to_string());
        }
        let secret = u.totp.clone().ok_or(NO)?;
        // each code works once
        match matching_step(&secret, code, now).filter(|step| *step > u.totp_used) {
            Some(step) => {
                u.totp_used = step;
                u.code_failed = 0;
                Ok(())
            }
            None => {
                u.code_failed += 1;
                if u.code_failed >= TRIES {
                    u.code_failed = 0;
                    u.code_blocked_until = now + CODE_WAIT;
                }
                Err(NO.to_string())
            }
        }
    })?;
    Ok(start(db, &name, true, now))
}

// ---- fingerprint (WebAuthn) ----

pub fn challenge(now: i64) -> String {
    let value = B64.encode(random::<32>());
    let mut open = CHALLENGES.lock().unwrap();
    open.retain(|(_, until)| *until > now);
    if open.len() > 200 {
        open.remove(0);
    }
    open.push((value.clone(), now + 120));
    value
}

fn decode(text: &str) -> Result<Vec<u8>, String> {
    B64.decode(text.trim_end_matches('=')).map_err(|_| "Unreadable answer from the browser.".to_string())
}

pub fn add_passkey(db: &Db, name: &str, id: &str, key: &str, alg: i64) -> Result<(), String> {
    let name = clean(name);
    if !exists(db, &name) {
        return Err("No such person.".into());
    }
    if ![-7, -257].contains(&alg) || id.is_empty() || id.len() > 1400 || decode(key)?.len() < 60 {
        return Err("This fingerprint reader answered in a way that is not supported.".into());
    }
    update(db, &name, |u| {
        u.passkeys.retain(|p| p.id != id);
        u.passkeys.push(Passkey { id: id.to_string(), key: key.to_string(), alg });
        if u.passkeys.len() > 5 {
            u.passkeys.remove(0);
        }
    });
    Ok(())
}

pub fn remove_passkeys(db: &Db, name: &str) {
    update(db, &clean(name), |u| u.passkeys.clear());
}

/// Reads one DER element: its tag, contents, and what follows it.
fn der(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, first) = (*data.first()?, *data.get(1)?);
    let (length, start) = if first < 128 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 {
            return None;
        }
        (data.get(2..2 + n)?.iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    Some((tag, data.get(start..start + length)?, data.get(start + length..)?))
}

fn signature_is_valid(alg: i64, spki: &[u8], message: &[u8], signed: &[u8]) -> bool {
    // SubjectPublicKeyInfo: SEQUENCE { algorithm, BIT STRING key }
    let Some((0x30, inner, _)) = der(spki) else { return false };
    let Some((_, _, rest)) = der(inner) else { return false };
    let Some((0x03, bits, _)) = der(rest) else { return false };
    let Some(public) = bits.get(1..) else { return false };
    let method: &'static dyn signature::VerificationAlgorithm = match alg {
        -7 => &signature::ECDSA_P256_SHA256_ASN1,
        -257 => &signature::RSA_PKCS1_2048_8192_SHA256,
        _ => return false,
    };
    signature::UnparsedPublicKey::new(method, public).verify(message, signed).is_ok()
}

/// Checks what the browser sends after the finger is read.
pub fn fingerprint_login(db: &Db, answer: &Value, now: i64) -> Result<(String, String), String> {
    const NO: &str = "The fingerprint sign-in was not accepted.";
    let field = |name: &str| answer[name].as_str().ok_or(NO.to_string());
    let (id, client_raw, data, signed) = (field("id")?, decode(field("clientData")?)?, decode(field("authData")?)?, decode(field("signature")?)?);

    let client: Value = serde_json::from_slice(&client_raw).map_err(|_| NO)?;
    let wanted = client["challenge"].as_str().ok_or(NO)?;
    {
        // each challenge is used once, whatever the outcome
        let mut open = CHALLENGES.lock().unwrap();
        let at = open.iter().position(|(c, until)| c == wanted && *until > now).ok_or("That took too long. Try again.")?;
        open.remove(at);
    }
    if client["type"] != "webauthn.get" || client["origin"] != ORIGIN {
        return Err(NO.into());
    }
    // made for this site, with the person present and verified
    let site = digest::digest(&digest::SHA256, SITE.as_bytes());
    if data.len() < 37 || &data[..32] != site.as_ref() || data[32] & 0x05 != 0x05 {
        return Err(NO.into());
    }
    let all: BTreeMap<String, User> = load(db, STATE);
    let (name, found) = all
        .iter()
        .find_map(|(name, u)| u.passkeys.iter().find(|p| p.id == id).map(|p| (name.clone(), p.clone())))
        .ok_or("This fingerprint has not been added to LogDrift yet.")?;
    let mut message = data.clone();
    message.extend_from_slice(digest::digest(&digest::SHA256, &client_raw).as_ref());
    if !exists(db, &name) || !signature_is_valid(found.alg, &decode(&found.key)?, &message, &signed) {
        return Err(NO.into());
    }
    if all[&name].locked {
        return Err("This account is locked. Use \"Forgot password or locked out\".".into());
    }
    Ok((start(db, &name, false, now), name))
}

/// For the Users page.
pub fn overview(db: &Db) -> Vec<Value> {
    accounts::names(db)
        .into_iter()
        .map(|name| {
            let u = user(db, &name);
            json!({"name": name, "locked": u.locked, "code_app": u.totp.is_some(), "fingerprints": u.passkeys.len()})
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    const NOW: i64 = 1_800_000_000;

    fn with_user() -> Db {
        let db = Db::open(":memory:").unwrap();
        accounts::set_user(&db, "alice", "correct horse").unwrap();
        db
    }

    #[test]
    fn locks_after_five_and_recovers_with_a_code() {
        // published test value for the code algorithm
        assert_eq!(code_at(b"12345678901234567890", 59 / 30), "287082");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");

        let db = with_user();
        totp_start(&db, "alice").unwrap();
        let secret = user(&db, "alice").totp_pending.unwrap();
        assert!(totp_confirm(&db, "alice", "000000x", NOW).is_err());
        totp_confirm(&db, "alice", &code_at(&secret, NOW / 30), NOW).unwrap();

        for _ in 0..4 {
            assert!(matches!(login(&db, "alice", "nope", NOW), Err(Refused::Wrong)));
        }
        assert!(matches!(login(&db, "alice", "nope", NOW), Err(Refused::Locked)));
        assert!(matches!(login(&db, "alice", "correct horse", NOW), Err(Refused::Locked)));

        // the code used at setup cannot be used again; the next one can
        assert!(recover(&db, "alice", &code_at(&secret, NOW / 30), NOW).is_err());
        let later = NOW + 60;
        let token = recover(&db, "alice", &code_at(&secret, later / 30), later).unwrap();
        assert!(session(&db, &token, later).unwrap().change);
        assert!(change_password(&db, &token, "correct horse", later).is_err());
        change_password(&db, &token, "brand new pass", later).unwrap();
        assert!(!session(&db, &token, later).unwrap().change);
        assert!(login(&db, "alice", "brand new pass", later).is_ok());
        assert!(session(&db, &token, later + SESSION_SECONDS + 1).is_none());

        // wrong codes are limited too
        for _ in 0..5 {
            assert!(recover(&db, "alice", "1", later).is_err());
        }
        assert!(recover(&db, "alice", &code_at(&secret, later / 30 + 1), later).unwrap_err().contains("fifteen"));
        forget(&db, "alice");
        assert!(session(&db, &token, later).is_none());
    }

    #[test]
    fn accepts_only_a_genuine_fingerprint_answer() {
        let db = with_user();
        let rng = ring::rand::SystemRandom::new();
        let method = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let document = signature::EcdsaKeyPair::generate_pkcs8(method, &rng).unwrap();
        let pair = signature::EcdsaKeyPair::from_pkcs8(method, document.as_ref(), &rng).unwrap();
        // the standard wrapping a browser puts around a P-256 public key
        let mut spki = vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00];
        spki.extend_from_slice(pair.public_key().as_ref());
        add_passkey(&db, "alice", "cred-1", &B64.encode(&spki), -7).unwrap();

        let answer = |challenge: &str, origin: &str, flags: u8| {
            let client = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin}).to_string();
            let mut data = digest::digest(&digest::SHA256, SITE.as_bytes()).as_ref().to_vec();
            data.extend_from_slice(&[flags, 0, 0, 0, 1]);
            let mut message = data.clone();
            message.extend_from_slice(digest::digest(&digest::SHA256, client.as_bytes()).as_ref());
            let signed = pair.sign(&rng, &message).unwrap();
            json!({"id": "cred-1", "clientData": B64.encode(&client), "authData": B64.encode(&data), "signature": B64.encode(signed.as_ref())})
        };
        let good = answer(&challenge(NOW), ORIGIN, 0x05);
        let (token, who) = fingerprint_login(&db, &good, NOW).unwrap();
        assert_eq!((who.as_str(), session(&db, &token, NOW).unwrap().change), ("alice", false));
        // the same answer again, a different site, and no finger check are all refused
        assert!(fingerprint_login(&db, &good, NOW).is_err());
        assert!(fingerprint_login(&db, &answer(&challenge(NOW), "https://evil.local:8443", 0x05), NOW).is_err());
        assert!(fingerprint_login(&db, &answer(&challenge(NOW), ORIGIN, 0x01), NOW).is_err());
        let mut forged = answer(&challenge(NOW), ORIGIN, 0x05);
        forged["signature"] = json!(B64.encode([1u8; 70]));
        assert!(fingerprint_login(&db, &forged, NOW).is_err());
        assert!(fingerprint_login(&db, &answer("never issued", ORIGIN, 0x05), NOW).is_err());
    }
}
