//! The key handling shared by the setup tool and the console.

pub mod command;
pub mod laptop;
pub mod link;
pub mod session;
pub mod ui;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

pub const HEADER: &str = "LOGDRIFT-KEY-1";
pub const SHORTEST: usize = 20;
// the last-ditch key needs no file, so its password has to carry all the weight
pub const SHORTEST_LAST: usize = 30;
// fixed, so that the password alone is enough when everything else is lost
pub const LAST_SALT: &[u8] = b"logdrift-last-ditch-v1";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("The key file is damaged.".into());
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "The key file is damaged.".into())).collect()
}

/// The key-encryption key. Deliberately slow and memory-hungry, so that
/// guessing the password from a copied file is expensive.
pub fn unlock_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let memory_kib = if cfg!(test) { 8 * 1024 } else { 256 * 1024 };
    let params = Params::new(memory_kib, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// The text of a key file: header, public key, salt, nonce, sealed private key.
pub fn seal(key: &SigningKey, password: &str) -> Result<String, String> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 24]);
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let public = hex(key.verifying_key().as_bytes());
    let wrapper = unlock_key(password, &salt)?;
    let mut secret = key.to_bytes();
    let sealed = XChaCha20Poly1305::new(Key::from_slice(wrapper.as_ref()))
        // the public key is bound to the file, so it cannot be swapped unnoticed
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &secret, aad: public.as_bytes() })
        .map_err(|_| "Could not encrypt the key.".to_string());
    secret.zeroize();
    Ok(format!("{}\n{}\n{}\n{}\n{}\n", HEADER, public, hex(&salt), hex(&nonce), hex(&sealed?)))
}

pub fn open(text: &str, password: &str) -> Result<SigningKey, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 5 || lines[0] != HEADER {
        return Err("This is not a LogDrift key file.".into());
    }
    let (salt, nonce, sealed) = (unhex(lines[2])?, unhex(lines[3])?, unhex(lines[4])?);
    if nonce.len() != 24 {
        return Err("The key file is damaged.".into());
    }
    let wrapper = unlock_key(password, &salt)?;
    let secret = Zeroizing::new(
        XChaCha20Poly1305::new(Key::from_slice(wrapper.as_ref()))
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &sealed, aad: lines[1].as_bytes() })
            .map_err(|_| "Wrong password (or the file was altered).".to_string())?,
    );
    let bytes: [u8; 32] = secret.as_slice().try_into().map_err(|_| "The key file is damaged.".to_string())?;
    let key = SigningKey::from_bytes(&bytes);
    if hex(key.verifying_key().as_bytes()) != lines[1] {
        return Err("The key file was altered.".into());
    }
    Ok(key)
}

pub fn new_key() -> SigningKey {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    SigningKey::from_bytes(&seed)
}

pub fn works(key: &SigningKey, public_hex: &str) -> bool {
    let Ok(bytes) = unhex(public_hex) else { return false };
    let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice()) else { return false };
    let Ok(public) = VerifyingKey::from_bytes(&bytes) else { return false };
    public.verify(b"logdrift self test", &key.sign(b"logdrift self test")).is_ok()
}

/// The same password always gives the same key, on any computer.
pub fn from_password(password: &str) -> Result<SigningKey, String> {
    let seed = unlock_key(password, LAST_SALT)?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_password_and_an_untouched_file_open() {
        let key = new_key();
        let public = hex(key.verifying_key().as_bytes());
        let text = seal(&key, "correct horse battery staple").unwrap();
        assert!(!text.contains(&hex(&key.to_bytes())));
        let back = open(&text, "correct horse battery staple").unwrap();
        assert!(works(&back, &public));
        assert!(open(&text, "correct horse battery stable").is_err());
        let other = hex(new_key().verifying_key().as_bytes());
        assert!(open(&text.replace(&public, &other), "correct horse battery staple").is_err());
        assert!(!works(&back, &other));
        assert!(open("nonsense", "x").is_err());

        let words = "nine random words would go right here for real";
        let one = from_password(words).unwrap().to_bytes();
        assert_eq!(one, from_password(words).unwrap().to_bytes());
        assert_ne!(one, from_password("nine random words would go right here for rea1").unwrap().to_bytes());
    }
}
