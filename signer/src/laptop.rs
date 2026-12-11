//! A stick key with no password, usable only by this Windows account on this
//! computer: the private key is sealed with Windows data protection (DPAPI).
//! A lost or copied stick is useless anywhere else.

use crate::{hex, unhex};
use ed25519_dalek::SigningKey;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
use zeroize::Zeroizing;

pub const HEADER: &str = "LOGDRIFT-KEY-LAPTOP-1";
// keeps other programs' protected data from being mistaken for ours
const PURPOSE: &[u8] = b"logdrift command key";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
}

fn windows_crypt(data: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let (input, extra) = (blob(data), blob(PURPOSE));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: the blobs point at slices that outlive the call; Windows
    // allocates `out`, which is copied and freed straight away.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, std::ptr::null(), &extra, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &extra, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return Err("This stick belongs to a different computer or Windows account.".into());
        }
        let result = Zeroizing::new(std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec());
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
        Ok(result)
    }
}

pub fn seal(key: &SigningKey) -> Result<String, String> {
    let secret = Zeroizing::new(key.to_bytes());
    let sealed = windows_crypt(secret.as_ref(), true)?;
    Ok(format!("{}\n{}\n{}\n", HEADER, hex(key.verifying_key().as_bytes()), hex(&sealed)))
}

pub fn is_laptop_key(text: &str) -> bool {
    text.lines().next() == Some(HEADER)
}

pub fn open(text: &str) -> Result<SigningKey, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 3 || lines[0] != HEADER {
        return Err("This is not a LogDrift laptop key.".into());
    }
    let secret = windows_crypt(&unhex(lines[2])?, false)?;
    let bytes: [u8; 32] = secret.as_slice().try_into().map_err(|_| "The key file is damaged.".to_string())?;
    let key = SigningKey::from_bytes(&bytes);
    if hex(key.verifying_key().as_bytes()) != lines[1] {
        return Err("The key file was altered.".into());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::new_key;

    #[test]
    fn opens_here_and_not_when_altered() {
        let key = new_key();
        let text = seal(&key).unwrap();
        assert!(is_laptop_key(&text) && !text.contains(&hex(&key.to_bytes())));
        assert_eq!(open(&text).unwrap().to_bytes(), key.to_bytes());
        let last = text.trim_end().len() - 1;
        let altered = format!("{}{}", &text[..last], if &text[last..last + 1] == "0" { "1" } else { "0" });
        assert!(open(&altered).is_err());
    }
}
