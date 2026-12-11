//! Runs only on the administrator's laptop.
//!   logdriftsign keygen <private-key-file> <public-key-file>
//!   logdriftsign sign <private-key-file> <version> <program>
//!   logdriftsign pub <private-key-file>   (prints only the derived public key, never the private one)

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs;
use std::path::Path;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", private, public] => {
            if Path::new(private).exists() {
                eprintln!("{} already exists - not overwriting it", private);
                std::process::exit(1);
            }
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).expect("no randomness available");
            fs::write(private, hex(&seed)).expect("could not write private key");
            fs::write(public, hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes())).expect("could not write public key");
            println!("keys created");
        }
        ["sign", private, version, program] => {
            let text = fs::read_to_string(private).expect("could not read private key");
            let text = text.trim();
            let seed: Vec<u8> = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("bad key")).collect();
            let key = SigningKey::from_bytes(&seed.try_into().expect("bad key length"));
            let mut message = format!("legacyagent\n{}\n", version).into_bytes();
            message.extend(fs::read(program).expect("could not read program"));
            println!("{}", hex(&key.sign(&message).to_bytes()));
        }
        // mirrors agent/src/update.rs::verify() exactly, for diagnosing a real agent's rejection
        ["verify", public, version, program, signature] => {
            let key_bytes: Vec<u8> = (0..public.len()).step_by(2).map(|i| u8::from_str_radix(&public[i..i + 2], 16).expect("bad public key")).collect();
            let key = VerifyingKey::from_bytes(&key_bytes.try_into().expect("bad public key length")).expect("bad public key");
            let sig_bytes: Vec<u8> = (0..signature.len()).step_by(2).map(|i| u8::from_str_radix(&signature[i..i + 2], 16).expect("bad signature")).collect();
            let mut message = format!("legacyagent\n{}\n", version).into_bytes();
            message.extend(fs::read(program).expect("could not read program"));
            match key.verify_strict(&message, &Signature::from_bytes(&sig_bytes.try_into().expect("bad signature length"))) {
                Ok(()) => println!("MATCH: the agent's verify() would accept this."),
                Err(e) => println!("NO MATCH: {}", e),
            }
        }
        ["pub", private] => {
            let text = fs::read_to_string(private).expect("could not read private key");
            let text = text.trim();
            let seed: Vec<u8> = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("bad key")).collect();
            let key = SigningKey::from_bytes(&seed.try_into().expect("bad key length"));
            println!("{}", hex(key.verifying_key().as_bytes()));
        }
        _ => {
            eprintln!("usage: logdriftsign keygen <private> <public> | logdriftsign sign <private> <version> <program> | logdriftsign pub <private>");
            std::process::exit(2);
        }
    }
}
