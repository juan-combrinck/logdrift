//! LogDrift command-signing keys.
//!
//! The private key exists only encrypted, in a file on a USB stick. The key
//! that unlocks it is derived (Argon2id) from a password that is written on
//! paper. Neither ever goes to the server.
//!
//!   logdrift-signer new <everyday|backup> <usb folder> <public key folder>
//!   logdrift-signer lastditch <public key folder> <everyday key file>
//!   logdrift-signer check <key file>
//!   logdrift-signer signrelease <version> <program>     (prints the signature)
//!   logdrift-signer checkrelease <version> <program> <signature> <public folder>
//!   logdrift-signer test <key file> <public key file>
//!   logdrift-signer testlast <public key file>
//!   logdrift-signer stickonly <key file> <public key file>

use logdrift_signer::*;
use logdrift_signer::laptop;
use std::fs;
use std::io::Write;
use std::path::Path;
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

fn ask(prompt: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(|e| e.to_string())
}

fn last_ditch(public_folder: &Path, everyday: &Path) -> Result<(), String> {
    let target = public_folder.join("lastditch.pub");
    if target.exists() {
        return Err("A last-ditch key is already set up. It was left alone.".into());
    }
    println!("\n=== LAST DITCH password (no stick needed) ===");
    println!("Anyone who learns it can control your PCs. Write it on paper; type it only if both sticks are gone.");
    println!("At least {} characters and different from the stick password. 9 or more random words.\n", SHORTEST_LAST);
    let password = loop {
        let first = ask("Last-ditch password: ")?;
        if first.chars().count() < SHORTEST_LAST {
            println!("Too short. Use at least {} characters.", SHORTEST_LAST);
            continue;
        }
        if first != ask("Last-ditch password again: ")? {
            println!("Those two differ. Try again.");
            continue;
        }
        println!("Checking that it differs from the stick password...");
        if open(&fs::read_to_string(everyday).map_err(|e| e.to_string())?, &first).is_ok() {
            println!("That is the stick password. Choose a different one.");
            continue;
        }
        break first;
    };
    let key = from_password(&password)?;
    let public = hex(key.verifying_key().as_bytes());
    if !works(&from_password(&password)?, &public) {
        return Err("The key did not pass its test.".into());
    }
    fs::create_dir_all(public_folder).map_err(|e| e.to_string())?;
    fs::write(target, &public).map_err(|e| e.to_string())?;
    println!("OK. Last-ditch key set up. Only its public half was saved.");
    Ok(())
}

/// Signs a throwaway message and checks it against the saved public half,
/// which is what an agent would do with a real command.
fn prove(key: &SigningKey, public_file: &Path) -> Result<(), String> {
    let saved = fs::read_to_string(public_file).map_err(|e| e.to_string())?;
    if !works(key, saved.trim()) {
        return Err("FAILED: this does not match the saved public key.".into());
    }
    println!("PASSED: signed a test message and it checked out.");
    Ok(())
}

/// Replaces a password-locked key with one that only this computer can use,
/// after checking the new one works. The old file stays until then.
fn stick_only(file: &Path, public_file: &Path) -> Result<(), String> {
    let text = fs::read_to_string(file).map_err(|e| e.to_string())?;
    if laptop::is_laptop_key(&text) {
        return Err("That stick is already set up this way.".into());
    }
    println!("Type your stick password one last time.");
    let key = open(&text, &ask("Stick password: ")?)?;
    prove(&key, public_file)?;
    let new = file.with_extension("new");
    fs::write(&new, laptop::seal(&key)?).map_err(|e| e.to_string())?;
    prove(&laptop::open(&fs::read_to_string(&new).map_err(|e| e.to_string())?)?, public_file)?;
    fs::rename(&new, file).map_err(|e| e.to_string())?;
    println!("DONE. This stick now works on this computer with no password.");
    Ok(())
}

fn release_message(version: &str, program: &str) -> Result<Vec<u8>, String> {
    let mut message = format!("legacyagent\n{}\n", version).into_bytes();
    message.extend(fs::read(program).map_err(|e| e.to_string())?);
    Ok(message)
}

/// Signs an agent release with whichever key stick is plugged in.
fn sign_release(version: &str, program: &str) -> Result<(), String> {
    use ed25519_dalek::Signer;
    let found = (b'D'..=b'Z').find_map(|drive| {
        ["everyday", "backup"].iter().find_map(|role| {
            let path = format!("{}:\\logdrift-key\\logdrift-{}.key", drive as char, role);
            fs::read_to_string(&path).ok()
        })
    });
    let text = found.ok_or("No key stick found. Plug it in and run this again.")?;
    let key = if laptop::is_laptop_key(&text) { laptop::open(&text)? } else { open(&text, &ask("Stick password: ")?)? };
    let signature = key.sign(&release_message(version, program)?);
    println!("{}", signature.to_bytes().iter().map(|b| format!("{:02x}", b)).collect::<String>());
    Ok(())
}

/// What an agent does with that signature.
fn check_release(version: &str, program: &str, signature: &str, folder: &str) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let bytes = |text: &str| (0..text.len() / 2).filter_map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()).collect::<Vec<u8>>();
    let signature = Signature::from_slice(&bytes(signature.trim())).map_err(|_| "That is not a signature.")?;
    let message = release_message(version, program)?;
    for role in ["everyday", "backup", "lastditch"] {
        let public = fs::read_to_string(Path::new(folder).join(format!("{}.pub", role))).map_err(|e| e.to_string())?;
        let Ok(public) = <[u8; 32]>::try_from(bytes(public.trim()).as_slice()) else { continue };
        if VerifyingKey::from_bytes(&public).map(|k| k.verify_strict(&message, &signature).is_ok()).unwrap_or(false) {
            println!("PASSED: the agents will accept this ({} key).", role);
            return Ok(());
        }
    }
    Err("FAILED: the agents would refuse this signature.".into())
}

fn create(role: &str, folder: &Path, public_folder: &Path) -> Result<(), String> {
    let (title, letter) = match role {
        "everyday" => ("EVERYDAY stick  -  your stick password", "(sticks)"),
        "backup" => ("BACKUP stick  -  type the same stick password again", "(sticks)"),
        _ => return Err("The role is 'everyday' or 'backup'.".into()),
    };
    let target = folder.join(format!("logdrift-{}.key", role));
    if target.exists() {
        return Err(format!("{} already exists. It was left alone.", target.display()));
    }
    println!("\n=== {} ===", title);
    println!("Write the password on paper first. At least {} characters; 7 or 8 random words is good.", SHORTEST);
    println!("Nothing shows while you type.\n");
    let password = loop {
        let first = ask(&format!("Password {}: ", letter))?;
        if first.chars().count() < SHORTEST {
            println!("Too short. Use at least {} characters.", SHORTEST);
            continue;
        }
        if first != ask(&format!("Password {} again: ", letter))? {
            println!("Those two differ. Try again.");
            continue;
        }
        break first;
    };

    println!("Creating the key (a few seconds)...");
    let key = new_key();
    let public = hex(key.verifying_key().as_bytes());
    let text = seal(&key, &password)?;
    fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
        .map_err(|e| format!("Could not write to the stick: {}", e))?;
    // read it back from the stick and prove it opens and signs
    let again = open(&fs::read_to_string(&target).map_err(|e| e.to_string())?, &password)?;
    if !works(&again, &public) {
        return Err("The saved key did not pass its test.".into());
    }
    fs::create_dir_all(public_folder).map_err(|e| e.to_string())?;
    fs::write(public_folder.join(format!("{}.pub", role)), &public).map_err(|e| e.to_string())?;
    println!("OK. Saved and tested: {}", target.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["new", role, folder, public] => create(role, Path::new(folder), Path::new(public)),
        ["lastditch", public, everyday] => last_ditch(Path::new(public), Path::new(everyday)),
        ["test", file, public] => fs::read_to_string(file)
            .map_err(|e| e.to_string())
            .and_then(|text| open(&text, &ask("Stick password: ")?))
            .and_then(|key| prove(&key, Path::new(public))),
        ["testlast", public] => ask("Last-ditch password (or just Enter to skip): ").and_then(|words| {
            if words.is_empty() {
                println!("Skipped.");
                return Ok(());
            }
            println!("Working it out (a few seconds)...");
            from_password(&words).and_then(|key| prove(&key, Path::new(public)))
        }),
        ["stickonly", file, public] => stick_only(Path::new(file), Path::new(public)),
        ["signrelease", version, program] => sign_release(version, program),
        ["checkrelease", version, program, signature, folder] => check_release(version, program, signature, folder),
        ["check", file] => fs::read_to_string(file)
            .map_err(|e| e.to_string())
            .and_then(|text| open(&text, &ask("Password: ")?))
            .map(|_| println!("OK. The password opens this key.")),
        _ => Err("Usage: new <everyday|backup> <usb folder> <public folder> | lastditch <public folder> <key file> | check <key file>".into()),
    };
    if let Err(e) = result {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}
