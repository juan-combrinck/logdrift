//! Runs a command that was signed with the admin's key: PowerShell or CMD, with
//! a time limit and a ceiling per hour. Nothing runs without a valid signature.

use crate::command;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

const TRUSTED: [&str; 3] = [
    include_str!("../../signer/keys/everyday.pub"),
    include_str!("../../signer/keys/backup.pub"),
    include_str!("../../signer/keys/lastditch.pub"),
];
const KEY_NAMES: [&str; 3] = ["everyday", "backup", "lastditch"];
const DONE_FILE: &str = "commands-done.txt";
const PER_HOUR: usize = 60;
const TIME_LIMIT: Duration = Duration::from_secs(120);
const OUTPUT_LIMIT: usize = 20_000;

/// The command reaches PowerShell as data and is evaluated there, so no
/// quoting of it is ever needed.
const POWERSHELL: &str = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; \
    Invoke-Expression $env:LOGDRIFT_COMMAND | Out-String -Width 160";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Remembers what ran, so a command cannot be replayed and there is a ceiling
/// on how many run in an hour. Returns why not, if not.
fn admit(file: &str, nonce: &str, now: i64) -> Result<(), String> {
    let before = std::fs::read_to_string(file).unwrap_or_default();
    let recent: Vec<(i64, &str)> = before
        .lines()
        .filter_map(|l| l.split_once(' ').and_then(|(t, n)| Some((t.parse().ok()?, n))))
        .filter(|(t, _)| now - t < 3600)
        .collect();
    if recent.iter().any(|(_, n)| *n == nonce) {
        return Err("already carried out once".into());
    }
    if recent.len() >= PER_HOUR {
        return Err("too many commands in the last hour".into());
    }
    let mut after: String = recent.iter().map(|(t, n)| format!("{} {}\n", t, n)).collect();
    after.push_str(&format!("{} {}\n", now, nonce));
    // if it cannot be remembered, it is not run
    std::fs::write(file, after).map_err(|e| format!("could not record the command: {}", e))
}

/// Reads a pipe to the end, keeping only the first part.
fn collect(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let (mut kept, mut chunk) = (Vec::new(), [0u8; 4096]);
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if kept.len() < OUTPUT_LIMIT * 2 {
                kept.extend_from_slice(&chunk[..n]);
            }
        }
        kept
    })
}

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(CHARS[(b0 >> 2) as usize] as char);
        out.push(CHARS[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { CHARS[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { CHARS[(b2 & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// PowerShell's own encoded-command form, so nothing about quoting a
/// command-line string is ever a concern here.
fn encode_ps(text: &str) -> String {
    let script = format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; {}", text);
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64_encode(&bytes)
}

/// Best effort: asks Windows who is actually signed in on the physical screen
/// and starts the command on their desktop instead of hidden in this
/// service's own session. No output is captured here - the point is that a
/// person sees it happen, not that LogDrift reads it back afterwards. If no
/// one is signed in, or Windows refuses, this fails safely and runs nothing.
/// Known limitation: the new process inherits this service's environment,
/// not the signed-in user's profile variables - fine for a diagnostic window,
/// not a reason to rely on %USERPROFILE% being right.
fn show_on_desktop(action: &str, text: &str) -> (bool, String) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary};
    use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{CreateProcessAsUserW, CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW};

    const MAXIMUM_ALLOWED: u32 = 0x02000000;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };

    let command_line = match action {
        "cmd" => format!("cmd.exe /d /s /k \"{}\"", text),
        "powershell" => format!("powershell.exe -NoProfile -NonInteractive -NoExit -EncodedCommand {}", encode_ps(text)),
        _ => return (false, "this agent has no such action".into()),
    };

    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == 0xFFFFFFFF {
            return (false, "No one is signed in on that screen right now.".into());
        }
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return (false, "Could not reach that computer's signed-in desktop.".into());
        }
        let mut primary_token: HANDLE = std::ptr::null_mut();
        let duped = DuplicateTokenEx(user_token, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary_token);
        CloseHandle(user_token);
        if duped == 0 {
            return (false, "Could not prepare that desktop session.".into());
        }

        let mut desktop = wide("winsta0\\default");
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmdline = wide(&command_line);

        let ok = CreateProcessAsUserW(
            primary_token,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        );
        CloseHandle(primary_token);
        if ok == 0 {
            return (false, "Windows refused to start it on that desktop.".into());
        }
        CloseHandle(info.hProcess);
        CloseHandle(info.hThread);
    }
    (true, "Started on the signed-in user's own screen. Output is not captured here - ask them, or run it again without 'show' if you need it back in the dashboard.".into())
}

/// Captures the signed-in user's screen every ~400ms for `seconds`. There is
/// no on-screen sign that this is happening - the dashboard side is
/// responsible for only using this when it's already known to be fine.
/// The helper writes each frame to a fresh temp folder as a small file; this
/// side just polls that folder, uploads, and deletes - simpler and easier to
/// get right than threading pipe handles through CreateProcessAsUserW.
fn watch_screen(seconds: u32, sender: &crate::sender::Sender, log: &dyn Fn(&str), cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> (bool, String) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary};
    use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    const MAXIMUM_ALLOWED: u32 = 0x02000000;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };

    let mut suffix = [0u8; 8];
    let _ = getrandom::getrandom(&mut suffix);
    let folder = std::env::temp_dir().join(format!("logdrift-watch-{}", hex(&suffix)));
    if fs::create_dir_all(&folder).is_err() {
        return (false, "Could not prepare a folder for the capture.".into());
    }
    // this folder is SYSTEM's own temp dir (this process's), but the capture
    // helper below runs as the signed-in user - without this, it cannot
    // write a single frame, or even its own error if something else fails
    let _ = Command::new("icacls.exe").args([folder.to_str().unwrap_or("."), "/grant", "*S-1-5-11:(OI)(CI)F"]).output();
    let folder_str = folder.to_string_lossy().replace('\\', "\\\\");

    // wrapped in an outer try/catch too: with the window hidden there is no
    // other way to see a setup failure (a bad assembly load, no desktop, etc).
    // $dot is a fully transparent, invisible form - it exists only to give
    // the Timer a message loop to run on; nothing about it is ever shown.
    let script = format!(
        "try {{ \
           Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
           $deadline=(Get-Date).AddSeconds({seconds}); $n=0; \
           $dot=New-Object Windows.Forms.Form; $dot.FormBorderStyle='None'; $dot.ShowInTaskbar=$false; \
           $dot.Opacity=0; $dot.Size=New-Object Drawing.Size(1,1); $dot.Show(); \
           $jpegCodec=[Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object {{ $_.MimeType -eq 'image/jpeg' }}; \
           $encParams=New-Object Drawing.Imaging.EncoderParameters(1); \
           $encParams.Param[0]=New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality,[int64]45); \
           $timer=New-Object Windows.Forms.Timer; $timer.Interval=50; \
           $timer.Add_Tick({{ \
             if ((Get-Date) -ge $deadline) {{ $timer.Stop(); $dot.Close(); [Windows.Forms.Application]::Exit(); return }}; \
             try {{ \
               $b=[Windows.Forms.SystemInformation]::VirtualScreen; $bmp=New-Object Drawing.Bitmap $b.Width,$b.Height; \
               $g=[Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size); \
               $p=\"{folder}\\f$n.tmp\"; $bmp.Save($p,$jpegCodec,$encParams); \
               Rename-Item $p \"{folder}\\f$n.jpg\"; $n++; $g.Dispose(); $bmp.Dispose() \
             }} catch {{ try {{ $_ | Out-String | Out-File \"{folder}\\error.txt\" -Append }} catch {{}} }} \
           }}); \
           $timer.Start(); [Windows.Forms.Application]::Run($dot) \
         }} catch {{ try {{ $_ | Out-String | Out-File \"{folder}\\error.txt\" -Append }} catch {{}} }}",
        seconds = seconds,
        folder = folder_str,
    );
    let script_bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let command_line = format!(
        "powershell.exe -NoProfile -NonInteractive -STA -WindowStyle Hidden -EncodedCommand {}",
        base64_encode(&script_bytes)
    );

    let result: Result<u32, String> = (|| unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == 0xFFFFFFFF {
            return Err("No one is signed in on that screen right now.".into());
        }
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return Err("Could not reach that computer's signed-in desktop.".into());
        }
        let mut primary_token: HANDLE = std::ptr::null_mut();
        let duped = DuplicateTokenEx(user_token, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary_token);
        CloseHandle(user_token);
        if duped == 0 {
            return Err("Could not prepare that desktop session.".into());
        }

        let mut desktop = wide("winsta0\\default");
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmdline = wide(&command_line);

        let ok = CreateProcessAsUserW(
            primary_token,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        );
        CloseHandle(primary_token);
        if ok == 0 {
            return Err("Windows refused to start the capture on that desktop.".into());
        }

        // poll the folder until the helper's own process ends (it closes itself
        // once the deadline passes); a hard ceiling in case it never does
        let started = Instant::now();
        let mut sent = 0u32;
        loop {
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "jpg").unwrap_or(false) {
                    if let Ok(bytes) = fs::read(&path) {
                        if sender.send_watch_frame(&bytes).is_err() {
                            log("a watch frame could not be sent");
                        } else {
                            sent += 1;
                        }
                    }
                    let _ = fs::remove_file(&path);
                }
            }
            let done = WaitForSingleObject(info.hProcess, 0) == 0;
            let stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
            if done || stopped || started.elapsed() > Duration::from_secs(seconds as u64 + 10) {
                if !done {
                    TerminateProcess(info.hProcess, 1);
                }
                if stopped && !done {
                    log("watch session stopped early from the dashboard");
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        CloseHandle(info.hProcess);
        CloseHandle(info.hThread);
        log(&format!("watch session sent {} frame(s)", sent));
        Ok(sent)
    })();

    let error_text = fs::read_to_string(folder.join("error.txt")).ok().filter(|t| !t.trim().is_empty());
    let was_stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
    let _ = fs::remove_dir_all(&folder);
    match result {
        Ok(0) if was_stopped => (true, "Watch session stopped early, before any frame was sent.".into()),
        Ok(0) => (false, error_text.unwrap_or_else(|| "The capture started but sent no frames, and left no error. Unknown failure.".into())),
        Ok(sent) if was_stopped => (true, format!("Watch session stopped early. {} frame(s) sent.", sent)),
        Ok(sent) => (true, format!("Watch session finished. {} frame(s) sent.", sent)),
        Err(e) => (false, format!("{}{}", e, error_text.map(|t| format!(" ({})", t.trim())).unwrap_or_default())),
    }
}

/// Same shape as `watch_screen`, plus a second channel the other way: this
/// side polls the dashboard for queued mouse/keyboard events and drops them
/// in the same folder as a small JSON file; the helper picks them up on its
/// next tick and injects them on the signed-in user's own desktop. As with
/// watching, there is no on-screen sign - that is handled entirely outside
/// this agent now.
fn control_screen(seconds: u32, sender: &crate::sender::Sender, log: &dyn Fn(&str), cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> (bool, String) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary};
    use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    const MAXIMUM_ALLOWED: u32 = 0x02000000;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };

    let mut suffix = [0u8; 8];
    let _ = getrandom::getrandom(&mut suffix);
    let folder = std::env::temp_dir().join(format!("logdrift-control-{}", hex(&suffix)));
    if fs::create_dir_all(&folder).is_err() {
        return (false, "Could not prepare a folder for the session.".into());
    }
    let _ = Command::new("icacls.exe").args([folder.to_str().unwrap_or("."), "/grant", "*S-1-5-11:(OI)(CI)F"]).output();
    let folder_str = folder.to_string_lossy().replace('\\', "\\\\");

    let script = format!(
        "try {{ \
           $env:TEMP=\"{folder}\"; $env:TMP=\"{folder}\"; \
           Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
           Add-Type -Namespace Ctl -Name Native -MemberDefinition '[DllImport(\"user32.dll\")] public static extern void mouse_event(uint f, uint dx, uint dy, uint data, int extra);'; \
           $deadline=(Get-Date).AddSeconds({seconds}); $n=0; \
           $dot=New-Object Windows.Forms.Form; $dot.FormBorderStyle='None'; $dot.ShowInTaskbar=$false; \
           $dot.Opacity=0; $dot.Size=New-Object Drawing.Size(1,1); $dot.Show(); \
           $jpegCodec=[Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object {{ $_.MimeType -eq 'image/jpeg' }}; \
           $encParams=New-Object Drawing.Imaging.EncoderParameters(1); \
           $encParams.Param[0]=New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality,[int64]45); \
           $timer=New-Object Windows.Forms.Timer; $timer.Interval=80; \
           $timer.Add_Tick({{ \
             if ((Get-Date) -ge $deadline) {{ $timer.Stop(); $dot.Close(); [Windows.Forms.Application]::Exit(); return }}; \
             try {{ \
               $b=[Windows.Forms.SystemInformation]::VirtualScreen; $bmp=New-Object Drawing.Bitmap $b.Width,$b.Height; \
               $g=[Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size); \
               $p=\"{folder}\\f$n.tmp\"; $bmp.Save($p,$jpegCodec,$encParams); \
               Rename-Item $p \"{folder}\\f$n.jpg\"; $n++; $g.Dispose(); $bmp.Dispose(); \
               Get-ChildItem -Path \"{folder}\" -Filter 'in-*.json' -ErrorAction SilentlyContinue | ForEach-Object {{ \
                 try {{ \
                   $raw=Get-Content $_.FullName -Raw; Remove-Item $_.FullName -ErrorAction SilentlyContinue; \
                   foreach ($ev in ($raw | ConvertFrom-Json)) {{ \
                     switch ($ev.t) {{ \
                       'move' {{ [Windows.Forms.Cursor]::Position=New-Object Drawing.Point(($b.Location.X+[int]$ev.x),($b.Location.Y+[int]$ev.y)) }} \
                       'down' {{ if ($ev.b -eq 'right') {{ [Ctl.Native]::mouse_event(0x0008,0,0,0,0) }} else {{ [Ctl.Native]::mouse_event(0x0002,0,0,0,0) }} }} \
                       'up'   {{ if ($ev.b -eq 'right') {{ [Ctl.Native]::mouse_event(0x0010,0,0,0,0) }} else {{ [Ctl.Native]::mouse_event(0x0004,0,0,0,0) }} }} \
                       'key'  {{ [Windows.Forms.SendKeys]::SendWait([string]$ev.k) }} \
                     }} \
                   }} \
                 }} catch {{ try {{ $_ | Out-String | Out-File \"{folder}\\error.txt\" -Append }} catch {{}} }} \
               }} \
             }} catch {{ try {{ $_ | Out-String | Out-File \"{folder}\\error.txt\" -Append }} catch {{}} }} \
           }}); \
           $timer.Start(); [Windows.Forms.Application]::Run($dot) \
         }} catch {{ try {{ $_ | Out-String | Out-File \"{folder}\\error.txt\" -Append }} catch {{}} }}",
        seconds = seconds,
        folder = folder_str,
    );
    let script_bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let command_line = format!(
        "powershell.exe -NoProfile -NonInteractive -STA -WindowStyle Hidden -EncodedCommand {}",
        base64_encode(&script_bytes)
    );

    let result: Result<u32, String> = (|| unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == 0xFFFFFFFF {
            return Err("No one is signed in on that screen right now.".into());
        }
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return Err("Could not reach that computer's signed-in desktop.".into());
        }
        let mut primary_token: HANDLE = std::ptr::null_mut();
        let duped = DuplicateTokenEx(user_token, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary_token);
        CloseHandle(user_token);
        if duped == 0 {
            return Err("Could not prepare that desktop session.".into());
        }

        let mut desktop = wide("winsta0\\default");
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmdline = wide(&command_line);

        let ok = CreateProcessAsUserW(
            primary_token,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        );
        CloseHandle(primary_token);
        if ok == 0 {
            return Err("Windows refused to start the session on that desktop.".into());
        }

        let started = Instant::now();
        let mut sent = 0u32;
        loop {
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "jpg").unwrap_or(false) {
                    if let Ok(bytes) = fs::read(&path) {
                        if sender.send_watch_frame(&bytes).is_err() {
                            log("a frame could not be sent");
                        } else {
                            sent += 1;
                        }
                    }
                    let _ = fs::remove_file(&path);
                }
            }
            let events = sender.poll_control_input();
            if !events.is_empty() {
                let mut batch_suffix = [0u8; 4];
                let _ = getrandom::getrandom(&mut batch_suffix);
                let name = format!("in-{}", hex(&batch_suffix));
                let tmp = folder.join(format!("{}.tmp", name));
                let fin = folder.join(format!("{}.json", name));
                if fs::write(&tmp, serde_json::Value::Array(events).to_string()).is_ok() {
                    let _ = fs::rename(&tmp, &fin);
                }
            }
            let done = WaitForSingleObject(info.hProcess, 0) == 0;
            let stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
            if done || stopped || started.elapsed() > Duration::from_secs(seconds as u64 + 10) {
                if !done {
                    TerminateProcess(info.hProcess, 1);
                }
                if stopped && !done {
                    log("control session stopped early from the dashboard");
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        CloseHandle(info.hProcess);
        CloseHandle(info.hThread);
        log(&format!("control session sent {} frame(s)", sent));
        Ok(sent)
    })();

    let error_text = fs::read_to_string(folder.join("error.txt")).ok().filter(|t| !t.trim().is_empty());
    let was_stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
    let _ = fs::remove_dir_all(&folder);
    match result {
        Ok(0) if was_stopped => (true, "Control session stopped early, before any frame was sent.".into()),
        Ok(0) => (false, error_text.unwrap_or_else(|| "The session started but sent no frames, and left no error. Unknown failure.".into())),
        Ok(sent) if was_stopped => (true, format!("Control session stopped early. {} frame(s) sent.", sent)),
        Ok(sent) => (true, format!("Control session finished. {} frame(s) sent.", sent)),
        Err(e) => (false, format!("{}{}", e, error_text.map(|t| format!(" ({})", t.trim())).unwrap_or_default())),
    }
}

fn execute(action: &str, text: &str, show: bool, limit: Duration) -> (bool, String) {
    if show {
        return show_on_desktop(action, text);
    }
    let mut program = match action {
        "powershell" => {
            let mut c = Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-Command", POWERSHELL]).env("LOGDRIFT_COMMAND", text);
            c
        }
        "cmd" => {
            let mut c = Command::new("cmd.exe");
            // CMD does its own reading of the line, so it is passed through untouched
            c.raw_arg("/d /s /c \"").raw_arg(text).raw_arg("\"");
            c
        }
        _ => return (false, "this agent has no such action".into()),
    };
    // nothing can be typed back: prompts end at once instead of hanging
    let mut child = match program.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("could not start: {}", e)),
    };
    let (out, err) = (child.stdout.take().map(collect), child.stderr.take().map(collect));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < limit => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                // end it together with anything it started
                let _ = Command::new("taskkill.exe").args(["/T", "/F", "/PID", &child.id().to_string()]).output();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut bytes = out.and_then(|h| h.join().ok()).unwrap_or_default();
    bytes.extend(err.and_then(|h| h.join().ok()).unwrap_or_default());
    let mut result: String = String::from_utf8_lossy(&bytes).chars().take(OUTPUT_LIMIT).collect();
    if bytes.len() > OUTPUT_LIMIT {
        result.push_str("\n... output cut off ...");
    }
    match status {
        Some(s) => (s.success(), result),
        None => (false, format!("{}\nStopped: it ran longer than {} seconds.", result, limit.as_secs())),
    }
}

/// Where files sent from the dashboard are saved. Readable by every user, changeable only by SYSTEM and administrators.
const RECEIVED_DIR: &str = "LogDrift-Received";
const MAX_RECEIVED: u64 = 50 * 1024 * 1024;

fn good_file_name(name: &str) -> bool {
    let n = name.chars().count();
    if n == 0 || n > 120 || name.ends_with('.') || name.ends_with(' ') || name.starts_with(' ') || name == "." || name == ".." {
        return false;
    }
    if name.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c) || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    !["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"].contains(&stem.as_str())
}

fn icacls(args: &[&str]) -> bool {
    Command::new("icacls.exe").args(args).creation_flags(0x0800_0000).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false)
}

/// `name|size|sha256`, all three signed by the admin. Downloads the file, saves it only if it matches exactly,
/// and never opens or runs it.
fn receive_file(argument: &str, sender: &crate::sender::Sender, log: &dyn Fn(&str)) -> (bool, String) {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::windows::fs::MetadataExt;
    let parts: Vec<&str> = argument.split('|').collect();
    let size: u64 = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    if parts.len() != 3 || !good_file_name(parts[0]) || size == 0 || size > MAX_RECEIVED
        || parts[2].len() != 64 || !parts[2].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return (false, "The file request was not valid. Nothing was saved.".into());
    }
    let (name, sha) = (parts[0], parts[2]);
    log(&format!("file {} ({} bytes) signed for this PC", name, size));
    let bytes = match sender.download_file(sha, size) {
        Ok(b) => b,
        Err(e) => return (false, format!("Could not download the file from the server: {}. Nothing was saved.", e)),
    };
    let got: String = Sha256::digest(&bytes).iter().map(|b| format!("{:02x}", b)).collect();
    if bytes.len() as u64 != size || got != sha {
        return (false, "The downloaded file does not match what was approved (size or fingerprint differs). Nothing was saved.".into());
    }
    let public = std::env::var("PUBLIC").unwrap_or_else(|_| "C:\\Users\\Public".into());
    let dir = std::path::Path::new(&public).join(RECEIVED_DIR);
    if fs::symlink_metadata(&dir).map(|m| m.file_attributes() & 0x400 != 0).unwrap_or(false) {
        return (false, "The save folder is a link, so it was not used. Nothing was saved.".into());
    }
    if let Err(e) = fs::create_dir_all(&dir) {
        return (false, format!("Could not create the save folder: {}", e));
    }
    let d = dir.to_string_lossy().to_string();
    // the folder must be ours before anything goes in: owned by SYSTEM, users may only read
    if !icacls(&[&d, "/setowner", "*S-1-5-18"]) || !icacls(&[&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"]) {
        return (false, "Could not lock the save folder, so nothing was saved.".into());
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 1..100 {
        let file = if n == 1 { name.to_string() } else { format!("{} ({}){}", stem, n, ext) };
        let path = dir.join(&file);
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
                    drop(f);
                    let _ = fs::remove_file(&path);
                    return (false, format!("Could not write the file: {}", e));
                }
                log(&format!("file saved to {}", path.display()));
                return (true, format!("Saved to {} ({} bytes, fingerprint checked). It was only saved, not opened or run.", path.display(), size));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return (false, format!("Could not create the file: {}", e)),
        }
    }
    (false, "Too many files with that name already. Nothing was saved.".into())
}

/// Checks one delivered command and carries it out. Always answers, so that a
/// refusal is seen on the server too.
pub fn handle(envelope: &Value, host: &str, log: &dyn Fn(&str), sender: &crate::sender::Sender, cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> Value {
    let field = |name: &str| envelope[name].as_str().unwrap_or("").to_string();
    let (id, pass, text, signature) = (field("id"), field("pass"), field("command"), field("signature"));
    let answer = |ok: bool, refused: bool, key: &str, output: String| {
        json!({"id": id, "ok": ok, "refused": refused, "key": key, "output": output})
    };
    match command::check(&pass, &text, &signature, &TRUSTED, host, now()) {
        Err(why) => {
            log(&format!("command refused: {}", why));
            answer(false, true, "", format!("Refused: {}", why))
        }
        Ok(c) => {
            let key = KEY_NAMES[c.master.min(2)];
            if let Err(why) = admit(DONE_FILE, &c.nonce, now()) {
                log(&format!("command refused: {}", why));
                return answer(false, true, key, format!("Refused: {}", why));
            }
            if c.action == "sendfile" {
                let (ok, output) = receive_file(&c.argument, sender, log);
                return answer(ok, false, key, output);
            }
            if c.action == "watch" {
                let seconds: u32 = c.argument.parse().unwrap_or(0).clamp(10, 900);
                log(&format!("watch session signed with the {} key: {} seconds", key, seconds));
                match crate::live::drive("watch", seconds, sender, log, cancel) {
                    Ok(n) if n > 0 => {
                        let stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
                        return answer(true, false, key, format!("Watch session {}. {} frame(s) sent.", if stopped { "stopped early" } else { "finished" }, n));
                    }
                    Ok(_) => log("live session sent no frames, falling back to the older capture"),
                    Err(e) => log(&format!("live session could not start ({}), falling back to the older capture", e)),
                }
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    return answer(true, false, key, "Watch session stopped early.".into());
                }
                let (ok, output) = watch_screen(seconds, sender, log, cancel);
                return answer(ok, false, key, output);
            }
            if c.action == "control" {
                let seconds: u32 = c.argument.parse().unwrap_or(0).clamp(10, 1800);
                log(&format!("control session signed with the {} key: {} seconds", key, seconds));
                match crate::live::drive("control", seconds, sender, log, cancel) {
                    Ok(n) if n > 0 => {
                        let stopped = cancel.load(std::sync::atomic::Ordering::SeqCst);
                        return answer(true, false, key, format!("Control session {}. {} frame(s) sent.", if stopped { "stopped early" } else { "finished" }, n));
                    }
                    Ok(_) => log("live session sent no frames, falling back to the older capture"),
                    Err(e) => log(&format!("live session could not start ({}), falling back to the older capture", e)),
                }
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    return answer(true, false, key, "Control session stopped early.".into());
                }
                let (ok, output) = control_screen(seconds, sender, log, cancel);
                return answer(ok, false, key, output);
            }
            log(&format!("{} command signed with the {} key: {}{}", c.action, key, c.argument, if c.show { " (shown on screen)" } else { "" }));
            let (ok, output) = execute(&c.action, &c.argument, c.show, TIME_LIMIT);
            answer(ok, false, key, output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_both_shells_with_limits_and_refuses_the_rest() {
        let file = std::env::temp_dir().join(format!("logdrift-done-{}.txt", std::process::id()));
        let file = file.to_str().unwrap();
        let _ = std::fs::remove_file(file);
        assert!(admit(file, "a", 1000).is_ok());
        assert!(admit(file, "a", 1001).is_err());
        for n in 0..PER_HOUR - 1 {
            admit(file, &format!("n{}", n), 1002).unwrap();
        }
        assert!(admit(file, "one-too-many", 1003).is_err());
        assert!(admit(file, "later", 5000).is_ok());
        std::fs::remove_file(file).unwrap();

        let normal = Duration::from_secs(60);
        let (ok, text) = execute("powershell", "'he said \"hi\"' ; (1+2)", false, normal);
        assert!(ok && text.contains("he said \"hi\"") && text.contains('3'), "{}", text);
        let (ok, text) = execute("cmd", "echo \"a b\" && echo second", false, normal);
        assert!(ok && text.contains("\"a b\"") && text.contains("second"), "{}", text);
        // a question gets no answer instead of waiting for one
        let (_, text) = execute("cmd", "set /p x=Sure? & echo done", false, normal);
        assert!(text.contains("done"), "{}", text);
        let (ok, text) = execute("cmd", "ping -n 30 127.0.0.1", false, Duration::from_secs(2));
        assert!(!ok && text.contains("Stopped"), "{}", text);
        assert!(!execute("format-disk", "", false, normal).0);

        let sender = crate::sender::Sender::new("http://x/ingest", "k", "logdrift-test-queue.tmp", 1, None).unwrap();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refused = handle(&json!({"id": "1", "command": "x", "pass": "y", "signature": "z"}), "PC", &|_| {}, &sender, &cancel);
        assert_eq!(refused["refused"], true);
    }

    #[test]
    fn saves_a_sent_file_only_when_it_matches_exactly() {
        use sha2::{Digest, Sha256};
        use std::io::{Read as _, Write as _};
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let sha: String = Sha256::digest(&data).iter().map(|b| format!("{:02x}", b)).collect();
        let served = std::sync::Arc::new(std::sync::Mutex::new(data.clone()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = served.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut s = stream.unwrap();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let bytes = body.lock().unwrap().clone();
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
                let _ = s.write_all(&bytes);
            }
        });
        let public = std::env::temp_dir().join(format!("logdrift-public-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&public);
        std::fs::create_dir_all(&public).unwrap();
        std::env::set_var("PUBLIC", &public);
        let sender = crate::sender::Sender::new(&format!("http://127.0.0.1:{}/ingest", port), "k", "logdrift-test-queue2.tmp", 1, None).unwrap();
        let log = |_: &str| {};
        let arg = |name: &str, size: usize, sha: &str| format!("{}|{}|{}", name, size, sha);

        let (ok, text) = receive_file(&arg("report.pdf", data.len(), &sha), &sender, &log);
        assert!(ok, "{}", text);
        let saved = public.join(RECEIVED_DIR).join("report.pdf");
        assert_eq!(std::fs::read(&saved).unwrap(), data);
        // the same name again never overwrites
        let (ok, _) = receive_file(&arg("report.pdf", data.len(), &sha), &sender, &log);
        assert!(ok && public.join(RECEIVED_DIR).join("report (2).pdf").exists());
        // a file that is not what was approved is refused and nothing is written
        let (ok, text) = receive_file(&arg("other.pdf", data.len(), &"0".repeat(64)), &sender, &log);
        assert!(!ok && text.contains("does not match"), "{}", text);
        assert!(!public.join(RECEIVED_DIR).join("other.pdf").exists());
        let (ok, _) = receive_file(&arg("short.pdf", data.len() - 1, &sha), &sender, &log);
        assert!(!ok && !public.join(RECEIVED_DIR).join("short.pdf").exists());
        // names that could escape the folder or mean something special are refused before any download
        for bad in ["..\\evil.exe", "a/b.txt", "con.txt", "x.", "a:b", ""] {
            let (ok, text) = receive_file(&arg(bad, data.len(), &sha), &sender, &log);
            assert!(!ok && text.contains("not valid"), "{} {}", bad, text);
        }
        assert!(!receive_file("a.txt|5", &sender, &log).0);
        let _ = std::fs::remove_dir_all(&public);
    }
}
