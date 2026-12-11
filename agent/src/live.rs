//! Native live session (watch / control), replacing the PowerShell capture loop.
//!
//! Two halves in the same program file, so a signed self-update delivers both:
//!  * `drive` runs inside the service (SYSTEM). It makes the session folder, starts
//!    this same exe in the signed-in user's desktop with `--live-helper`, and
//!    carries frames out to the collector and input in from it.
//!  * `helper_main` runs as that user. It grabs the screen, sends only frames that
//!    changed, and injects mouse / keyboard with SendInput.
//!
//! The two halves talk over two private named pipes (one per direction, since one
//! synchronous pipe handle cannot read and write at once). The collector address
//! and keys never reach the user's side.
//!
//! The session folder keeps its old names (`logdrift-watch-*` / `logdrift-control-*`)
//! and a marker file inside it for the whole session, so anything outside the agent
//! that looks for them keeps working.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::h264;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, CAPTUREBLT, DIB_RGB_COLORS,
    SRCCOPY,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW, SecurityImpersonation, SetTokenInformation, TokenElevationType,
    TokenLinkedToken, TokenPrimary, TokenSessionId, TokenUser, LUID_AND_ATTRIBUTES, SECURITY_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_DUPLICATE, TOKEN_LINKED_TOKEN, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop, HDESK, UOI_NAME};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DrawIconEx, GetCursorInfo, GetSystemMetrics, SetProcessDPIAware, CURSORINFO, CURSOR_SHOWING, DI_NORMAL, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

const PIPE_ACCESS_OUTBOUND: u32 = 0x0000_0002; // server writes (service -> helper input)
const PIPE_ACCESS_INBOUND: u32 = 0x0000_0001; // server reads (helper -> service frames)
/// byte stream, blocking, and never reachable from another computer
const PIPE_MODE: u32 = 0x0000_0008;
/// Longest side we ever send. Bigger screens are scaled down; input is scaled back up.
const MAX_WIDTH: usize = 2048;
const JPEG_QUALITY: u8 = 55;
/// Even if nothing changed, say so this often so the viewer knows we are alive.
const KEEPALIVE: Duration = Duration::from_millis(900);
const FRAME_GAP: Duration = Duration::from_millis(33); // about 30 frames a second at most
/// For a moment after the person at the dashboard clicks or types, look at the screen much more often,
/// so the result of the click is on its way within a few milliseconds instead of up to a whole frame later.
const FAST_GAP: Duration = Duration::from_millis(5);
const FAST_FOR_MS: u64 = 500;
/// Bit rate of the H.264 stream: crisp text on a busy desktop, and still light on an office network.
const VIDEO_BITRATE: u32 = 5_000_000;
/// What a picture is, on the pipe between the helper and the service (the first byte of each message).
const KIND_JPEG: u8 = 0;
const KIND_DELTA: u8 = 1;
const KIND_KEY: u8 = 2;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ----------------------------------------------------------------------------
// Service side
// ----------------------------------------------------------------------------

/// Makes one server end of a private pipe, usable only by LocalSystem and by
/// signed-in users, never by the network.
fn make_pipe(name: &str, inbound: bool, system_only: bool) -> Result<HANDLE, String> {
    unsafe {
        let mut sd = std::ptr::null_mut();
        // SYSTEM and Administrators full. When the helper itself runs as SYSTEM nobody else has any business
        // on these pipes (a stranger who connected first could read what is typed, or feed in clicks); only the
        // fall-back helper, which runs as the signed-in user, needs any signed-in user to be let in.
        let sddl = wide(if system_only { "D:(A;;GA;;;SY)(A;;GA;;;BA)" } else { "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)" });
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("could not prepare the pipe's permissions".into());
        }
        let attrs = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let path = wide(&format!("\\\\.\\pipe\\{}", name));
        let access = if inbound { PIPE_ACCESS_INBOUND } else { PIPE_ACCESS_OUTBOUND };
        let h = CreateNamedPipeW(path.as_ptr(), access, PIPE_MODE, 1, 1 << 20, 1 << 20, 0, &attrs);
        if h == INVALID_HANDLE_VALUE {
            return Err("could not open the pipe".into());
        }
        Ok(h)
    }
}

/// Between the reader (pipe) and the uploader (network). A JPEG picture replaces whatever is waiting
/// (newest wins). Video pictures are kept in order, because each is built on the one before; if the
/// network falls too far behind, the backlog is dropped and the stream waits for its next key frame.
#[derive(Default)]
struct Slot {
    frames: Mutex<std::collections::VecDeque<(u8, Vec<u8>)>>,
    ready: Condvar,
    need_key: AtomicBool,
}

/// Messages from the helper: `[u32 length][u8 kind][picture]`, the length counting the kind byte.
fn queue_picture(slot: &Slot, kind: u8, picture: Vec<u8>) {
    let mut queue = slot.frames.lock().unwrap();
    match kind {
        KIND_KEY => {
            queue.clear(); // a key frame stands alone, so anything older is no longer needed
            queue.push_back((kind, picture));
            slot.need_key.store(false, Ordering::SeqCst);
        }
        KIND_DELTA => {
            if slot.need_key.load(Ordering::SeqCst) {
                return;
            }
            if queue.len() >= 90 {
                queue.clear();
                slot.need_key.store(true, Ordering::SeqCst);
                return;
            }
            queue.push_back((kind, picture));
        }
        _ => {
            queue.clear();
            queue.push_back((kind, picture));
        }
    }
    drop(queue);
    slot.ready.notify_one();
}

/// Runs a live session for `seconds`. Returns (frames_sent, error). A session that
/// could not even start comes back as Err so the caller can fall back to the old way.
pub fn drive(mode: &str, seconds: u32, sender: &crate::sender::Sender, log: &dyn Fn(&str), cancel: &Arc<AtomicBool>) -> Result<u32, String> {
    let mut suffix = [0u8; 8];
    let _ = getrandom::getrandom(&mut suffix);
    let tag = hex(&suffix);
    // same folder names as the PowerShell version
    let folder = std::env::temp_dir().join(format!("logdrift-{}-{}", if mode == "control" { "control" } else { "watch" }, tag));
    fs::create_dir_all(&folder).map_err(|_| "Could not prepare a folder for the session.".to_string())?;
    let _ = fs::write(folder.join("session.live"), format!("{} {}", mode, seconds));
    if std::env::var_os("LOGDRIFT_NO_VIDEO").is_some() {
        let _ = fs::write(folder.join("no-video"), "");
    }
    let _ = std::process::Command::new("icacls.exe").args([folder.to_str().unwrap_or("."), "/grant", "*S-1-5-11:(OI)(CI)F"]).output();

    let out_name = format!("logdrift-live-out-{}", tag); // helper -> service (frames)
    let in_name = format!("logdrift-live-in-{}", tag); // service -> helper (input)
    let result = (|| {
        // The helper runs as SYSTEM inside the signed-in session whenever it can: only SYSTEM may look at and
        // click on the secure desktop (UAC prompts, the sign-in screen). If that is not possible (a debug run as
        // an ordinary user, or Windows refusing), it runs as the user, as before, and cannot see those.
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        let system_token = if session != 0xFFFF_FFFF && unsafe { own_token_is_system() } { unsafe { system_token_for(session) } } else { None };
        let system_helper = system_token.is_some();
        let out_pipe = make_pipe(&out_name, true, system_helper)?;
        let in_pipe = make_pipe(&in_name, false, system_helper)?;
        let (process, thread, rights) = match launch_helper(&folder, seconds, mode, &out_name, &in_name, session, system_token) {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    CloseHandle(out_pipe);
                    CloseHandle(in_pipe);
                }
                return Err(e);
            }
        };

        let stop = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(Slot::default());
        // reader: pipe -> slot
        let reader = {
            let (slot, stop) = (Arc::clone(&slot), Arc::clone(&stop));
            let out_pipe = out_pipe as usize;
            std::thread::spawn(move || {
                unsafe { ConnectNamedPipe(out_pipe as HANDLE, std::ptr::null_mut()) };
                let mut f = unsafe { File::from_raw_handle(out_pipe as *mut _) };
                let mut head = [0u8; 5];
                while !stop.load(Ordering::SeqCst) {
                    if f.read_exact(&mut head).is_err() {
                        break;
                    }
                    let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
                    if len < 2 || len > 3_000_000 {
                        break;
                    }
                    let mut buf = vec![0u8; len - 1];
                    if f.read_exact(&mut buf).is_err() {
                        break;
                    }
                    queue_picture(&slot, head[4], buf);
                }
                slot.ready.notify_all();
            })
        };
        // uploader: slot -> collector
        let sent = Arc::new(Mutex::new(0u32));
        let uploader = {
            let (slot, stop, sent, sender) = (Arc::clone(&slot), Arc::clone(&stop), Arc::clone(&sent), sender.clone());
            std::thread::spawn(move || {
                let mut failures = 0u32;
                while !stop.load(Ordering::SeqCst) {
                    let batch: Vec<(u8, Vec<u8>)> = {
                        let mut guard = slot.frames.lock().unwrap();
                        while guard.is_empty() && !stop.load(Ordering::SeqCst) {
                            guard = slot.ready.wait_timeout(guard, Duration::from_millis(250)).unwrap().0;
                        }
                        guard.drain(..).collect()
                    };
                    if batch.is_empty() {
                        continue;
                    }
                    let video = batch[0].0 != KIND_JPEG;
                    let result = if video {
                        // everything waiting goes up in one request, in order: [u32 length][u8 key][picture] each
                        let mut body = Vec::with_capacity(batch.iter().map(|b| b.1.len() + 5).sum());
                        for (kind, bytes) in &batch {
                            body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                            body.push(u8::from(*kind == KIND_KEY));
                            body.extend_from_slice(bytes);
                        }
                        sender.send_video_frames(&body)
                    } else {
                        sender.send_watch_frame(&batch[0].1)
                    };
                    match result {
                        Ok(()) => {
                            *sent.lock().unwrap() += batch.len() as u32;
                            failures = 0;
                        }
                        Err(_) => {
                            if video {
                                // pictures were lost, so what follows is useless until the next key frame
                                slot.need_key.store(true, Ordering::SeqCst);
                            }
                            failures += 1;
                            if failures > 50 {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            })
        };
        let forwarded = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // input: collector -> pipe (control mode only)
        let input = if mode == "control" {
            let (stop, sender, forwarded) = (Arc::clone(&stop), sender.clone(), Arc::clone(&forwarded));
            let in_pipe = in_pipe as usize;
            Some(std::thread::spawn(move || {
                unsafe { ConnectNamedPipe(in_pipe as HANDLE, std::ptr::null_mut()) };
                let mut f = unsafe { File::from_raw_handle(in_pipe as *mut _) };
                while !stop.load(Ordering::SeqCst) {
                    // the collector holds this request open until input arrives (or ~400 ms)
                    let asked = Instant::now();
                    let events = sender.poll_control_input();
                    if events.is_empty() {
                        // an older collector answers at once instead of waiting: do not spin
                        if asked.elapsed() < Duration::from_millis(60) {
                            std::thread::sleep(Duration::from_millis(60));
                        }
                        continue;
                    }
                    let body = serde_json::Value::Array(events).to_string().into_bytes();
                    let mut msg = (body.len() as u32).to_le_bytes().to_vec();
                    msg.extend_from_slice(&body);
                    if f.write_all(&msg).is_err() {
                        break;
                    }
                    forwarded.fetch_add(1, Ordering::SeqCst);
                }
            }))
        } else {
            unsafe { CloseHandle(in_pipe) };
            None
        };

        // wait for the helper to finish, be cancelled, or run out of time
        let began = Instant::now();
        let mut cancelled;
        loop {
            let done = unsafe { WaitForSingleObject(process, 0) } == 0;
            cancelled = cancel.load(Ordering::SeqCst);
            if done || cancelled || began.elapsed() > Duration::from_secs(seconds as u64 + 10) {
                if !done {
                    unsafe { TerminateProcess(process, 1) };
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if cancelled {
            log("live session stopped early from the dashboard");
        }
        stop.store(true, Ordering::SeqCst);
        // release anything still blocked on a pipe by connecting to it ourselves
        let _ = fs::OpenOptions::new().write(true).open(format!("\\\\.\\pipe\\{}", out_name));
        let _ = fs::OpenOptions::new().read(true).open(format!("\\\\.\\pipe\\{}", in_name));
        let _ = reader.join();
        let _ = uploader.join();
        if let Some(i) = input {
            let _ = i.join();
        }
        unsafe {
            CloseHandle(process);
            CloseHandle(thread);
        }
        let n = *sent.lock().unwrap();
        log(&format!("live {} session sent {} frame(s), {} input batch(es) forwarded, {}", mode, n, forwarded.load(Ordering::SeqCst), rights));
        for name in ["error.txt", "input-error.txt", "desktop-error.txt", "input.log"] {
            if let Ok(text) = fs::read_to_string(folder.join(name)) {
                if !text.trim().is_empty() {
                    log(&format!("helper said: {}", text.trim()));
                }
            }
        }
        Ok(n)
    })();
    let _ = fs::remove_dir_all(&folder);
    result
}

const MAXIMUM_ALLOWED: u32 = 0x02000000;

/// Is this program running as LocalSystem (the service), as opposed to a person testing it?
unsafe fn own_token_is_system() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
        return false;
    }
    let mut buf = [0u64; 32]; // 8-byte aligned, as TOKEN_USER needs
    let mut needed = 0u32;
    let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, std::mem::size_of_val(&buf) as u32, &mut needed);
    CloseHandle(token);
    if ok == 0 {
        return false;
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    let mut text: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 || text.is_null() {
        return false;
    }
    let mut len = 0;
    while *text.add(len) != 0 {
        len += 1;
    }
    let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
    windows_sys::Win32::Foundation::LocalFree(text as *mut _);
    sid == "S-1-5-18"
}

/// A copy of this service's own SYSTEM token, moved into the given session, so a program started with it
/// runs as SYSTEM on that session's screen. None if Windows refuses any step.
unsafe fn system_token_for(session: u32) -> Option<HANDLE> {
    let mut own: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut own) == 0 {
        return None;
    }
    // changing a token's session needs the "act as part of the operating system" right switched on
    let name = wide("SeTcbPrivilege");
    let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
    privileges.PrivilegeCount = 1;
    if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut privileges.Privileges[0].Luid) != 0 {
        privileges.Privileges[0] = LUID_AND_ATTRIBUTES { Luid: privileges.Privileges[0].Luid, Attributes: SE_PRIVILEGE_ENABLED };
        AdjustTokenPrivileges(own, 0, &privileges, 0, std::ptr::null_mut(), std::ptr::null_mut());
    }
    let mut primary: HANDLE = std::ptr::null_mut();
    let duped = DuplicateTokenEx(own, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary);
    CloseHandle(own);
    if duped == 0 {
        return None;
    }
    let mut target = session;
    if SetTokenInformation(primary, TokenSessionId, &mut target as *mut u32 as *mut _, 4) == 0 {
        CloseHandle(primary);
        return None;
    }
    Some(primary)
}

/// Starts this same exe on the console session's screen: as SYSTEM if `system_token` is given (it is used up),
/// otherwise as the signed-in user. Returns (process, thread, what rights it has).
fn launch_helper(
    folder: &std::path::Path,
    seconds: u32,
    mode: &str,
    out_pipe: &str,
    in_pipe: &str,
    session: u32,
    system_token: Option<HANDLE>,
) -> Result<(HANDLE, HANDLE, &'static str), String> {
    let exe = std::env::current_exe().map_err(|_| "Could not find the agent's own program.".to_string())?;
    let cmd = format!(
        "\"{}\" --live-helper \"{}\" {} {} {} {}",
        exe.display(),
        folder.display(),
        seconds,
        mode,
        out_pipe,
        in_pipe
    );
    unsafe {
        let (primary, rights): (HANDLE, &'static str) = if let Some(token) = system_token {
            (token, "SYSTEM rights")
        } else {
        if session == 0xFFFFFFFF {
            return Err("No one is signed in on that screen right now.".into());
        }
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return Err("Could not reach that computer's signed-in desktop.".into());
        }
        // An administrator signs in with a limited token, and Windows refuses to let a limited program
        // click or type into an administrator window (Task Manager, installers, device settings). A remote
        // support session has to reach those too, so for such a user the helper gets their full token.
        // Anyone else (a standard user, or UAC switched off) keeps exactly the token they have.
        let mut chosen = user_token;
        let mut full: HANDLE = std::ptr::null_mut();
        let (mut kind, mut got) = (0u32, 0u32);
        if GetTokenInformation(user_token, TokenElevationType, &mut kind as *mut u32 as *mut _, 4, &mut got) != 0 && kind == 3 {
            let mut linked = TOKEN_LINKED_TOKEN { LinkedToken: std::ptr::null_mut() };
            let size = std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32;
            if GetTokenInformation(user_token, TokenLinkedToken, &mut linked as *mut TOKEN_LINKED_TOKEN as *mut _, size, &mut got) != 0 && !linked.LinkedToken.is_null() {
                full = linked.LinkedToken;
                chosen = full;
            }
        }
        let elevated = !full.is_null();
        let mut primary: HANDLE = std::ptr::null_mut();
        let duped = DuplicateTokenEx(chosen, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary);
        if elevated {
            CloseHandle(full);
        }
        CloseHandle(user_token);
        if duped == 0 {
            return Err("Could not prepare that desktop session.".into());
        }
        (primary, if elevated { "administrator rights" } else { "normal rights" })
        };
        let mut desktop = wide("winsta0\\default");
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut line = wide(&cmd);
        let ok = CreateProcessAsUserW(
            primary,
            std::ptr::null(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        );
        CloseHandle(primary);
        if ok == 0 {
            return Err("Windows refused to start the session on that desktop.".into());
        }
        Ok((info.hProcess, info.hThread, rights))
    }
}

// ----------------------------------------------------------------------------
// Helper side (runs as the signed-in user)
// ----------------------------------------------------------------------------

/// Called first thing in `main` when the exe was started with `--live-helper`.
/// Returns an exit code, or None if this is a normal agent start.
pub fn helper_entry(args: &[String]) -> Option<i32> {
    if args.get(1).map(|s| s.as_str()) != Some("--live-helper") {
        return None;
    }
    // --live-helper <folder> <seconds> <mode> <out pipe> <in pipe>
    if args.len() < 7 {
        return Some(2);
    }
    let folder = std::path::PathBuf::from(&args[2]);
    let seconds: u64 = args[3].parse().unwrap_or(0);
    let control = args[4] == "control";
    Some(helper_main(&folder, seconds, control, &args[5], &args[6]))
}

/// Which of Windows' desktops this thread is attached to. Normally that is "Default" (what the person
/// sees), but a UAC prompt, the sign-in screen and Ctrl+Alt+Del each appear on a separate protected
/// desktop that only SYSTEM may open. Capture and input both have to follow whichever desktop currently
/// receives the keyboard and mouse, or they would keep showing and clicking the one behind it.
struct Desktop {
    handle: HDESK,
    name: String,
}

impl Desktop {
    fn new() -> Desktop {
        Desktop { handle: std::ptr::null_mut(), name: String::new() }
    }

    /// Attaches this thread to the desktop that has the input right now. True if that is a different one
    /// from last time. (Without SYSTEM rights Windows refuses the protected ones; then nothing changes.)
    fn follow(&mut self) -> bool {
        unsafe {
            let h = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
            if h.is_null() {
                DESKTOP_ERROR.store((1 << 16) | windows_sys::Win32::Foundation::GetLastError(), Ordering::SeqCst);
                return false; // mid-switch, or not allowed: stay where we are
            }
            let mut buf = [0u16; 64];
            let mut needed = 0u32;
            let name = if GetUserObjectInformationW(h, UOI_NAME, buf.as_mut_ptr() as *mut _, std::mem::size_of_val(&buf) as u32, &mut needed) != 0 {
                let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
                String::from_utf16_lossy(&buf[..len])
            } else {
                String::new()
            };
            if !self.handle.is_null() && name == self.name {
                CloseDesktop(h);
                return false;
            }
            if SetThreadDesktop(h) == 0 {
                DESKTOP_ERROR.store((2 << 16) | windows_sys::Win32::Foundation::GetLastError(), Ordering::SeqCst);
                CloseDesktop(h);
                return false;
            }
            if !self.handle.is_null() {
                CloseDesktop(self.handle);
            }
            self.handle = h;
            self.name = name;
            true
        }
    }
}

/// Why the last attempt to follow the input desktop failed: 1<<16 | error = could not open it, 2<<16 | error =
/// could not attach to it. (A helper without SYSTEM rights is refused the protected desktops; that is expected.)
static DESKTOP_ERROR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The size of the screen being captured, for the input thread (which scales the viewer's coordinates).
static SCREEN_W: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SCREEN_H: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SCREEN_FACTOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

struct Screen {
    dc: windows_sys::Win32::Graphics::Gdi::HDC,
    mem: windows_sys::Win32::Graphics::Gdi::HDC,
    bmp: windows_sys::Win32::Graphics::Gdi::HBITMAP,
    old: windows_sys::Win32::Graphics::Gdi::HGDIOBJ,
    bits: *mut u8,
    x: i32,
    y: i32,
    w: usize,
    h: usize,
}

impl Screen {
    fn open() -> Option<Screen> {
        unsafe {
            let (x, y) = (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN));
            let (w, h) = (GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
            if w <= 0 || h <= 0 {
                return None;
            }
            let dc = GetDC(std::ptr::null_mut());
            if dc.is_null() {
                return None;
            }
            let mem = CreateCompatibleDC(dc);
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: 0,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
            if bmp.is_null() || bits.is_null() {
                DeleteDC(mem);
                ReleaseDC(std::ptr::null_mut(), dc);
                return None;
            }
            let old = SelectObject(mem, bmp);
            Some(Screen { dc, mem, bmp, old, bits: bits as *mut u8, x, y, w: w as usize, h: h as usize })
        }
    }

    /// Copies the screen (and the mouse pointer, which BitBlt leaves out) into our buffer.
    fn grab(&self) -> bool {
        unsafe {
            if BitBlt(self.mem, 0, 0, self.w as i32, self.h as i32, self.dc, self.x, self.y, SRCCOPY | CAPTUREBLT) == 0 {
                return false;
            }
            let mut ci: CURSORINFO = std::mem::zeroed();
            ci.cbSize = std::mem::size_of::<CURSORINFO>() as u32;
            if GetCursorInfo(&mut ci) != 0 && ci.flags & CURSOR_SHOWING != 0 {
                DrawIconEx(self.mem, ci.ptScreenPos.x - self.x, ci.ptScreenPos.y - self.y, ci.hCursor, 0, 0, 0, std::ptr::null_mut(), DI_NORMAL);
            }
            true
        }
    }

    fn pixels(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.bits, self.w * self.h * 4) }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.mem, self.old);
            DeleteObject(self.bmp);
            DeleteDC(self.mem);
            ReleaseDC(std::ptr::null_mut(), self.dc);
        }
    }
}

/// Shrinks BGRA by a whole-number factor (box average) into packed RGB for the encoder.
fn to_rgb_scaled(src: &[u8], w: usize, h: usize, factor: usize, out: &mut Vec<u8>) -> (usize, usize) {
    let (ow, oh) = (w / factor, h / factor);
    out.resize(ow * oh * 3, 0);
    if factor == 1 {
        for (d, p) in out.chunks_exact_mut(3).zip(src.chunks_exact(4)) {
            d[0] = p[2];
            d[1] = p[1];
            d[2] = p[0];
        }
        return (ow, oh);
    }
    if factor == 2 {
        for oy in 0..oh {
            let r0 = &src[(oy * 2 * w) * 4..(oy * 2 * w + ow * 2) * 4];
            let r1 = &src[((oy * 2 + 1) * w) * 4..((oy * 2 + 1) * w + ow * 2) * 4];
            let dst = &mut out[oy * ow * 3..(oy + 1) * ow * 3];
            for ((d, a), b) in dst.chunks_exact_mut(3).zip(r0.chunks_exact(8)).zip(r1.chunks_exact(8)) {
                d[0] = ((a[2] as u32 + a[6] as u32 + b[2] as u32 + b[6] as u32 + 2) >> 2) as u8;
                d[1] = ((a[1] as u32 + a[5] as u32 + b[1] as u32 + b[5] as u32 + 2) >> 2) as u8;
                d[2] = ((a[0] as u32 + a[4] as u32 + b[0] as u32 + b[4] as u32 + 2) >> 2) as u8;
            }
        }
        return (ow, oh);
    }
    let area = (factor * factor) as u32;
    for oy in 0..oh {
        for ox in 0..ow {
            let (mut r, mut g, mut b) = (0u32, 0u32, 0u32);
            for dy in 0..factor {
                let row = ((oy * factor + dy) * w + ox * factor) * 4;
                for dx in 0..factor {
                    let i = row + dx * 4;
                    b += src[i] as u32;
                    g += src[i + 1] as u32;
                    r += src[i + 2] as u32;
                }
            }
            let o = (oy * ow + ox) * 3;
            out[o] = (r / area) as u8;
            out[o + 1] = (g / area) as u8;
            out[o + 2] = (b / area) as u8;
        }
    }
    (ow, oh)
}

/// Milliseconds on a clock that only ever moves forward; used to tell "input just arrived".
fn now_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}
static LAST_INPUT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn send_picture(out: &mut File, kind: u8, bytes: &[u8]) -> std::io::Result<()> {
    let mut msg = Vec::with_capacity(bytes.len() + 5);
    msg.extend_from_slice(&((bytes.len() + 1) as u32).to_le_bytes());
    msg.push(kind);
    msg.extend_from_slice(bytes);
    out.write_all(&msg)
}

fn helper_main(folder: &std::path::Path, seconds: u64, control: bool, out_pipe: &str, in_pipe: &str) -> i32 {
    let error_file = folder.join("error.txt");
    let fail = |msg: &str| {
        let _ = fs::write(&error_file, msg);
        1
    };
    unsafe { SetProcessDPIAware() };
    let mut desktop = Desktop::new();
    desktop.follow();
    let Some(first) = Screen::open() else { return fail("Could not open the screen for capture.") };
    let mut screen = first;
    let mut out = match fs::OpenOptions::new().write(true).open(format!("\\\\.\\pipe\\{}", out_pipe)) {
        Ok(f) => f,
        Err(e) => return fail(&format!("Could not reach the agent: {}", e)),
    };
    // whole-number shrink so the picture fits MAX_WIDTH; input is scaled back by the same factor
    let mut factor = ((screen.w + MAX_WIDTH - 1) / MAX_WIDTH).max(1);
    SCREEN_W.store(screen.w, Ordering::SeqCst);
    SCREEN_H.store(screen.h, Ordering::SeqCst);
    SCREEN_FACTOR.store(factor, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(seconds);

    if control {
        match fs::OpenOptions::new().read(true).open(format!("\\\\.\\pipe\\{}", in_pipe)) {
            Ok(input) => {
                let fol = folder.to_path_buf();
                let _ = std::thread::spawn(move || input_loop(input, fol));
            }
            Err(e) => {
                let _ = fs::write(folder.join("input-error.txt"), format!("input pipe could not be opened: {}", e));
            }
        }
    }

    let mut previous: Vec<u8> = Vec::new();
    let mut rgb: Vec<u8> = Vec::new();
    let mut jpeg: Vec<u8> = Vec::new();
    let mut nv12: Vec<u8> = Vec::new();
    let mut video: Option<h264::Encoder> = None;
    // the encoder takes a few seconds to wake up: JPEG pictures go out meanwhile, then video takes over
    let (encoder_tx, encoder_rx) = std::sync::mpsc::channel::<Result<h264::Encoder, String>>();
    let mut encoder_starting = false;
    // a switch to turn the video off (testing, or a PC whose video misbehaves): the service writes this file
    let mut video_failed = folder.join("no-video").exists();
    let mut last_sent = Instant::now() - Duration::from_secs(10);
    let mut errors = 0u32;
    let mut sent_any = false;
    let mut marked = Instant::now() - Duration::from_secs(5);
    let mut force_key = false;
    while Instant::now() < deadline {
        let began = Instant::now();
        // a UAC prompt (or the sign-in screen) took the input: capture that desktop instead, and start the
        // video afresh (a new key frame) so the viewer can show it straight away
        if desktop.follow() {
            if let Some(fresh) = Screen::open() {
                let size_changed = fresh.w != screen.w || fresh.h != screen.h;
                screen = fresh;
                factor = ((screen.w + MAX_WIDTH - 1) / MAX_WIDTH).max(1);
                SCREEN_W.store(screen.w, Ordering::SeqCst);
                SCREEN_H.store(screen.h, Ordering::SeqCst);
                SCREEN_FACTOR.store(factor, Ordering::SeqCst);
                previous.clear();
                force_key = true;
                if size_changed && !encoder_starting {
                    video = None; // the encoder is built for one picture size
                }
                let _ = fs::write(folder.join("desktop.txt"), format!("{}", desktop.name));
            }
        }
        if !screen.grab() {
            errors += 1;
            if errors > 60 {
                return fail("The screen could not be captured (it may be locked or on a secure prompt).");
            }
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let pixels = screen.pixels();
        let changed = previous.len() != pixels.len() || previous != pixels;
        if changed || last_sent.elapsed() >= KEEPALIVE {
            let (ow, oh) = to_rgb_scaled(pixels, screen.w, screen.h, factor, &mut rgb);
            let mut sent_video = false;
            if !video_failed {
                let (ew, eh) = (ow & !1, oh & !1); // the encoder wants even sizes
                if video.is_none() && !encoder_starting {
                    encoder_starting = true;
                    let tx = encoder_tx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(h264::Encoder::new(ew, eh, 30, VIDEO_BITRATE));
                    });
                }
                if encoder_starting {
                    if let Ok(result) = encoder_rx.try_recv() {
                        encoder_starting = false;
                        match result {
                            Ok(e) => video = Some(e),
                            Err(why) => {
                                video_failed = true;
                                let _ = fs::write(folder.join("video.txt"), format!("video not used: {}", why));
                            }
                        }
                    }
                }
                if let Some(enc) = video.as_mut() {
                    h264::rgb_to_nv12(&rgb, ow, ew, eh, &mut nv12);
                    let key_now = std::mem::take(&mut force_key);
                    match enc.encode(&nv12, key_now) {
                        Ok(pictures) => {
                            for (key, bytes) in pictures {
                                if send_picture(&mut out, if key { KIND_KEY } else { KIND_DELTA }, &bytes).is_err() {
                                    return 0; // the agent hung up: the session is over
                                }
                                sent_any = true;
                            }
                            sent_video = true;
                            last_sent = Instant::now();
                        }
                        Err(why) => {
                            video = None;
                            video_failed = true;
                            let _ = fs::write(folder.join("video.txt"), format!("video stopped: {}", why));
                        }
                    }
                }
            }
            if !sent_video && video.is_none() {
                jpeg.clear();
                let enc = jpeg_encoder::Encoder::new(&mut jpeg, JPEG_QUALITY);
                if enc.encode(&rgb, ow as u16, oh as u16, jpeg_encoder::ColorType::Rgb).is_ok() {
                    if send_picture(&mut out, KIND_JPEG, &jpeg).is_err() {
                        return 0; // the agent hung up: the session is over
                    }
                    sent_any = true;
                    last_sent = Instant::now();
                }
            }
            if changed {
                previous.clear();
                previous.extend_from_slice(pixels);
            }
        }
        // marker: "this session is running" - refreshed so anything watching can see it is alive
        if marked.elapsed() >= Duration::from_secs(1) {
            let why = DESKTOP_ERROR.swap(0, Ordering::SeqCst);
            if why != 0 {
                let _ = fs::write(folder.join("desktop-error.txt"), format!("stage {} error {} (desktop now: {})", why >> 16, why & 0xFFFF, desktop.name));
            }
            let _ = fs::write(folder.join("session.live"), format!("{}", seconds));
            marked = Instant::now();
        }
        let spent = began.elapsed();
        let last_input = LAST_INPUT_MS.load(Ordering::SeqCst);
        let gap = if last_input != 0 && now_ms().saturating_sub(last_input) < FAST_FOR_MS { FAST_GAP } else { FRAME_GAP };
        if spent < gap {
            std::thread::sleep(gap - spent);
        }
    }
    if sent_any {
        0
    } else {
        fail("The session ran but no picture was captured.")
    }
}

// ---- input ------------------------------------------------------------------

/// How many of the last input calls Windows refused (it refuses to inject into a window that runs
/// with higher rights than this helper, such as an administrator prompt).
static REFUSED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn send_mouse(flags: u32, dx: i32, dy: i32, data: u32) {
    unsafe {
        let mut i: INPUT = std::mem::zeroed();
        i.r#type = INPUT_MOUSE;
        i.Anonymous = INPUT_0 { mi: MOUSEINPUT { dx, dy, mouseData: data, dwFlags: flags, time: 0, dwExtraInfo: 0 } };
        if SendInput(1, &i, std::mem::size_of::<INPUT>() as i32) == 0 {
            REFUSED.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn send_key(vk: u16, scan: u16, flags: u32) {
    unsafe {
        let mut i: INPUT = std::mem::zeroed();
        i.r#type = INPUT_KEYBOARD;
        i.Anonymous = INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 } };
        SendInput(1, &i, std::mem::size_of::<INPUT>() as i32);
    }
}

fn is_extended(vk: u16) -> bool {
    // arrows, insert/delete/home/end/page keys, right ctrl/alt, numpad divide, windows keys
    matches!(vk, 0x21..=0x28 | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0x6F | 0xA3 | 0xA5)
}

fn type_char(c: char) {
    let mut buf = [0u16; 2];
    for unit in c.encode_utf16(&mut buf) {
        send_key(0, *unit, KEYEVENTF_UNICODE);
        send_key(0, *unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
    }
}

fn input_loop(mut pipe: File, folder: std::path::PathBuf) {
    let _ = &folder;
    let mut desktop = Desktop::new();
    desktop.follow();
    let mut head = [0u8; 4];
    loop {
        if pipe.read_exact(&mut head).is_err() {
            return;
        }
        let len = u32::from_le_bytes(head) as usize;
        if len == 0 || len > 1_000_000 {
            return;
        }
        let mut buf = vec![0u8; len];
        if pipe.read_exact(&mut buf).is_err() {
            return;
        }
        let Ok(events) = serde_json::from_slice::<Vec<serde_json::Value>>(&buf) else { continue };
        // something is about to change on screen: let the capture loop run fast for a moment
        LAST_INPUT_MS.store(now_ms(), Ordering::SeqCst);
        // the clicks must land on the desktop the viewer is looking at (it may have just become a UAC prompt)
        desktop.follow();
        let (vw, vh, factor) = (SCREEN_W.load(Ordering::SeqCst).max(1), SCREEN_H.load(Ordering::SeqCst).max(1), SCREEN_FACTOR.load(Ordering::SeqCst).max(1));
        for ev in events {
            apply_event(&ev, vw, vh, factor);
            #[cfg(debug_assertions)]
            {
                use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
                let mut pt = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
                unsafe { GetCursorPos(&mut pt) };
                let _ = fs::OpenOptions::new().create(true).append(true).open(folder.join("input.log")).and_then(|mut f| {
                    writeln!(f, "applied {} -> cursor now ({},{}) vw={} vh={} factor={} refused={}", ev, pt.x, pt.y, vw, vh, factor, REFUSED.load(Ordering::SeqCst))
                });
            }
        }
    }
}

fn apply_event(ev: &serde_json::Value, vw: usize, vh: usize, factor: usize) {
    let num = |k: &str| ev[k].as_f64().unwrap_or(0.0);
    let button = |down: bool| match ev["b"].as_str() {
        Some("right") => if down { MOUSEEVENTF_RIGHTDOWN } else { MOUSEEVENTF_RIGHTUP },
        Some("middle") => if down { MOUSEEVENTF_MIDDLEDOWN } else { MOUSEEVENTF_MIDDLEUP },
        _ => if down { MOUSEEVENTF_LEFTDOWN } else { MOUSEEVENTF_LEFTUP },
    };
    match ev["t"].as_str().unwrap_or("") {
        "move" => {
            // picture coordinates -> virtual-desktop coordinates -> 0..65535 absolute
            let px = (num("x") * factor as f64).clamp(0.0, vw as f64 - 1.0);
            let py = (num("y") * factor as f64).clamp(0.0, vh as f64 - 1.0);
            let ax = (px * 65535.0 / (vw as f64 - 1.0).max(1.0)) as i32;
            let ay = (py * 65535.0 / (vh as f64 - 1.0).max(1.0)) as i32;
            send_mouse(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, ax, ay, 0);
        }
        "down" => send_mouse(button(true), 0, 0, 0),
        "up" => send_mouse(button(false), 0, 0, 0),
        "wheel" => send_mouse(MOUSEEVENTF_WHEEL, 0, 0, (num("d") as i32 * -1).clamp(-1200, 1200) as u32),
        // key down / up by virtual-key code; printable characters arrive as text instead
        "kd" => {
            if let Some(text) = ev["c"].as_str() {
                text.chars().for_each(type_char);
            } else {
                let vk = num("vk") as u16;
                let ext = if is_extended(vk) { KEYEVENTF_EXTENDEDKEY } else { 0 };
                send_key(vk, 0, ext);
            }
        }
        "ku" => {
            let vk = num("vk") as u16;
            if vk != 0 {
                let ext = if is_extended(vk) { KEYEVENTF_EXTENDEDKEY } else { 0 };
                send_key(vk, 0, ext | KEYEVENTF_KEYUP);
            }
        }
        // older dashboards send one SendKeys-style string: plain text and a few named keys
        "key" => legacy_key(ev["k"].as_str().unwrap_or("")),
        _ => {}
    }
}

fn legacy_key(s: &str) {
    let mut chars = s.chars().peekable();
    let (mut ctrl, mut alt, mut shift) = (false, false, false);
    while let Some(c) = chars.next() {
        match c {
            '^' => ctrl = true,
            '%' => alt = true,
            '+' => shift = true,
            '{' => {
                let name: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let vk: u16 = match name.as_str() {
                    "ENTER" => 0x0D, "BACKSPACE" => 0x08, "TAB" => 0x09, "ESC" => 0x1B, "DEL" => 0x2E,
                    "LEFT" => 0x25, "UP" => 0x26, "RIGHT" => 0x27, "DOWN" => 0x28, "HOME" => 0x24, "END" => 0x23,
                    "PGUP" => 0x21, "PGDN" => 0x22,
                    n if n.starts_with('F') && n[1..].parse::<u16>().map(|v| (1..=12).contains(&v)).unwrap_or(false) => 0x6F + n[1..].parse::<u16>().unwrap(),
                    n if n.chars().count() == 1 => { type_char(n.chars().next().unwrap()); 0 }
                    _ => 0,
                };
                if vk != 0 {
                    tap(vk, ctrl, alt, shift);
                }
                ctrl = false; alt = false; shift = false;
            }
            '~' => { tap(0x0D, ctrl, alt, shift); ctrl = false; alt = false; shift = false; }
            c => {
                if ctrl || alt {
                    let vk = (c.to_ascii_uppercase() as u16) & 0xFF;
                    tap(vk, ctrl, alt, shift);
                } else {
                    type_char(c);
                }
                ctrl = false; alt = false; shift = false;
            }
        }
    }
}

fn tap(vk: u16, ctrl: bool, alt: bool, shift: bool) {
    if ctrl { send_key(0x11, 0, 0); }
    if alt { send_key(0x12, 0, 0); }
    if shift { send_key(0x10, 0, 0); }
    let ext = if is_extended(vk) { KEYEVENTF_EXTENDEDKEY } else { 0 };
    send_key(vk, 0, ext);
    send_key(vk, 0, ext | KEYEVENTF_KEYUP);
    if shift { send_key(0x10, 0, KEYEVENTF_KEYUP); }
    if alt { send_key(0x12, 0, KEYEVENTF_KEYUP); }
    if ctrl { send_key(0x11, 0, KEYEVENTF_KEYUP); }
}
