//! H.264 video for live sessions, using the encoder that ships inside Windows (Media Foundation).
//!
//! Nothing outside Windows is bundled, so there is no codec licence to carry. The Media Foundation
//! library is loaded at run time and the COM objects are called through their tables by hand, so
//! that (a) a PC without it (a Windows "N" edition) only loses the video and the agent still starts,
//! and (b) nothing here pulls in imports that Windows 7 does not have. If anything fails, the caller
//! falls back to the JPEG pictures that 0.11.x used.

use std::ffi::c_void;
use std::time::Instant;
use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

const fn guid(v: u128) -> GUID {
    GUID { data1: (v >> 96) as u32, data2: (v >> 80) as u16, data3: (v >> 64) as u16, data4: (v as u64).to_be_bytes() }
}

const CLSID_H264_ENCODER: GUID = guid(0x6ca50344_051a_4ded_9779_a43305165e35);
const IID_TRANSFORM: GUID = guid(0xbf94c121_5b05_4e6f_8000_ba598961414d);
const IID_CODEC_API: GUID = guid(0x901db4c7_31ce_41a2_85dc_8fa0bf41b8da);
const API_LOW_LATENCY: GUID = guid(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);
const API_RATE_CONTROL: GUID = guid(0x1c0608e9_370c_4710_8a58_cb6181c42423);
const API_GOP_SIZE: GUID = guid(0x95f31b26_95a4_41aa_9303_246a7fc6eef1);
const API_FORCE_KEY: GUID = guid(0x398c1b98_8353_475a_9ef2_8f265d260345);
const API_QUALITY_VS_SPEED: GUID = guid(0x98332df8_03cd_476b_89fa_3f9e442dec9f);
const MT_MAJOR_TYPE: GUID = guid(0x48eba18e_f8c9_4687_bf11_0a74c9f96a8f);
const MT_SUBTYPE: GUID = guid(0xf7e34c9a_42e8_4714_b74b_cb29d72c35e5);
const MT_AVG_BITRATE: GUID = guid(0x20332624_fb0d_4d9e_bd0d_cbf6786c102e);
const MT_FRAME_SIZE: GUID = guid(0x1652c33d_d6b2_4012_b834_72030849a37d);
const MT_FRAME_RATE: GUID = guid(0xc459a2e8_3d2c_4e44_b132_fee5156c7bb0);
const MT_INTERLACE_MODE: GUID = guid(0xe2724bb8_e676_4806_b4b2_a8d6efb44ccd);
const MT_MPEG2_PROFILE: GUID = guid(0xad76a80b_2d5c_4e0b_b375_64e520137036);
const MT_PIXEL_ASPECT_RATIO: GUID = guid(0xc6376a1e_8d0a_4027_be45_6d9a0ad39bb6);
const MEDIA_TYPE_VIDEO: GUID = guid(0x73646976_0000_0010_8000_00aa00389b71);
const FORMAT_H264: GUID = guid(0x34363248_0000_0010_8000_00aa00389b71);
const FORMAT_NV12: GUID = guid(0x3231564e_0000_0010_8000_00aa00389b71);

const MF_VERSION: u32 = 0x0002_0070;
const NEED_MORE_INPUT: i32 = 0xC00D_6D72_u32 as i32;
const MSG_BEGIN_STREAMING: u32 = 0x1000_0000;
const MSG_START_OF_STREAM: u32 = 0x1000_0003;
const VT_BOOL: u16 = 11;
const VT_UI4: u16 = 19;

/// A COM object, called through its function table. Released when dropped.
struct Com(*mut c_void);

impl Com {
    /// Function number `index` of the object's table.
    unsafe fn method<F: Copy>(&self, index: usize) -> F {
        let table = *(self.0 as *const *const usize);
        std::mem::transmute_copy::<usize, F>(&*table.add(index))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 = self.method(2);
                release(self.0);
            }
        }
    }
}

#[repr(C)]
struct Variant {
    vt: u16,
    reserved: [u16; 3],
    value: [u64; 2],
}

fn variant(vt: u16, v: u32) -> Variant {
    // a boolean "true" is -1 in a VARIANT
    Variant { vt, reserved: [0; 3], value: [if vt == VT_BOOL { 0xFFFF } else { v as u64 }, 0] }
}

#[repr(C)]
struct OutputBuffer {
    stream_id: u32,
    sample: *mut c_void,
    status: u32,
    events: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct StreamInfo {
    flags: u32,
    size: u32,
    alignment: u32,
}

struct Mf {
    create_type: unsafe extern "system" fn(*mut *mut c_void) -> i32,
    create_sample: unsafe extern "system" fn(*mut *mut c_void) -> i32,
    create_buffer: unsafe extern "system" fn(u32, *mut *mut c_void) -> i32,
}

fn load_mf() -> Result<Mf, String> {
    unsafe {
        let name: Vec<u16> = "mfplat.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return Err("Media Foundation (mfplat.dll) is not on this PC".into());
        }
        macro_rules! get {
            ($n:literal) => {
                match GetProcAddress(lib, concat!($n, "\0").as_ptr()) {
                    Some(p) => std::mem::transmute(p),
                    None => return Err(format!("{} is missing from mfplat.dll", $n)),
                }
            };
        }
        let startup: unsafe extern "system" fn(u32, u32) -> i32 = get!("MFStartup");
        let mf = Mf { create_type: get!("MFCreateMediaType"), create_sample: get!("MFCreateSample"), create_buffer: get!("MFCreateMemoryBuffer") };
        let hr = startup(MF_VERSION, 0);
        if hr < 0 {
            return Err(format!("MFStartup failed ({:#x})", hr));
        }
        Ok(mf)
    }
}

fn check(what: &str, hr: i32) -> Result<(), String> {
    if hr < 0 {
        Err(format!("{} failed ({:#x})", what, hr))
    } else {
        Ok(())
    }
}

unsafe fn set_u32(obj: &Com, key: &GUID, v: u32) {
    let f: unsafe extern "system" fn(*mut c_void, *const GUID, u32) -> i32 = obj.method(21);
    f(obj.0, key, v);
}
unsafe fn set_u64(obj: &Com, key: &GUID, v: u64) {
    let f: unsafe extern "system" fn(*mut c_void, *const GUID, u64) -> i32 = obj.method(22);
    f(obj.0, key, v);
}
unsafe fn set_guid(obj: &Com, key: &GUID, v: &GUID) {
    let f: unsafe extern "system" fn(*mut c_void, *const GUID, *const GUID) -> i32 = obj.method(24);
    f(obj.0, key, v);
}

// The encoder is created on one thread and then used from another; Media Foundation's encoder is free-threaded.
unsafe impl Send for Encoder {}

pub struct Encoder {
    mf: Mf,
    transform: Com,
    codec: Option<Com>,
    output_size: u32,
    began: Instant,
    last_key: Instant,
    pub width: usize,
    pub height: usize,
}

impl Encoder {
    pub fn new(width: usize, height: usize, fps: u32, bitrate: u32) -> Result<Encoder, String> {
        unsafe {
            // already initialised in some other mode is fine too
            CoInitializeEx(std::ptr::null(), 0);
            let mf = load_mf()?;
            let mut raw: *mut c_void = std::ptr::null_mut();
            check(
                "creating the H.264 encoder",
                CoCreateInstance(&CLSID_H264_ENCODER, std::ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_TRANSFORM, &mut raw),
            )?;
            let transform = Com(raw);

            let size = ((width as u64) << 32) | height as u64;
            let rate = ((fps as u64) << 32) | 1;
            let mut t: *mut c_void = std::ptr::null_mut();
            check("MFCreateMediaType", (mf.create_type)(&mut t))?;
            let out_type = Com(t);
            set_guid(&out_type, &MT_MAJOR_TYPE, &MEDIA_TYPE_VIDEO);
            set_guid(&out_type, &MT_SUBTYPE, &FORMAT_H264);
            set_u32(&out_type, &MT_AVG_BITRATE, bitrate);
            set_u64(&out_type, &MT_FRAME_SIZE, size);
            set_u64(&out_type, &MT_FRAME_RATE, rate);
            set_u32(&out_type, &MT_INTERLACE_MODE, 2); // progressive
            set_u32(&out_type, &MT_MPEG2_PROFILE, 66); // baseline: no B-frames, so no waiting for later pictures
            set_u64(&out_type, &MT_PIXEL_ASPECT_RATIO, (1u64 << 32) | 1);
            let set_output: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 = transform.method(16);
            check("setting the H.264 output type", set_output(transform.0, 0, out_type.0, 0))?;

            let mut t: *mut c_void = std::ptr::null_mut();
            check("MFCreateMediaType", (mf.create_type)(&mut t))?;
            let in_type = Com(t);
            set_guid(&in_type, &MT_MAJOR_TYPE, &MEDIA_TYPE_VIDEO);
            set_guid(&in_type, &MT_SUBTYPE, &FORMAT_NV12);
            set_u64(&in_type, &MT_FRAME_SIZE, size);
            set_u64(&in_type, &MT_FRAME_RATE, rate);
            set_u32(&in_type, &MT_INTERLACE_MODE, 2);
            set_u64(&in_type, &MT_PIXEL_ASPECT_RATIO, (1u64 << 32) | 1);
            let set_input: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 = transform.method(15);
            check("setting the encoder input type", set_input(transform.0, 0, in_type.0, 0))?;

            // the encoder's tuning knobs: answer every picture at once, constant bit rate, our own key frames
            let mut api_raw: *mut c_void = std::ptr::null_mut();
            let query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 = transform.method(0);
            let codec = if query(transform.0, &IID_CODEC_API, &mut api_raw) >= 0 && !api_raw.is_null() { Some(Com(api_raw)) } else { None };
            if let Some(c) = &codec {
                let set: unsafe extern "system" fn(*mut c_void, *const GUID, *const Variant) -> i32 = c.method(9);
                set(c.0, &API_LOW_LATENCY, &variant(VT_BOOL, 1));
                set(c.0, &API_RATE_CONTROL, &variant(VT_UI4, 0)); // constant bit rate
                set(c.0, &API_GOP_SIZE, &variant(VT_UI4, 100_000)); // key frames are forced by us, on a timer
                set(c.0, &API_QUALITY_VS_SPEED, &variant(VT_UI4, 30)); // favour speed
            }

            let msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 = transform.method(23);
            msg(transform.0, MSG_BEGIN_STREAMING, 0);
            msg(transform.0, MSG_START_OF_STREAM, 0);
            let mut info = StreamInfo::default();
            let get_info: unsafe extern "system" fn(*mut c_void, u32, *mut StreamInfo) -> i32 = transform.method(7);
            get_info(transform.0, 0, &mut info);
            Ok(Encoder {
                mf,
                transform,
                codec,
                output_size: info.size.max(256 * 1024),
                began: Instant::now(),
                last_key: Instant::now() - std::time::Duration::from_secs(60),
                width,
                height,
            })
        }
    }

    /// Encodes one NV12 picture. Returns every finished picture as (is key frame, bytes).
    pub fn encode(&mut self, nv12: &[u8], force_key: bool) -> Result<Vec<(bool, Vec<u8>)>, String> {
        unsafe {
            if force_key || self.last_key.elapsed().as_secs() >= 2 {
                if let Some(c) = &self.codec {
                    let set: unsafe extern "system" fn(*mut c_void, *const GUID, *const Variant) -> i32 = c.method(9);
                    set(c.0, &API_FORCE_KEY, &variant(VT_UI4, 1));
                }
                self.last_key = Instant::now();
            }
            let sample = self.sample_with(nv12)?;
            let time = (self.began.elapsed().as_nanos() / 100) as i64;
            let set_time: unsafe extern "system" fn(*mut c_void, i64) -> i32 = sample.method(36);
            let set_duration: unsafe extern "system" fn(*mut c_void, i64) -> i32 = sample.method(38);
            set_time(sample.0, time);
            set_duration(sample.0, 333_333);
            let process_input: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 = self.transform.method(24);
            check("giving the encoder a picture", process_input(self.transform.0, 0, sample.0, 0))?;

            let mut finished = Vec::new();
            loop {
                let mut o: *mut c_void = std::ptr::null_mut();
                check("MFCreateSample", (self.mf.create_sample)(&mut o))?;
                let out_sample = Com(o);
                let mut b: *mut c_void = std::ptr::null_mut();
                check("MFCreateMemoryBuffer", (self.mf.create_buffer)(self.output_size, &mut b))?;
                let out_buffer = Com(b);
                let add_buffer: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 = out_sample.method(42);
                add_buffer(out_sample.0, out_buffer.0);
                let mut data = OutputBuffer { stream_id: 0, sample: out_sample.0, status: 0, events: std::ptr::null_mut() };
                let mut status = 0u32;
                let process_output: unsafe extern "system" fn(*mut c_void, u32, u32, *mut OutputBuffer, *mut u32) -> i32 = self.transform.method(25);
                let hr = process_output(self.transform.0, 0, 1, &mut data, &mut status);
                if !data.events.is_null() {
                    drop(Com(data.events));
                }
                if hr == NEED_MORE_INPUT {
                    break;
                }
                check("reading the encoded picture", hr)?;
                let bytes = read_sample(&out_sample)?;
                let key = contains_key_frame(&bytes);
                finished.push((key, bytes));
            }
            Ok(finished)
        }
    }

    unsafe fn sample_with(&self, nv12: &[u8]) -> Result<Com, String> {
        let mut b: *mut c_void = std::ptr::null_mut();
        check("MFCreateMemoryBuffer", (self.mf.create_buffer)(nv12.len() as u32, &mut b))?;
        let buffer = Com(b);
        let lock: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> i32 = buffer.method(3);
        let unlock: unsafe extern "system" fn(*mut c_void) -> i32 = buffer.method(4);
        let set_length: unsafe extern "system" fn(*mut c_void, u32) -> i32 = buffer.method(6);
        let mut p: *mut u8 = std::ptr::null_mut();
        check("locking the picture buffer", lock(buffer.0, &mut p, std::ptr::null_mut(), std::ptr::null_mut()))?;
        std::ptr::copy_nonoverlapping(nv12.as_ptr(), p, nv12.len());
        unlock(buffer.0);
        set_length(buffer.0, nv12.len() as u32);
        let mut s: *mut c_void = std::ptr::null_mut();
        check("MFCreateSample", (self.mf.create_sample)(&mut s))?;
        let sample = Com(s);
        let add_buffer: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 = sample.method(42);
        check("adding the picture to a sample", add_buffer(sample.0, buffer.0))?;
        Ok(sample)
    }
}

unsafe fn read_sample(sample: &Com) -> Result<Vec<u8>, String> {
    let to_buffer: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 = sample.method(41);
    let mut b: *mut c_void = std::ptr::null_mut();
    check("reading the encoded sample", to_buffer(sample.0, &mut b))?;
    let buffer = Com(b);
    let lock: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> i32 = buffer.method(3);
    let unlock: unsafe extern "system" fn(*mut c_void) -> i32 = buffer.method(4);
    let mut p: *mut u8 = std::ptr::null_mut();
    let mut len = 0u32;
    check("locking the encoded picture", lock(buffer.0, &mut p, std::ptr::null_mut(), &mut len))?;
    let bytes = std::slice::from_raw_parts(p, len as usize).to_vec();
    unlock(buffer.0);
    Ok(bytes)
}

/// Does this Annex-B picture start a new run (an IDR slice, or the stream parameters that come with one)?
pub fn contains_key_frame(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i + 4 < bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1 {
            let kind = bytes[i + 3] & 0x1f;
            if kind == 5 || kind == 7 {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Packed RGB (`stride` pixels per row) to NV12 for the encoder, `w` x `h` (both even). Studio-range BT.601.
pub fn rgb_to_nv12(rgb: &[u8], stride: usize, w: usize, h: usize, out: &mut Vec<u8>) {
    out.resize(w * h * 3 / 2, 0);
    let (y_plane, uv_plane) = out.split_at_mut(w * h);
    for row in 0..h / 2 {
        let r0 = &rgb[(row * 2) * stride * 3..(row * 2) * stride * 3 + w * 3];
        let r1 = &rgb[(row * 2 + 1) * stride * 3..(row * 2 + 1) * stride * 3 + w * 3];
        let (ya, yb) = y_plane[row * 2 * w..(row * 2 + 2) * w].split_at_mut(w);
        let uv = &mut uv_plane[row * w..(row + 1) * w];
        for col in 0..w / 2 {
            let mut sums = [0i32; 3];
            for (dy, line) in [r0, r1].iter().enumerate() {
                for dx in 0..2 {
                    let p = &line[(col * 2 + dx) * 3..(col * 2 + dx) * 3 + 3];
                    let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
                    let y = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
                    if dy == 0 {
                        ya[col * 2 + dx] = y;
                    } else {
                        yb[col * 2 + dx] = y;
                    }
                    sums[0] += r;
                    sums[1] += g;
                    sums[2] += b;
                }
            }
            let (r, g, b) = (sums[0] / 4, sums[1] / 4, sums[2] / 4);
            uv[col * 2] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
            uv[col * 2 + 1] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_laid_out_like_windows_expects() {
        // {6ca50344-051a-4ded-9779-a43305165e35}
        assert_eq!(CLSID_H264_ENCODER.data1, 0x6ca50344);
        assert_eq!(CLSID_H264_ENCODER.data2, 0x051a);
        assert_eq!(CLSID_H264_ENCODER.data3, 0x4ded);
        assert_eq!(CLSID_H264_ENCODER.data4, [0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35]);
    }

    #[test]
    fn white_and_black_convert_to_studio_levels() {
        let mut out = Vec::new();
        rgb_to_nv12(&[255u8; 4 * 2 * 3], 4, 4, 2, &mut out);
        assert!(out[..8].iter().all(|&y| y == 235));
        assert!(out[8..].iter().all(|&c| c == 128));
        rgb_to_nv12(&[0u8; 4 * 2 * 3], 4, 4, 2, &mut out);
        assert!(out[..8].iter().all(|&y| y == 16));
    }

    #[test]
    fn spots_key_frames() {
        assert!(contains_key_frame(&[0, 0, 0, 1, 0x67, 1, 2, 3, 0, 0, 1, 0x65, 9]));
        assert!(!contains_key_frame(&[0, 0, 0, 1, 0x41, 1, 2, 3, 4]));
    }

    /// Needs a PC with the Windows encoder; skipped quietly where it is not there.
    #[test]
    fn encodes_a_few_pictures() {
        let Ok(mut enc) = Encoder::new(640, 360, 30, 1_000_000) else { return };
        let mut rgb = vec![0u8; 640 * 360 * 3];
        let mut nv12 = Vec::new();
        let mut keys = 0;
        let mut total = 0;
        for i in 0..20u32 {
            for (k, b) in rgb.iter_mut().enumerate() {
                *b = ((k as u32 / 7 + i * 5) & 0xff) as u8;
            }
            rgb_to_nv12(&rgb, 640, 640, 360, &mut nv12);
            for (key, bytes) in enc.encode(&nv12, i == 0).unwrap() {
                total += bytes.len();
                if key {
                    keys += 1;
                }
            }
        }
        assert!(total > 0, "the encoder produced nothing");
        assert!(keys >= 1, "no key frame");
    }
}
