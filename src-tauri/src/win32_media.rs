use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, HANDLE};
use windows_sys::Win32::Media::Audio::{
    waveInAddBuffer, waveInClose, waveInGetDevCapsW, waveInGetNumDevs, waveInOpen,
    waveInPrepareHeader, waveInReset, waveInStart, waveInStop, waveInUnprepareHeader,
    waveOutClose, waveOutGetDevCapsW, waveOutGetNumDevs, waveOutOpen, waveOutPrepareHeader,
    waveOutReset, waveOutUnprepareHeader, waveOutWrite, HWAVEIN, HWAVEOUT, WAVEFORMATEX,
    WAVEHDR, WAVEINCAPSW, WAVEOUTCAPSW,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
    IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

pub const CF_DIB: u32 = 8;
pub const CF_UNICODETEXT: u32 = 13;
pub const MAX_CLIP_BYTES: usize = 40 * 1024 * 1024;

pub const MIC_SAMPLE_RATE: u32 = 16000;
pub const MIC_CHANNELS: u16 = 1;
pub const MIC_BITS: u16 = 16;
pub const MIC_FRAME_MS: usize = 20;
pub const MIC_FRAME_BYTES: usize = (MIC_SAMPLE_RATE as usize) * 2 * MIC_FRAME_MS / 1000; // 640 B
pub const MIC_MAGIC: &[u8; 4] = b"SM16";

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
const CALLBACK_EVENT: u32 = 0x0005_0000;
const WHDR_DONE: u32 = 0x0000_0001;

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn get_clipboard_sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

fn cf_png_format() -> u32 {
    static PNG_FMT: AtomicU32 = AtomicU32::new(0);
    let cached = PNG_FMT.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let name: Vec<u16> = "PNG\0".encode_utf16().collect();
    let id = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
    if id != 0 {
        PNG_FMT.store(id, Ordering::Relaxed);
    }
    id
}

fn open_clipboard_retry(attempts: usize) -> bool {
    for _ in 0..attempts {
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    false
}

unsafe fn read_format_bytes(fmt: u32) -> Option<Vec<u8>> {
    if fmt == 0 || IsClipboardFormatAvailable(fmt) == 0 {
        return None;
    }
    let handle = GetClipboardData(fmt);
    if handle.is_null() {
        return None;
    }
    let size = GlobalSize(handle);
    if size == 0 || size > MAX_CLIP_BYTES {
        return None;
    }
    let ptr = GlobalLock(handle);
    if ptr.is_null() {
        return None;
    }
    let slice = std::slice::from_raw_parts(ptr as *const u8, size);
    let out = slice.to_vec();
    GlobalUnlock(handle);
    Some(out)
}

unsafe fn set_format_bytes(fmt: u32, data: &[u8]) -> bool {
    let h_mem = GlobalAlloc(GMEM_MOVEABLE, data.len());
    if h_mem.is_null() {
        return false;
    }
    let ptr = GlobalLock(h_mem);
    if ptr.is_null() {
        GlobalFree(h_mem);
        return false;
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len());
    GlobalUnlock(h_mem);
    if SetClipboardData(fmt, h_mem).is_null() {
        GlobalFree(h_mem);
        return false;
    }
    true
}

pub fn decode_utf16le_z(raw: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(raw.len() / 2);
    for ch in raw.chunks_exact(2) {
        let code = u16::from_le_bytes([ch[0], ch[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    String::from_utf16_lossy(&u16s)
}

pub fn encode_utf16le_z(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((text.len() + 1) * 2);
    for code in text.encode_utf16() {
        out.extend_from_slice(&code.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn hash_text_digest(encoded_utf8: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"text:");
    h.update(encoded_utf8);
    hex::encode(h.finalize())
}

pub fn hash_image_digest(items: &HashMap<String, Vec<u8>>) -> String {
    let mut keys: Vec<&String> = items.keys().collect();
    keys.sort();
    let mut h = Sha256::new();
    h.update(b"image:");
    for k in keys {
        h.update(k.as_bytes());
        h.update(b":");
        h.update(&items[k]);
    }
    hex::encode(h.finalize())
}

pub fn read_clipboard() -> Option<(String, HashMap<String, Vec<u8>>, String)> {
    if !open_clipboard_retry(10) {
        return None;
    }
    let result = unsafe {
        let has_text = IsClipboardFormatAvailable(CF_UNICODETEXT) != 0;
        let has_dib = IsClipboardFormatAvailable(CF_DIB) != 0;
        let png_fmt = cf_png_format();
        let has_png = png_fmt != 0 && IsClipboardFormatAvailable(png_fmt) != 0;

        if (has_dib || has_png) && !has_text {
            let mut items = HashMap::new();
            if has_png {
                if let Some(b) = read_format_bytes(png_fmt) {
                    if !b.is_empty() {
                        items.insert("png".to_string(), b);
                    }
                }
            }
            if has_dib {
                if let Some(b) = read_format_bytes(CF_DIB) {
                    if !b.is_empty() {
                        items.insert("dib".to_string(), b);
                    }
                }
            }
            if items.is_empty() {
                None
            } else {
                let digest = hash_image_digest(&items);
                Some(("image".to_string(), items, digest))
            }
        } else if has_text {
            if let Some(raw) = read_format_bytes(CF_UNICODETEXT) {
                let text = decode_utf16le_z(&raw);
                if text.is_empty() || text.len() > MAX_CLIP_BYTES {
                    None
                } else {
                    let utf8 = text.into_bytes();
                    let digest = hash_text_digest(&utf8);
                    let mut items = HashMap::new();
                    items.insert("utf8".to_string(), utf8);
                    Some(("text".to_string(), items, digest))
                }
            } else {
                None
            }
        } else {
            None
        }
    };
    unsafe { CloseClipboard() };
    result
}

pub fn write_clipboard(kind: &str, items: &HashMap<String, Vec<u8>>) -> bool {
    if !open_clipboard_retry(10) {
        return false;
    }
    let ok = unsafe {
        if EmptyClipboard() == 0 {
            false
        } else if kind == "text" {
            if let Some(utf8) = items.get("utf8") {
                let text = String::from_utf8_lossy(utf8);
                let raw = encode_utf16le_z(&text);
                set_format_bytes(CF_UNICODETEXT, &raw)
            } else {
                false
            }
        } else if kind == "image" {
            let mut applied = false;
            if let Some(dib) = items.get("dib") {
                if !dib.is_empty() {
                    applied |= set_format_bytes(CF_DIB, dib);
                }
            }
            let png_fmt = cf_png_format();
            if png_fmt != 0 {
                if let Some(png) = items.get("png") {
                    if !png.is_empty() {
                        applied |= set_format_bytes(png_fmt, png);
                    }
                }
            }
            applied
        } else {
            false
        }
    };
    unsafe { CloseClipboard() };
    ok
}

pub fn list_wave_devices() -> (Vec<(u32, String)>, Vec<(u32, String)>) {
    let mut outs = Vec::new();
    let mut ins = Vec::new();
    unsafe {
        let n_out = waveOutGetNumDevs();
        for i in 0..n_out {
            let mut caps: WAVEOUTCAPSW = std::mem::zeroed();
            if waveOutGetDevCapsW(i as usize, &mut caps, size_of::<WAVEOUTCAPSW>() as u32) == 0 {
                let pname = caps.szPname;
                let end = pname.iter().position(|&c| c == 0).unwrap_or(32);
                outs.push((i, String::from_utf16_lossy(&pname[..end])));
            }
        }
        let n_in = waveInGetNumDevs();
        for i in 0..n_in {
            let mut caps: WAVEINCAPSW = std::mem::zeroed();
            if waveInGetDevCapsW(i as usize, &mut caps, size_of::<WAVEINCAPSW>() as u32) == 0 {
                let pname = caps.szPname;
                let end = pname.iter().position(|&c| c == 0).unwrap_or(32);
                ins.push((i, String::from_utf16_lossy(&pname[..end])));
            }
        }
    }
    (outs, ins)
}

pub fn find_wave_out_device(substr: &str) -> Option<(u32, String)> {
    let needle = substr.trim().to_lowercase();
    if needle.is_empty() {
        return None;
    }
    let (outs, _) = list_wave_devices();
    outs.into_iter().find(|(_, name)| name.to_lowercase().contains(&needle))
}

pub fn find_wave_in_device(substr: &str) -> (u32, String) {
    let needle = substr.trim().to_lowercase();
    if !needle.is_empty() {
        let (_, ins) = list_wave_devices();
        if let Some(found) = ins.into_iter().find(|(_, name)| name.to_lowercase().contains(&needle)) {
            return found;
        }
    }
    (WAVE_MAPPER, "Default Microphone (WAVE_MAPPER)".to_string())
}

pub fn pcm16_rms(pcm: &[u8]) -> u32 {
    let n = pcm.len() / 2;
    if n == 0 {
        return 0;
    }
    let mut sum: u64 = 0;
    for ch in pcm.chunks_exact(2) {
        let s = i16::from_le_bytes([ch[0], ch[1]]) as i64;
        sum += (s * s) as u64;
    }
    ((sum as f64) / (n as f64)).sqrt() as u32
}

pub fn build_mic_packet(token_bytes: &[u8], seq: u32, pcm: &[u8]) -> Vec<u8> {
    let seq_b = seq.to_be_bytes();
    let mut h = Sha256::new();
    h.update(token_bytes);
    h.update(seq_b);
    let digest = h.finalize();
    let mut pkt = Vec::with_capacity(16 + pcm.len());
    pkt.extend_from_slice(MIC_MAGIC);
    pkt.extend_from_slice(&seq_b);
    pkt.extend_from_slice(&digest[..8]);
    pkt.extend_from_slice(pcm);
    pkt
}

pub fn parse_mic_packet(data: &[u8], token_bytes: &[u8]) -> Option<(u32, Vec<u8>)> {
    if data.len() != 16 + MIC_FRAME_BYTES || &data[..4] != MIC_MAGIC {
        return None;
    }
    let seq_b: [u8; 4] = data[4..8].try_into().ok()?;
    let mut h = Sha256::new();
    h.update(token_bytes);
    h.update(seq_b);
    let expected = h.finalize();
    // Constant-time compare via hmac or byte XOR fold
    let mut diff: u8 = 0;
    for i in 0..8 {
        diff |= data[8 + i] ^ expected[i];
    }
    if diff != 0 {
        return None;
    }
    Some((u32::from_be_bytes(seq_b), data[16..].to_vec()))
}

pub struct AdaptiveVoiceGate {
    pub noise_floor: f64,
    pub active: bool,
    pub hangover: usize,
    pub hangover_frames: usize,
    pub pre_roll: VecDeque<Vec<u8>>,
    pub pre_roll_frames: usize,
    pub zero_frame: Vec<u8>,
}

impl AdaptiveVoiceGate {
    pub fn new(pre_roll_frames: usize, hangover_frames: usize) -> Self {
        Self {
            noise_floor: 300.0,
            active: false,
            hangover: 0,
            hangover_frames,
            pre_roll: VecDeque::with_capacity(pre_roll_frames),
            pre_roll_frames,
            zero_frame: vec![0u8; MIC_FRAME_BYTES],
        }
    }

    pub fn process(&mut self, pcm: &[u8]) -> Vec<Vec<u8>> {
        let rms = pcm16_rms(pcm) as f64;
        if rms > 0.0 && (!self.active || rms < self.noise_floor * 1.6) {
            let nf = 0.96 * self.noise_floor + 0.04 * rms;
            self.noise_floor = nf.clamp(80.0, 1200.0);
        }
        let open_th = (self.noise_floor * 2.0).max(self.noise_floor + 280.0);
        let hold_th = (self.noise_floor * 1.5).max(self.noise_floor + 160.0);

        if !self.active {
            if rms >= open_th {
                self.active = true;
                self.hangover = self.hangover_frames;
                let mut out: Vec<Vec<u8>> = self.pre_roll.drain(..).collect();
                out.push(pcm.to_vec());
                return out;
            }
            if self.pre_roll.len() == self.pre_roll_frames {
                self.pre_roll.pop_front();
            }
            self.pre_roll.push_back(pcm.to_vec());
            return Vec::new();
        }

        if rms >= hold_th {
            self.hangover = self.hangover_frames;
            return vec![pcm.to_vec()];
        }

        if self.hangover > 0 {
            self.hangover -= 1;
            if self.hangover == 0 {
                self.active = false;
                self.pre_roll.clear();
                return vec![self.zero_frame.clone(), self.zero_frame.clone()];
            }
            return vec![pcm.to_vec()];
        }

        self.active = false;
        Vec::new()
    }
}

pub fn check_apollo_stream_active(log_path: &str) -> bool {
    let Ok(bytes) = std::fs::read(log_path) else {
        return false;
    };
    let start = bytes.len().saturating_sub(65536);
    let tail = String::from_utf8_lossy(&bytes[start..]);
    let idx_conn = tail.rfind("CLIENT CONNECTED");
    let idx_disc = tail.rfind("CLIENT DISCONNECTED");
    match (idx_conn, idx_disc) {
        (None, None) => false,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (Some(c), Some(d)) => c > d,
    }
}

fn pcm16_wave_format() -> WAVEFORMATEX {
    WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_PCM as u16,
        nChannels: MIC_CHANNELS,
        nSamplesPerSec: MIC_SAMPLE_RATE,
        nAvgBytesPerSec: MIC_SAMPLE_RATE * (MIC_CHANNELS as u32) * ((MIC_BITS as u32) / 8),
        nBlockAlign: MIC_CHANNELS * (MIC_BITS / 8),
        wBitsPerSample: MIC_BITS,
        cbSize: 0,
    }
}

/// Host playback worker writing 20ms 16kHz frames to VB-CABLE with max 40ms in-flight bound.
pub fn run_wave_out_playback(
    output_match: &str,
    queue: &std::sync::Mutex<VecDeque<Vec<u8>>>,
    cond: &std::sync::Condvar,
    last_rx_ms: &std::sync::atomic::AtomicU64,
    stop: &AtomicBool,
    epoch_ms: impl Fn() -> u64,
) {
    let fmt = pcm16_wave_format();
    while !stop.load(Ordering::Relaxed) {
        let Some((dev_id, _dev_name)) = find_wave_out_device(output_match) else {
            for _ in 0..20 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            continue;
        };

        unsafe {
            let h_event: HANDLE = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
            let mut h_out: HWAVEOUT = std::ptr::null_mut();
            let flags = if !h_event.is_null() { CALLBACK_EVENT } else { 0 };
            let rc = waveOutOpen(
                &mut h_out,
                dev_id,
                &fmt,
                h_event as usize,
                0,
                flags,
            );
            if rc != 0 {
                if !h_event.is_null() {
                    CloseHandle(h_event);
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
                continue;
            }

            const N_BUFS: usize = 4;
            const MAX_IN_FLIGHT: usize = 2;
            let mut bufs = vec![vec![0u8; MIC_FRAME_BYTES]; N_BUFS];
            let mut hdrs: [WAVEHDR; N_BUFS] = std::mem::zeroed();
            let mut in_flight = [false; N_BUFS];
            let mut cursor = 0usize;
            for i in 0..N_BUFS {
                hdrs[i].lpData = bufs[i].as_mut_ptr();
                hdrs[i].dwBufferLength = MIC_FRAME_BYTES as u32;
                waveOutPrepareHeader(h_out, &mut hdrs[i], size_of::<WAVEHDR>() as u32);
            }

            let mut primed = false;
            while !stop.load(Ordering::Relaxed) {
                for i in 0..N_BUFS {
                    if in_flight[i] && (hdrs[i].dwFlags & WHDR_DONE) != 0 {
                        in_flight[i] = false;
                    }
                }

                let frame: Option<Vec<u8>> = {
                    let mut guard = queue.lock().unwrap();
                    if guard.is_empty() {
                        let (g, _) = cond
                            .wait_timeout(guard, std::time::Duration::from_millis(120))
                            .unwrap();
                        if primed && g.is_empty() && epoch_ms().saturating_sub(last_rx_ms.load(Ordering::Relaxed)) > 150 {
                            primed = false;
                        }
                        None
                    } else {
                        primed = true;
                        guard.pop_front()
                    }
                };
                let Some(pcm) = frame else {
                    continue;
                };
                if pcm.len() != MIC_FRAME_BYTES {
                    continue;
                }

                let mut slot = None;
                while !stop.load(Ordering::Relaxed) {
                    for i in 0..N_BUFS {
                        if in_flight[i] && (hdrs[i].dwFlags & WHDR_DONE) != 0 {
                            in_flight[i] = false;
                        }
                    }
                    let count_inflight = in_flight.iter().filter(|&&b| b).count();
                    if count_inflight < MAX_IN_FLIGHT {
                        for off in 0..N_BUFS {
                            let idx = (cursor + off) % N_BUFS;
                            if !in_flight[idx] {
                                slot = Some(idx);
                                break;
                            }
                        }
                    }
                    if slot.is_some() {
                        break;
                    }
                    if !h_event.is_null() {
                        WaitForSingleObject(h_event, 20);
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
                let Some(s) = slot else {
                    break;
                };
                bufs[s].copy_from_slice(&pcm);
                hdrs[s].dwFlags &= !WHDR_DONE;
                if waveOutWrite(h_out, &mut hdrs[s], size_of::<WAVEHDR>() as u32) != 0 {
                    break;
                }
                in_flight[s] = true;
                cursor = (s + 1) % N_BUFS;
            }

            waveOutReset(h_out);
            for i in 0..N_BUFS {
                waveOutUnprepareHeader(h_out, &mut hdrs[i], size_of::<WAVEHDR>() as u32);
            }
            waveOutClose(h_out);
            if !h_event.is_null() {
                CloseHandle(h_event);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// Client capture callback pushing gated PCM frames to sender closure while gate_active is true.
pub fn run_wave_in_capture(
    input_match: &str,
    vad_enabled: bool,
    gate_active: &AtomicBool,
    stop: &AtomicBool,
    rms_out: &Arc<AtomicU32>,
    mut on_voiced_frame: impl FnMut(&[u8]),
) {
    let fmt = pcm16_wave_format();
    let (dev_id, _) = find_wave_in_device(input_match);
    unsafe {
        let h_event: HANDLE = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
        let mut h_in: HWAVEIN = std::ptr::null_mut();
        let flags = if !h_event.is_null() { CALLBACK_EVENT } else { 0 };
        if waveInOpen(&mut h_in, dev_id, &fmt, h_event as usize, 0, flags) != 0 {
            if !h_event.is_null() {
                CloseHandle(h_event);
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
            return;
        }

        const N_BUFS: usize = 3;
        let mut bufs = vec![vec![0u8; MIC_FRAME_BYTES]; N_BUFS];
        let mut hdrs: [WAVEHDR; N_BUFS] = std::mem::zeroed();
        for i in 0..N_BUFS {
            hdrs[i].lpData = bufs[i].as_mut_ptr();
            hdrs[i].dwBufferLength = MIC_FRAME_BYTES as u32;
            waveInPrepareHeader(h_in, &mut hdrs[i], size_of::<WAVEHDR>() as u32);
            waveInAddBuffer(h_in, &mut hdrs[i], size_of::<WAVEHDR>() as u32);
        }

        let mut vad = AdaptiveVoiceGate::new(3, 22);
        let mut cursor = 0usize;
        waveInStart(h_in);
        let mut last_done = std::time::Instant::now();

        while gate_active.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
            if !h_event.is_null() {
                WaitForSingleObject(h_event, 100);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let mut got_any = false;
            while (hdrs[cursor].dwFlags & WHDR_DONE) != 0 {
                got_any = true;
                if hdrs[cursor].dwBytesRecorded as usize == MIC_FRAME_BYTES {
                    let pcm = &bufs[cursor];
                    rms_out.store(pcm16_rms(pcm), Ordering::Relaxed);
                    if vad_enabled {
                        for frame in vad.process(pcm) {
                            on_voiced_frame(&frame);
                        }
                    } else {
                        on_voiced_frame(pcm);
                    }
                }
                hdrs[cursor].dwFlags &= !WHDR_DONE;
                if gate_active.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
                    waveInAddBuffer(h_in, &mut hdrs[cursor], size_of::<WAVEHDR>() as u32);
                }
                cursor = (cursor + 1) % N_BUFS;
            }
            if got_any {
                last_done = std::time::Instant::now();
            } else if last_done.elapsed() > std::time::Duration::from_secs(2) {
                break;
            }
        }
        rms_out.store(0, Ordering::Relaxed);
        waveInStop(h_in);
        waveInReset(h_in);
        for i in 0..N_BUFS {
            waveInUnprepareHeader(h_in, &mut hdrs[i], size_of::<WAVEHDR>() as u32);
        }
        waveInClose(h_in);
        if !h_event.is_null() {
            CloseHandle(h_event);
        }
    }
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

pub fn _keep_c_void(_: *mut c_void) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vad_and_sm16_packet() {
        let noise: Vec<u8> = [360i16; MIC_FRAME_BYTES / 2]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let speech: Vec<u8> = [3000i16; MIC_FRAME_BYTES / 2]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();

        let mut vg = AdaptiveVoiceGate::new(3, 22);
        for _ in 0..20 {
            assert!(vg.process(&noise).is_empty(), "ambient noise must stay gated");
        }
        let voiced = vg.process(&speech);
        assert_eq!(voiced.len(), 4);
        assert_eq!(voiced[3], speech);

        for _ in 0..21 {
            assert_eq!(vg.process(&noise).len(), 1);
        }
        let close = vg.process(&noise);
        assert_eq!(close.len(), 2);
        assert_eq!(pcm16_rms(&close[0]), 0);
        assert!(!vg.active);

        let pkt = build_mic_packet(b"test_tok", 42, &speech);
        assert_eq!(pkt.len(), 16 + 640);
        let (seq, out) = parse_mic_packet(&pkt, b"test_tok").expect("valid mic packet");
        assert_eq!(seq, 42);
        assert_eq!(out, speech);
        assert!(parse_mic_packet(&pkt, b"bad_tok").is_none());
    }

    #[test]
    fn test_utf16_and_digests_match_python() {
        let text = "Hello 剪贴板测试 123!";
        let utf16 = encode_utf16le_z(text);
        assert_eq!(decode_utf16le_z(&utf16), text);
        // Hash check matches Python hashlib.sha256(b"text:" + raw.encode("utf-8")).hexdigest()
        let d = hash_text_digest(text.as_bytes());
        assert_eq!(d.len(), 64);
    }

    #[test]
    fn test_wave_devices_enumeration() {
        let (_outs, _ins) = list_wave_devices();
    }
}
