//! Session evidence and Helper-owned, process-specific kernel UDP trace.
#![allow(dead_code)] // Consumers are integrated separately.
use crate::apollo_gate::POST_DISCONNECT_QUIET_MS;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    mem::{size_of, zeroed},
    path::PathBuf,
    ptr::null_mut,
    sync::{Arc, Mutex},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        Diagnostics::{Etw::*, ToolHelp::*},
        Threading::*,
    },
};
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApolloSessionState {
    Idle,
    Starting,
    Active,
    Ending,
    #[default]
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamPath {
    None,
    Wg127,
    Et126,
    Other,
    Mixed,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApolloFlowSnapshot {
    pub session: ApolloSessionState,
    pub stream_path: StreamPath,
    pub video_127_bps: Option<u64>,
    pub video_126_bps: Option<u64>,
    pub etw_active: bool,
    pub apollo_pid: Option<u32>,
    pub detail: Option<String>,
}

use ApolloSessionState::*;
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub(crate) fn apollo_process() -> Option<(u32, u64)> {
    let exe = crate::network_probe::find_apollo_exe()?;
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let snap = Handle(h);
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.0, &mut p);
        let mut found = None;
        while ok != 0 {
            let name =
                String::from_utf16_lossy(&p.szExeFile[..p.szExeFile.iter().position(|x| *x == 0)?]);
            if name.eq_ignore_ascii_case(exe.file_name()?.to_str()?) {
                let proc = Handle(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    p.th32ProcessID,
                ));
                if proc.0.is_null() {
                    return None;
                }
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(proc.0, 0, buf.as_mut_ptr(), &mut len) == 0 {
                    return None;
                }
                if String::from_utf16_lossy(&buf[..len as usize])
                    .eq_ignore_ascii_case(exe.to_str()?)
                {
                    let (mut born, mut end, mut kernel, mut user) =
                        (zeroed(), zeroed(), zeroed(), zeroed());
                    if found.is_some()
                        || GetProcessTimes(proc.0, &mut born, &mut end, &mut kernel, &mut user) == 0
                    {
                        return None;
                    }
                    found = Some((
                        p.th32ProcessID,
                        (born.dwHighDateTime as u64) << 32 | born.dwLowDateTime as u64,
                    ));
                }
            }
            ok = Process32NextW(snap.0, &mut p);
        }
        if GetLastError() == ERROR_NO_MORE_FILES {
            found
        } else {
            None
        }
    }
}

#[derive(Default)]
pub struct ApolloLogTracker {
    path: PathBuf,
    offset: u64,
    identity: Option<(u64, u32, u32)>,
    process: Option<(u32, u64)>,
    state: ApolloSessionState,
    ending: Option<u64>,
    clients: u32,
    tail: Vec<u8>,
    pending: Vec<u8>,
    started_from_zero: bool,
    seen_version: bool,
    seen_ready: bool,
    seen_session_event: bool,
    ambiguous: bool,
}
const MAX_INITIAL_SCAN: u64 = 4 * 1024 * 1024;
const LOG_CHUNK_SIZE: u64 = 65536;
impl ApolloLogTracker {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            ..Default::default()
        }
    }
    pub fn poll(&mut self, now: u64) -> ApolloSessionState {
        self.poll_process(apollo_process(), now)
    }
    fn reset(&mut self) {
        self.state = Unknown;
        self.ending = None;
        self.clients = 0;
        self.pending.clear();
        self.tail.clear();
        self.started_from_zero = false;
        self.seen_version = false;
        self.seen_ready = false;
        self.seen_session_event = false;
        self.ambiguous = false;
    }
    fn line(&mut self, line: &str, now: u64) {
        if self.ambiguous {
            return;
        }
        let text = line.trim();
        self.seen_version = self.seen_version
            || text.contains("Info: Apollo version:")
            || text.contains("Info: Sunshine version:");
        self.seen_ready = self.seen_ready
            || text.contains("Info: Configuration UI available at [")
            || text.contains("Info: Registered Apollo mDNS service")
            || text.contains("Info: Registered Sunshine mDNS service");
        let Some(pos) = text.find("CLIENT ") else {
            return;
        };
        let event = &text[pos..];
        if !event.contains("CLIENT CONNECTED") && !event.contains("CLIENT DISCONNECTED") {
            return;
        }
        self.seen_session_event = true;
        if event != "CLIENT CONNECTED" && event != "CLIENT DISCONNECTED" {
            self.ambiguous = true;
            self.state = Unknown;
            self.ending = None;
            return;
        }
        if event == "CLIENT CONNECTED" {
            self.clients = self.clients.saturating_add(1);
            self.state = Active;
            self.ending = None
        } else {
            self.clients = self.clients.saturating_sub(1);
            if self.clients == 0 {
                self.ending = Some(now);
                self.state = Ending
            }
        }
    }
    pub(crate) fn poll_process(
        &mut self,
        proc: Option<(u32, u64)>,
        now: u64,
    ) -> ApolloSessionState {
        if proc != self.process {
            self.reset();
            self.process = proc;
            self.identity = None
        }
        if proc.is_none() {
            self.reset();
            self.identity = None;
            return Unknown;
        }
        match self.read(now) {
            Ok(true) => {}
            Ok(false) => return Unknown,
            Err(_) => {
                self.reset();
                self.identity = None;
                return Unknown;
            }
        }
        if self.ambiguous || !self.pending.is_empty() {
            return Unknown;
        }
        if self.state == Ending
            && self
                .ending
                .is_some_and(|t| now.saturating_sub(t) >= POST_DISCONNECT_QUIET_MS)
        {
            self.state = Idle
        }
        if self.state == Unknown
            && self.started_from_zero
            && self.seen_version
            && self.seen_ready
            && !self.seen_session_event
            && self.clients == 0
        {
            self.state = Idle;
        }
        self.state
    }
    fn with_video(
        &mut self,
        session: ApolloSessionState,
        last: Option<u64>,
        now: u64,
    ) -> ApolloSessionState {
        let Some(last) = last.filter(|t| now.saturating_sub(*t) < POST_DISCONNECT_QUIET_MS) else {
            return session;
        };
        // ETW buffers can arrive after the disconnect. Keep the disconnect
        // evidence and restart the quiet period at the final video observation.
        if let Some(end) = self.ending {
            self.ending = Some(end.max(last));
            self.state = Ending;
            if last <= end {
                return Ending;
            }
        } else if session != Unknown {
            self.state = Active;
        }
        Active
    }
    // Only publish the session state after catching up to this snapshot's EOF.
    fn read(&mut self, now: u64) -> std::io::Result<bool> {
        use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
        // GetFileInformationByHandle is outside the selected windows-sys feature set.
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(h: HANDLE, info: *mut [u32; 13]) -> i32;
        }
        let mut file = File::open(&self.path)?;
        let meta = file.metadata()?;
        let mut info = [0; 13];
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let id = (meta.creation_time(), info[11], info[12]);
        let len = meta.len();
        let mut changed = self.identity != Some(id) || len < self.offset;
        if !changed && !self.tail.is_empty() {
            file.seek(SeekFrom::Start(self.offset - self.tail.len() as u64))?;
            let mut check = vec![0; self.tail.len()];
            file.read_exact(&mut check)?;
            changed = check != self.tail;
        }
        if self
            .process
            .is_some_and(|(_, born)| meta.last_write_time() < born)
        {
            self.reset();
            self.identity = None;
            return Ok(false);
        }
        if changed {
            self.reset();
            self.identity = Some(id);
            self.offset = len.saturating_sub(MAX_INITIAL_SCAN);
            self.started_from_zero = self.offset == 0;
        }
        let mut skip = changed && self.offset > 0;
        file.seek(SeekFrom::Start(self.offset))?;
        let mut data = std::mem::take(&mut self.pending);
        let end = len.min(self.offset.saturating_add(MAX_INITIAL_SCAN));
        while self.offset < end {
            let amount = (end - self.offset).min(LOG_CHUNK_SIZE) as usize;
            let start = data.len();
            data.resize(start + amount, 0);
            let chunk = &mut data[start..];
            file.read_exact(chunk)?;
            self.offset += chunk.len() as u64;
            self.tail
                .extend_from_slice(&chunk[amount.saturating_sub(64)..]);
            self.tail.drain(..self.tail.len().saturating_sub(64));
            let mut consumed = 0;
            for part in data.split_inclusive(|c| *c == b'\n') {
                if !part.ends_with(b"\n") {
                    if part.len() > LOG_CHUNK_SIZE as usize {
                        return Err(std::io::ErrorKind::InvalidData.into());
                    }
                    break;
                }
                consumed += part.len();
                if skip {
                    skip = false;
                    continue;
                }
                self.line(
                    std::str::from_utf8(part).map_err(|_| std::io::ErrorKind::InvalidData)?,
                    now,
                )
            }
            data.drain(..consumed);
        }
        self.pending = data;
        Ok(self.offset == len)
    }
}

#[derive(Default, Clone, Copy)]
struct Bucket {
    sec: u64,
    bytes: [u64; 3],
}
#[derive(Default)]
pub struct FlowWindowTracker {
    slots: [Bucket; 3],
}
impl FlowWindowTracker {
    pub fn record(&mut self, ms: u64, path: StreamPath, bytes: u64) {
        let idx = match path {
            StreamPath::Wg127 => 0,
            StreamPath::Et126 => 1,
            StreamPath::Other => 2,
            _ => return,
        };
        let sec = ms / 1000;
        let b = &mut self.slots[(sec % 3) as usize];
        if b.sec > sec {
            return;
        }
        if b.sec != sec {
            *b = Bucket {
                sec,
                ..Default::default()
            }
        }
        b.bytes[idx] = b.bytes[idx].saturating_add(bytes)
    }
    pub fn stats(&self, ms: u64, available: bool) -> (StreamPath, Option<u64>, Option<u64>) {
        if !available {
            return (StreamPath::Unknown, None, None);
        }
        let mut total = [0u64; 3];
        for b in &self.slots {
            if (ms / 1000).checked_sub(b.sec).is_some_and(|s| s < 3) {
                for (t, n) in total.iter_mut().zip(b.bytes) {
                    *t = t.saturating_add(n)
                }
            }
        }
        let path = match total.map(|n| n > 0) {
            [false, false, false] => StreamPath::None,
            [true, false, false] => StreamPath::Wg127,
            [false, true, false] => StreamPath::Et126,
            [false, false, true] => StreamPath::Other,
            _ => StreamPath::Mixed,
        };
        (
            path,
            Some(total[0].saturating_mul(8) / 3),
            Some(total[1].saturating_mul(8) / 3),
        )
    }
}

// EVENT_TRACE_LOGFILEW and OpenTraceW are gated on Win32_System_Time in
// windows-sys 0.59. Mirror evntrace.h, leaving the unused timezone opaque.
#[repr(C)]
struct Header {
    prefix: [u32; 4],
    end: i64,
    settings: [u32; 4],
    instance: [u32; 4],
    names: [*mut u16; 2],
    timezone: [u32; 43],
    times: [i64; 3],
    flags: u32,
    lost: u32,
}
#[repr(C)]
struct LogFile {
    file: *mut u16,
    name: *mut u16,
    time: i64,
    buffers: u32,
    mode: u32,
    event: EVENT_TRACE,
    header: Header,
    buffer_callback: Option<unsafe extern "system" fn(*mut LogFile) -> u32>,
    size: u32,
    filled: u32,
    lost: u32,
    callback: Option<unsafe extern "system" fn(*mut EVENT_RECORD)>,
    kernel: u32,
    context: *const std::ffi::c_void,
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenTraceW(log: *mut LogFile) -> PROCESSTRACE_HANDLE;
}
#[repr(C)]
struct Props {
    p: EVENT_TRACE_PROPERTIES,
    names: [u16; 1024],
}
impl Props {
    fn new() -> Self {
        unsafe {
            let mut v: Self = zeroed();
            v.p.Wnode.BufferSize = size_of::<Self>() as u32;
            v.p.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            v
        }
    }
}
#[derive(Default)]
struct Observation {
    process: Option<(u32, u64)>,
    window: FlowWindowTracker,
    online: bool,
    error: Option<String>,
    last_video: Option<u64>,
}
impl Observation {
    fn fail(&mut self, msg: String) {
        self.online = false;
        self.error = Some(msg)
    }
    // Classic UdpIp/Send V2 payload. PID and length are little endian,
    // IPv4 addresses and ports are in network byte order.
    fn udp(&mut self, data: &[u8], timestamp: u64, ms: u64) {
        let Some((pid, born)) = self.process else {
            return;
        };
        if data.len() < 20 {
            self.fail("short UDP event".into());
            return;
        }
        if timestamp < born
            || data[..4] != pid.to_le_bytes()
            || data[18..20] != 47998u16.to_be_bytes()
        {
            return;
        }
        let bytes = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if bytes == 0 {
            return;
        }
        let path = match &data[8..16] {
            [10, 126, 127, 2, 10, 126, 127, 1] => StreamPath::Wg127,
            [10, 126, 126, 2, 10, 126, 126, 1] => StreamPath::Et126,
            _ => StreamPath::Other,
        };
        self.window.record(ms, path, bytes.into());
        self.last_video = Some(ms)
    }
}
struct Shared {
    start: Instant,
    obs: Mutex<Observation>,
}
impl Shared {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}
unsafe extern "system" fn event(ptr: *mut EVENT_RECORD) {
    let r = &*ptr;
    let h = &r.EventHeader;
    let id = h.ProviderId;
    if id.data1 != UdpIpGuid.data1
        || id.data2 != UdpIpGuid.data2
        || id.data3 != UdpIpGuid.data3
        || id.data4 != UdpIpGuid.data4
        || h.EventDescriptor.Opcode != 10
    {
        return;
    }
    let shared = &*r.UserContext.cast::<Shared>();
    if let Ok(mut o) = shared.obs.lock() {
        if h.EventDescriptor.Version != 2 || r.UserData.is_null() {
            o.fail("unsupported UDP event layout".into());
            return;
        }
        o.udp(
            std::slice::from_raw_parts(r.UserData.cast(), r.UserDataLength as usize),
            h.TimeStamp as u64,
            shared.now(),
        )
    }
}
unsafe extern "system" fn buffer(log: *mut LogFile) -> u32 {
    if (*log).lost != 0 || (*log).header.lost != 0 {
        if let Ok(mut o) = (*(*log).context.cast::<Shared>()).obs.lock() {
            o.fail("ETW buffers lost".into())
        }
    }
    1
}
struct Trace {
    control: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Trace {
    fn start(shared: Arc<Shared>) -> Result<Self, String> {
        unsafe {
            let mut props = Props::new();
            let mut name: Vec<_> = format!("StreamLink-Apollo-{}\0", std::process::id())
                .encode_utf16()
                .collect();
            props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props.p.Wnode.ClientContext = 1;
            // A private system logger name/GUID avoids taking over NT Kernel Logger.
            props.p.Wnode.Guid =
                windows_sys::core::GUID::from_u128(0x28567f48_4202_43ea_945e_fad506dc44aa);
            props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
            props.p.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
            props.p.FlushTimer = 1;
            let mut control = zeroed();
            let rc = StartTraceW(&mut control, name.as_ptr(), &mut props.p);
            if rc != 0 {
                return Err(format!("StartTraceW: {rc}"));
            }
            let mut file: LogFile = zeroed();
            file.name = name.as_mut_ptr();
            file.mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            file.context = Arc::as_ptr(&shared).cast();
            file.callback = Some(event);
            file.buffer_callback = Some(buffer);
            let consumer = OpenTraceW(&mut file);
            if consumer.Value == u64::MAX || consumer.Value == usize::MAX as u64 {
                let rc = GetLastError();
                ControlTraceW(control, null_mut(), &mut props.p, EVENT_TRACE_CONTROL_STOP);
                return Err(format!("OpenTraceW: {rc}"));
            }
            let mut trace = Self {
                control,
                consumer,
                worker: None,
            };
            shared.obs.lock().unwrap().online = true;
            trace.worker = Some(
                std::thread::Builder::new()
                    .name("apollo-udp".into())
                    .spawn(move || {
                        let rc = ProcessTrace(&consumer, 1, null_mut(), null_mut());
                        shared
                            .obs
                            .lock()
                            .unwrap()
                            .fail(format!("ProcessTrace ended: {rc}"))
                    })
                    .map_err(|e| e.to_string())?,
            );
            Ok(trace)
        }
    }
    fn healthy(&self) -> bool {
        unsafe {
            let mut p = Props::new();
            ControlTraceW(
                self.control,
                null_mut(),
                &mut p.p,
                EVENT_TRACE_CONTROL_QUERY,
            ) == 0
                && p.p.EventsLost == 0
                && p.p.RealTimeBuffersLost == 0
        }
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        unsafe {
            let mut p = Props::new();
            ControlTraceW(self.control, null_mut(), &mut p.p, EVENT_TRACE_CONTROL_STOP);
            CloseTrace(self.consumer);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}
pub struct ApolloFlowMonitor {
    shared: Arc<Shared>,
    trace: Option<Trace>,
    log: Mutex<ApolloLogTracker>,
}
impl ApolloFlowMonitor {
    pub fn new() -> Self {
        let config = crate::network_probe::find_apollo_exe()
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Apollo\sunshine.exe"))
            .with_file_name("config");
        let shared = Arc::new(Shared {
            start: Instant::now(),
            obs: Mutex::new(Observation {
                process: apollo_process(),
                ..Default::default()
            }),
        });
        let trace = crate::apollo_gate::resolve_apollo_ports(&config.join("sunshine.conf"))
            .and_then(|_| Trace::start(shared.clone()))
            .map_err(|e| shared.obs.lock().unwrap().fail(e))
            .ok();
        Self {
            shared,
            trace,
            log: Mutex::new(ApolloLogTracker::new(config.join("sunshine.log"))),
        }
    }
    pub fn stop(&mut self) {
        self.trace.take();
        self.shared.obs.lock().unwrap().online = false
    }
    pub fn snapshot(&self) -> ApolloFlowSnapshot {
        let mut log = self.log.lock().unwrap();
        let proc = apollo_process();
        let mut session = log.poll_process(proc, self.shared.now());
        let healthy = self.trace.as_ref().is_some_and(Trace::healthy);
        let mut obs = self.shared.obs.lock().unwrap();
        let now = self.shared.now();
        if proc != obs.process {
            obs.process = proc;
            obs.window = Default::default();
            obs.last_video = None
        }
        if !healthy && obs.online {
            obs.fail("ETW unavailable or events lost".into())
        }
        let available = obs.online && proc.is_some();
        let (mut stream_path, video_127_bps, video_126_bps) = obs.window.stats(now, available);
        if !available && session == Idle {
            stream_path = StreamPath::None
        }
        session = log.with_video(session, obs.last_video, now);
        ApolloFlowSnapshot {
            session,
            stream_path,
            video_127_bps,
            video_126_bps,
            etw_active: obs.online,
            apollo_pid: proc.map(|p| p.0),
            detail: obs
                .error
                .clone()
                .or_else(|| (session == Unknown).then(|| "Apollo log or process uncertain".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    const PROC: Option<(u32, u64)> = Some((42, 1));
    const BOOT: &[u8] = b"[0]: Info: Apollo version: 0.4.6 commit: abc\r\n\
        [1]: Info: Configuration UI available at [https://localhost:47990]\r\n";
    struct Log(PathBuf);
    impl Log {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("streamlink-{}.log", rand::random::<u64>())))
        }
        fn append(&self, bytes: &[u8]) {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.0)
                .unwrap()
                .write_all(bytes)
                .unwrap()
        }
    }
    impl Drop for Log {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    #[test]
    fn late_video_extends_quiet_period() {
        let f = Log::new();
        f.append(b"CLIENT DISCONNECTED\n");
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 0), Ending);
        assert_eq!(t.with_video(Ending, Some(1000), 1100), Active);
        assert_eq!(t.poll_process(PROC, 5999), Ending);
        assert_eq!(t.poll_process(PROC, 6000), Idle);
    }
    #[test]
    fn incremental_and_quiet() {
        let f = Log::new();
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 0), Unknown);
        f.append(b"start\nCLIENT CON");
        assert_eq!(t.poll_process(PROC, 1), Unknown);
        f.append(b"NECTED\r\n");
        assert_eq!(t.poll_process(PROC, 2), Active);
        let offset = t.offset;
        assert_eq!(t.poll_process(PROC, 3), Active);
        assert_eq!(t.offset, offset);
        f.append(b"[Info]: CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 10), Ending);
        assert_eq!(t.poll_process(PROC, 5009), Ending);
        assert_eq!(t.poll_process(PROC, 5010), Idle);
        assert_eq!(t.poll_process(None, 6000), Unknown)
    }
    #[test]
    fn replacement_truncation_and_restart() {
        let f = Log::new();
        let mut t = ApolloLogTracker::new(&f.0);
        f.append(b"CLIENT CONNECTED\n");
        assert_eq!(t.poll_process(PROC, 0), Active);
        std::fs::write(&f.0, b"short\n").unwrap();
        assert_eq!(t.poll_process(PROC, 1), Unknown);
        f.append(b"CLIENT CONNECTED\n");
        assert_eq!(t.poll_process(PROC, 2), Active);
        let rotated = Log::new();
        std::fs::rename(&f.0, &rotated.0).unwrap();
        f.append(b"unrelated line longer than the old log\n");
        assert_eq!(t.poll_process(PROC, 3), Unknown);
        f.append(b"CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 4), Ending);
        assert_eq!(t.poll_process(Some((42, u64::MAX)), 5005), Unknown);
    }
    #[test]
    fn multiple_clients_and_ambiguity() {
        let f = Log::new();
        let mut t = ApolloLogTracker::new(&f.0);
        f.append(b"CLIENT CONNECTED\nCLIENT CONNECTED\nCLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 10), Active);
        f.append(b"CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 20), Ending);
        f.append(b"CLIENT CONNECTED\n");
        assert_eq!(t.poll_process(PROC, 30), Active);
        f.append(b"CLIENT CONNECTED CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 40), Unknown);
        f.append(b"\xff\n");
        assert_eq!(t.poll_process(PROC, 6000), Unknown)
    }
    #[test]
    fn cold_boot_requires_fresh_complete_evidence() {
        let f = Log::new();
        let mut t = ApolloLogTracker::new(&f.0);
        f.append(b"short\nunrelated line\n");
        assert_eq!(t.poll_process(PROC, 0), Unknown);
        f.append(b"Info: Sunshine version: 1\n");
        assert_eq!(t.poll_process(PROC, 1), Unknown);
        f.append(b"Info: Registered Sunshine mDNS service\nCLIENT CON");
        assert_eq!(t.poll_process(PROC, 2), Unknown);
        f.append(b"NECTED\n");
        assert_eq!(t.poll_process(PROC, 3), Active);
        std::fs::write(&f.0, BOOT).unwrap();
        let stale = Some((42, u64::MAX));
        assert_eq!(t.poll_process(stale, 4), Unknown);
        assert_eq!(t.poll_process(stale, 5), Unknown);
        assert_eq!(t.poll_process(PROC, 6), Idle);
        assert_eq!(t.with_video(Idle, Some(6), 7), Active);
    }
    #[test]
    fn cold_boot_session_lifecycle() {
        let f = Log::new();
        f.append(BOOT);
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 0), Idle);
        f.append(b"CLIENT CONNECTED\n");
        assert_eq!(t.poll_process(PROC, 1), Active);
        f.append(b"CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 2), Ending);
        assert_eq!(t.poll_process(PROC, 2 + POST_DISCONNECT_QUIET_MS), Idle);
    }
    #[test]
    fn ambiguous_session_prevents_idle_until_reset() {
        let f = Log::new();
        f.append(BOOT);
        f.append(b"CLIENT CONNECTED ???\nCLIENT DISCONNECTED\n");
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 0), Unknown);
        f.append(BOOT);
        assert_eq!(t.poll_process(PROC, POST_DISCONNECT_QUIET_MS), Unknown);
        std::fs::write(&f.0, BOOT).unwrap();
        assert_eq!(t.poll_process(PROC, POST_DISCONNECT_QUIET_MS + 1), Idle);
    }
    #[test]
    fn first_poll_recovers_session_before_encoder_logs() {
        let f = Log::new();
        f.append(BOOT);
        f.append(b"CLIENT CONNECTED\n");
        let encoder = b"Info: encoder running\n".repeat(1024);
        for _ in 0..4 {
            f.append(&encoder);
        }
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 1), Active);
        assert_eq!(t.offset, f.0.metadata().unwrap().len());
        for _ in 0..4 {
            f.append(&encoder);
        }
        f.append(b"CLIENT DISCONNECTED\n");
        assert_eq!(t.poll_process(PROC, 2), Ending);
        assert_eq!(ApolloLogTracker::new(&f.0).poll_process(PROC, 3), Ending);
    }
    #[test]
    fn bounded_initial_tail() {
        let f = Log::new();
        f.append(b"CLIENT CONNECTED\n");
        let mut block = vec![b'x'; LOG_CHUNK_SIZE as usize];
        *block.last_mut().unwrap() = b'\n';
        for _ in 0..MAX_INITIAL_SCAN / LOG_CHUNK_SIZE {
            f.append(&block);
        }
        f.append(BOOT);
        let mut t = ApolloLogTracker::new(&f.0);
        assert_eq!(t.poll_process(PROC, 1), Unknown);
        assert!(t.seen_version && t.seen_ready && !t.started_from_zero);
        assert_eq!(t.offset, f.0.metadata().unwrap().len());
        f.append(b"CLIENT CONNECTED\n");
        assert_eq!(t.poll_process(PROC, 2), Active);
    }
    #[test]
    fn buckets_and_loss() {
        use StreamPath as P;
        let mut w = FlowWindowTracker::default();
        assert_eq!(w.stats(0, true), (P::None, Some(0), Some(0)));
        w.record(50, P::Wg127, 300);
        w.record(999, P::Wg127, 300);
        assert_eq!(w.stats(999, true), (P::Wg127, Some(1600), Some(0)));
        w.record(1000, P::Et126, 600);
        assert_eq!(w.stats(2999, true), (P::Mixed, Some(1600), Some(1600)));
        assert_eq!(w.stats(3000, true).0, P::Et126);
        assert_eq!(w.stats(4000, true).0, P::None);
        w.record(4000, P::Other, 100);
        assert_eq!(w.stats(4000, true).0, P::Other);
        assert_eq!(w.stats(4000, false), (P::Unknown, None, None))
    }
    #[test]
    fn udp_pid_time_port_address() {
        let mut o = Observation {
            process: PROC,
            online: true,
            ..Default::default()
        };
        let mut packet = [
            42, 0, 0, 0, 44, 1, 0, 0, 10, 126, 127, 2, 10, 126, 127, 1, 0, 1, 0, 0,
        ];
        o.udp(&packet, 1, 0);
        packet[18..20].copy_from_slice(&47998u16.to_be_bytes());
        o.udp(&packet, 0, 0);
        packet[0] = 43;
        o.udp(&packet, 1, 0);
        assert_eq!(o.window.stats(0, true).0, StreamPath::None);
        packet[0] = 42;
        o.udp(&packet, 1, 0);
        assert_eq!(
            o.window.stats(0, true),
            (StreamPath::Wg127, Some(800), Some(0))
        );
        packet[10] = 126;
        packet[14] = 126;
        o.udp(&packet, 1, 1000);
        assert_eq!(o.window.stats(1000, true).0, StreamPath::Mixed);
        o.udp(&[], 2, 1000);
        assert!(!o.online);
        assert_eq!(o.window.stats(1000, o.online).0, StreamPath::Unknown)
    }
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn windows_sdk_layout() {
        assert_eq!(size_of::<Header>(), 280);
        assert_eq!(size_of::<LogFile>(), 448);
        assert_eq!(std::mem::offset_of!(LogFile, context), 440)
    }
}
