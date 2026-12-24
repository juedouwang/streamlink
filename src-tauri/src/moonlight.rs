//! Interactive-user Moonlight settings. Call restore_journal_if_safe on clean
//! startup and after exit. The managed launch keeps the lock through spawn.
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
    ptr::{null, null_mut},
    sync::Mutex,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Diagnostics::ToolHelp::*, Registry::*},
    UI::WindowsAndMessaging::*,
};

pub const DEFAULT_REG_ROOT: &str = r"Software\Moonlight Game Streaming Project\Moonlight";
pub const JOURNAL_FILENAME: &str = "moonlight_journal.json";
static LAUNCH_MUTEX: Mutex<()> = Mutex::new(());
fn lock() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    LAUNCH_MUTEX
        .lock()
        .map_err(|_| "Moonlight launch lock poisoned".into())
}

#[derive(Debug, PartialEq, Eq)]
pub enum MoonlightError {
    PortableUnsupported,
    Unpaired,
    AmbiguousHost,
    Running,
    Failure(String),
}
impl From<String> for MoonlightError {
    fn from(e: String) -> Self {
        Self::Failure(e)
    }
}
impl std::fmt::Display for MoonlightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PortableUnsupported => "Portable Moonlight.ini settings unsupported",
            Self::Unpaired => "Moonlight pairing required",
            Self::AmbiguousHost => "Ambiguous Moonlight host",
            Self::Running => "Moonlight is running",
            Self::Failure(e) => e,
        })
    }
}
impl std::error::Error for MoonlightError {}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn snapshot() -> Result<Vec<u32>, String> {
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(err(io::Error::last_os_error()));
        }
        let mut p: PROCESSENTRY32W = std::mem::zeroed();
        p.dwSize = std::mem::size_of_val(&p) as u32;
        let mut ids = vec![];
        let mut ok = Process32FirstW(h, &mut p);
        while ok != 0 {
            let n = p
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(p.szExeFile.len());
            if String::from_utf16_lossy(&p.szExeFile[..n]).eq_ignore_ascii_case("Moonlight.exe") {
                ids.push(p.th32ProcessID)
            }
            ok = Process32NextW(h, &mut p);
        }
        let code = GetLastError();
        CloseHandle(h);
        if code != ERROR_NO_MORE_FILES {
            return Err(err(io::Error::from_raw_os_error(code as i32)));
        }
        Ok(ids)
    }
}
/// For status display only. Internal guards propagate enumeration errors.
pub fn find_moonlight_pids() -> Vec<u32> {
    snapshot().unwrap_or_default()
}
fn require_idle(ids: &[u32]) -> Result<(), MoonlightError> {
    if ids.is_empty() {
        Ok(())
    } else {
        Err(MoonlightError::Running)
    }
}
fn idle() -> Result<(), MoonlightError> {
    require_idle(&snapshot()?)
}

unsafe extern "system" fn close_window(hwnd: HWND, arg: LPARAM) -> BOOL {
    // EnumWindows invokes this synchronously before the vector is dropped.
    let ids = &*(arg as *const Vec<u32>);
    let mut pid = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if ids.contains(&pid) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    1
}
/// Only call for an idle GUI after checking session state.
pub fn request_graceful_close_moonlight(timeout: Duration) -> Result<bool, String> {
    let _guard = lock()?;
    let start = Instant::now();
    let ids = snapshot()?;
    if ids.is_empty() {
        return Ok(true);
    }
    if unsafe { EnumWindows(Some(close_window), &ids as *const _ as LPARAM) } == 0 {
        return Err(err(io::Error::last_os_error()));
    }
    while !snapshot()?.is_empty() {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(left.min(Duration::from_millis(75)));
    }
    Ok(true)
}

pub fn detect_portable_moonlight(exe_path: &Path) -> bool {
    exe_path
        .with_file_name("Moonlight.ini")
        .try_exists()
        .unwrap_or(true)
}
fn spawn(exe: &Path, args: &[&str]) -> Result<u32, String> {
    idle().map_err(err)?;
    Command::new(exe)
        .args(args)
        .spawn()
        .map(|child| child.id())
        .map_err(err)
}
fn direct(exe: &Path, ip: &str, app: &str) -> Result<u32, String> {
    ip.parse::<std::net::IpAddr>().map_err(err)?;
    spawn(
        exe,
        &[
            "stream",
            ip,
            if app.trim().is_empty() {
                "Virtual Display"
            } else {
                app
            },
        ],
    )
}
pub fn spawn_moonlight_direct(
    exe: &Path,
    selected_ip: &str,
    app_name: &str,
) -> Result<u32, String> {
    let _guard = lock()?;
    direct(exe, selected_ip, app_name)
}
pub fn spawn_moonlight_gui(exe: &Path) -> Result<u32, String> {
    let _guard = lock()?;
    spawn(exe, &[])
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn check(code: u32) -> Result<(), String> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(err(io::Error::from_raw_os_error(code as i32)))
    }
}
#[derive(Debug, PartialEq, Clone)]
struct Value(u32, Vec<u8>);
impl Value {
    fn string(s: &str) -> Self {
        Self(
            REG_SZ,
            wide(s).into_iter().flat_map(u16::to_le_bytes).collect(),
        )
    }
    fn number(n: u32) -> Self {
        Self(REG_DWORD, n.to_le_bytes().to_vec())
    }
    fn decode(&self) -> Result<String, String> {
        if self.0 != REG_SZ || self.1.len() % 2 != 0 {
            return Err("Expected REG_SZ".into());
        }
        let units = self
            .1
            .chunks_exact(2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
            .collect::<Vec<_>>();
        let s = String::from_utf16(&units).map_err(err)?;
        Ok(s.trim_end_matches('\0').into())
    }
}

struct Key(HKEY, #[cfg(test)] Option<String>);
impl Drop for Key {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
impl Key {
    fn open(path: &str, write: bool) -> Result<Option<Self>, String> {
        #[cfg(test)]
        if tests::memory_mode() {
            return Ok(tests::REGISTRY.with_borrow(|r| {
                r.contains_key(path)
                    .then(|| Key(null_mut(), Some(path.into())))
            }));
        }
        let mut h = null_mut();
        let access = KEY_QUERY_VALUE | if write { KEY_SET_VALUE } else { 0 };
        let code =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, access, &mut h) };
        if matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Ok(None);
        }
        check(code)?;
        Ok(Some(Key(
            h,
            #[cfg(test)]
            None,
        )))
    }
    fn raw(&self, name: &str) -> Result<Option<Value>, String> {
        #[cfg(test)]
        if let Some(path) = &self.1 {
            return Ok(tests::REGISTRY.with_borrow(|r| r[path].get(name).cloned()));
        }
        let mut ty = 0;
        let mut n = 0;
        let w = wide(name);
        unsafe {
            let code = RegQueryValueExW(self.0, w.as_ptr(), null(), &mut ty, null_mut(), &mut n);
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            check(code)?;
            if n > 1024 * 1024 {
                return Err(format!("Oversized registry value {name}"));
            }
            let mut bytes = vec![0; n as usize];
            check(RegQueryValueExW(
                self.0,
                w.as_ptr(),
                null(),
                &mut ty,
                bytes.as_mut_ptr(),
                &mut n,
            ))?;
            bytes.truncate(n as usize);
            Ok(Some(Value(ty, bytes)))
        }
    }
    fn text(&self, name: &str) -> Result<Option<String>, String> {
        self.raw(name)?.map(|v| v.decode()).transpose()
    }
    fn write(&self, name: &str, value: Option<Value>) -> Result<(), String> {
        #[cfg(test)]
        if let Some(path) = &self.1 {
            tests::REGISTRY.with_borrow_mut(|r| {
                let values = r.get_mut(path).unwrap();
                if let Some(v) = value {
                    values.insert(name.into(), v);
                } else {
                    values.remove(name);
                }
            });
            return Ok(());
        }
        let w = wide(name);
        unsafe {
            match &value {
                Some(Value(ty, b)) => check(RegSetValueExW(
                    self.0,
                    w.as_ptr(),
                    0,
                    *ty,
                    b.as_ptr(),
                    b.len() as u32,
                ))?,
                None => check(RegDeleteValueW(self.0, w.as_ptr()))?,
            }
        }
        if self.raw(name)? != value {
            return Err(format!("Moonlight readback failed for {name}"));
        }
        Ok(())
    }
    fn set(&self, name: &str, s: &str) -> Result<(), String> {
        self.write(name, Some(Value::string(s)))
    }
    fn paired(&self) -> Result<bool, String> {
        Ok(match self.raw("srvcert")? {
            Some(Value(REG_BINARY, b)) => b.iter().any(|c| *c != 0 && !c.is_ascii_whitespace()),
            Some(v) if v.0 == REG_SZ => !v.decode()?.trim().is_empty(),
            _ => false,
        })
    }
    fn size(&self) -> Result<u32, String> {
        let n = match self.raw("size")? {
            None => 0,
            Some(Value(REG_DWORD, b)) => {
                u32::from_le_bytes(b.try_into().map_err(|_| "Invalid DWORD size")?)
            }
            Some(v) => v.decode()?.trim().parse().map_err(err)?,
        };
        if n > 65536 {
            return Err("Excessive Moonlight host count".into());
        }
        Ok(n)
    }
}
#[derive(Debug, Default, Serialize)]
pub struct MoonlightHostInspection {
    pub paired: bool,
    pub has_srvcert: bool,
    pub matched_arrays: Vec<String>,
    pub current_local: String,
    pub current_manual: String,
    pub ambiguous: bool,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    array: String,
    index: u32,
    uuid: String,
    remoteaddress: Option<String>,
    ipv6address: Option<String>,
}
impl Entry {
    fn reopen(&self, root: &str) -> Result<Option<Key>, String> {
        if !matches!(self.array.as_str(), "hosts" | "hostsbackup")
            || self.index == 0
            || self.uuid.is_empty()
        {
            return Err("Invalid journal entry".into());
        }
        let path = format!(r"{}\{}\{}", root, self.array, self.index);
        if let Some(k) = Key::open(&path, true)? {
            if normalize(&k.text("uuid")?.unwrap_or_default()) == self.uuid {
                return Ok(Some(k));
            }
        }
        Ok(None)
    }
}
fn normalize(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}
fn scan(root: &str, id: &str) -> Result<(MoonlightHostInspection, Vec<Entry>), String> {
    let target = normalize(id);
    let mut info = MoonlightHostInspection::default();
    let mut entries = Vec::<Entry>::new();
    if target.is_empty() {
        return Ok((info, entries));
    }
    for array in ["hostsbackup", "hosts"] {
        let path = format!(r"{root}\{array}");
        let Some(group) = Key::open(&path, false)? else {
            continue;
        };
        let before = entries.len();
        for index in 1..=group.size()? {
            let Some(k) = Key::open(&format!(r"{path}\{index}"), false)? else {
                continue;
            };
            let uuid = normalize(&k.text("uuid")?.unwrap_or_default());
            if uuid != target {
                continue;
            }
            let paired = k.paired()?;
            if let Some(first) = entries.first() {
                info.ambiguous |= first.uuid != uuid;
                info.paired &= paired;
            } else {
                info.current_local = k.text("localaddress")?.unwrap_or_default();
                info.current_manual = k.text("manualaddress")?.unwrap_or_default();
                info.paired = paired;
            }
            info.has_srvcert |= paired;
            entries.push(Entry {
                array: array.into(),
                index,
                uuid,
                remoteaddress: k.text("remoteaddress")?,
                ipv6address: k.text("ipv6address")?,
            });
        }
        if entries.len() > before {
            info.matched_arrays.push(array.into())
        }
    }
    info.paired &= !info.ambiguous;
    Ok((info, entries))
}
pub fn inspect_moonlight_host(
    reg_root: &str,
    expected_uuid: &str,
) -> Result<MoonlightHostInspection, String> {
    let _guard = lock()?;
    idle().map_err(err)?;
    Ok(scan(reg_root, expected_uuid)?.0)
}

#[derive(Serialize, Deserialize)]
struct Written {
    mdns: String,
    remoteaddress: String,
    ipv6address: String,
    localaddress: String,
    manualaddress: String,
    localport: u32,
    manualport: u32,
}
#[derive(Serialize, Deserialize)]
struct Journal {
    root: String,
    mdns: Option<String>,
    entries: Vec<Entry>,
    written: Written,
}
impl Journal {
    fn persist(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(err)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(err)?
        }
        let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
        let mut f = fs::File::create_new(&tmp).map_err(err)?;
        let result = f.write_all(&bytes).and_then(|_| f.sync_all());
        drop(f);
        // A hard link publishes the complete file without replacing a pending journal.
        let result = result.and_then(|_| fs::hard_link(&tmp, path));
        let _ = fs::remove_file(tmp);
        result.map_err(err)
    }
    fn apply(&self, key: &Key) -> Result<(), MoonlightError> {
        let w = &self.written;
        for entry in &self.entries {
            idle()?;
            let k = entry.reopen(&self.root)?.ok_or(MoonlightError::Unpaired)?;
            if !k.paired()? {
                return Err(MoonlightError::Unpaired);
            }
            k.set("localaddress", &w.localaddress)?;
            k.write("localport", Some(Value::number(w.localport)))?;
            k.set("manualaddress", &w.manualaddress)?;
            k.write("manualport", Some(Value::number(w.manualport)))?;
            k.set("remoteaddress", &w.remoteaddress)?;
            k.set("ipv6address", &w.ipv6address)?;
        }
        idle()?;
        key.set("mdns", &w.mdns)?;
        Ok(())
    }
}
fn undo(key: &Key, name: &str, written: &str, original: Option<&str>) -> Result<(), String> {
    if key.raw(name)? == Some(Value::string(written)) {
        key.write(name, original.map(Value::string))?;
    }
    Ok(())
}
fn restore(root: &str, path: &Path) -> Result<(), String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(e)),
    };
    let j: Journal = serde_json::from_slice(&bytes).map_err(err)?;
    if j.root != root {
        return Err("Moonlight journal root mismatch".into());
    }
    for e in &j.entries {
        idle().map_err(err)?;
        if let Some(k) = e.reopen(root)? {
            undo(
                &k,
                "remoteaddress",
                &j.written.remoteaddress,
                e.remoteaddress.as_deref(),
            )?;
            undo(
                &k,
                "ipv6address",
                &j.written.ipv6address,
                e.ipv6address.as_deref(),
            )?;
        }
    }
    idle().map_err(err)?;
    if let Some(k) = Key::open(root, true)? {
        undo(&k, "mdns", &j.written.mdns, j.mdns.as_deref())?
    }
    fs::remove_file(path).map_err(err)
}
pub fn restore_journal_if_safe(reg_root: &str, journal_path: &Path) -> Result<(), String> {
    let _guard = lock()?;
    restore(reg_root, journal_path)
}

fn calibrate(
    root: &str,
    path: &Path,
    exe: &Path,
    id: &str,
    ip: &str,
    port: u16,
) -> Result<(), MoonlightError> {
    if detect_portable_moonlight(exe) {
        return Err(MoonlightError::PortableUnsupported);
    }
    ip.parse::<std::net::IpAddr>().map_err(err)?;
    idle()?;
    restore(root, path)?;
    let (info, entries) = scan(root, id)?;
    if info.ambiguous {
        return Err(MoonlightError::AmbiguousHost);
    }
    if !info.paired {
        return Err(MoonlightError::Unpaired);
    }
    let key = Key::open(root, true)?.ok_or(MoonlightError::Unpaired)?;
    let port = if port == 0 { 47989 } else { port as u32 };
    let j = Journal {
        root: root.into(),
        mdns: key.text("mdns")?,
        entries,
        written: Written {
            mdns: "false".into(),
            remoteaddress: String::new(),
            ipv6address: String::new(),
            localaddress: ip.into(),
            manualaddress: ip.into(),
            localport: port,
            manualport: port,
        },
    };
    j.persist(path)?;
    if let Err(e) = j.apply(&key) {
        // A running instance or failed rollback leaves the journal for startup.
        let _ = restore(root, path);
        return Err(e);
    }
    Ok(())
}
pub fn calibrate_moonlight_host(
    reg_root: &str,
    journal_path: &Path,
    exe: &Path,
    expected_uuid: &str,
    selected_ip: &str,
    http_port: u16,
) -> Result<(), MoonlightError> {
    let _guard = lock()?;
    calibrate(
        reg_root,
        journal_path,
        exe,
        expected_uuid,
        selected_ip,
        http_port,
    )
}
/// recheck validates the selected target and generation without taking LAUNCH_MUTEX.
#[allow(clippy::too_many_arguments)]
pub fn launch_calibrated(
    reg_root: &str,
    journal_path: &Path,
    exe: &Path,
    expected_uuid: &str,
    selected_ip: &str,
    http_port: u16,
    app_name: &str,
    recheck: impl FnOnce() -> Result<(), String>,
) -> Result<u32, MoonlightError> {
    let _guard = lock()?;
    calibrate(
        reg_root,
        journal_path,
        exe,
        expected_uuid,
        selected_ip,
        http_port,
    )?;
    let result = recheck().and_then(|_| direct(exe, selected_ip, app_name));
    if result.is_err() {
        let _ = restore(reg_root, journal_path);
    }
    Ok(result?)
}

#[derive(Debug, Serialize)]
pub struct ApolloServerInfo {
    pub uniqueid: String,
    pub hostname: String,
    pub local_ip: String,
    pub https_port: Option<u16>,
    pub external_port: Option<u16>,
    pub pair_status: Option<u32>,
}
/// Apollo returns a flat set of scalar fields. Reject declarations with
/// custom entities and duplicate identity fields rather than guessing.
pub fn parse_apollo_serverinfo_xml(xml: &str) -> Result<ApolloServerInfo, String> {
    if xml.len() > 64 * 1024 {
        return Err("Apollo serverinfo exceeds 64 KiB".into());
    }
    if xml.contains("<!") || xml.contains('\0') {
        return Err("Unsupported Apollo XML".into());
    }
    let field = |name: &str| -> Result<String, String> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let mut parts = xml.split(&open);
        parts.next();
        let Some(rest) = parts.next() else {
            return Ok(String::new());
        };
        let (value, _) = rest
            .split_once(&close)
            .ok_or_else(|| format!("Unclosed {name}"))?;
        if parts.next().is_some() || value.contains('<') {
            return Err(format!("Invalid {name}"));
        }
        Ok(value
            .trim()
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"))
    };
    let uniqueid = field("uniqueid")?;
    if uniqueid.is_empty() {
        return Err("Apollo serverinfo missing uniqueid".into());
    }
    fn number<T: std::str::FromStr>(s: String) -> Result<Option<T>, String> {
        if s.is_empty() {
            Ok(None)
        } else {
            s.parse()
                .map(Some)
                .map_err(|_| format!("Invalid Apollo number: {s}"))
        }
    }
    Ok(ApolloServerInfo {
        uniqueid,
        hostname: field("hostname")?,
        local_ip: field("LocalIP")?,
        https_port: number(field("HttpsPort")?)?,
        external_port: number(field("ExternalPort")?)?,
        pair_status: number(field("PairStatus")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::HashMap};
    // Explicit opt-in for sandboxes without HKCU write access. Default to Win32.
    pub(super) fn memory_mode() -> bool {
        std::env::var("STREAMLINK_TEST_MEMORY_REGISTRY").as_deref() == Ok("1")
    }
    thread_local! {
        pub(super) static REGISTRY:RefCell<HashMap<String,HashMap<String,Value>>>=RefCell::default();
    }
    use std::path::PathBuf;
    const IP: &str = "10.126.127.1";
    const CERT: &[u8] = b"-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
    struct Fixture {
        root: String,
        dir: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let id = format!("moonlight-{}-{}", std::process::id(), rand::random::<u64>());
            let f = Self {
                root: format!(r"Software\StreamLinkTest\{id}"),
                dir: std::env::temp_dir().join(id),
            };
            assert_ne!(f.root, DEFAULT_REG_ROOT);
            fs::create_dir(&f.dir).unwrap();
            f.key("hosts")
                .write("size", Some(Value::number(1)))
                .unwrap();
            f.host(r"hosts\1", " ABC ");
            f
        }
        fn key(&self, s: &str) -> Key {
            let path = if s.is_empty() {
                self.root.clone()
            } else {
                format!(r"{}\{}", self.root, s)
            };
            if memory_mode() {
                REGISTRY.with_borrow_mut(|r| {
                    r.entry(self.root.clone()).or_default();
                    r.entry(path.clone()).or_default();
                });
                return Key(null_mut(), Some(path));
            }
            let mut h = null_mut();
            unsafe {
                check(RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&path).as_ptr(),
                    0,
                    null(),
                    0,
                    KEY_QUERY_VALUE | KEY_SET_VALUE,
                    null(),
                    &mut h,
                    null_mut(),
                ))
                .unwrap();
            }
            Key(h, None)
        }
        fn host(&self, path: &str, id: &str) -> Key {
            let k = self.key(path);
            for (name, s) in [
                ("uuid", id),
                ("hostname", "Same PC"),
                ("serverid", "server"),
                ("localaddress", "10.126.126.1"),
                ("manualaddress", IP),
                ("remoteaddress", "203.0.113.4"),
                ("ipv6address", "2001:db8::1"),
            ] {
                k.set(name, s).unwrap();
            }
            for n in ["remoteport", "ipv6port"] {
                k.write(n, Some(Value::number(48000))).unwrap();
            }
            k.write("srvcert", Some(Value(REG_BINARY, CERT.to_vec())))
                .unwrap();
            k
        }
        fn journal(&self) -> PathBuf {
            self.dir.join(JOURNAL_FILENAME)
        }
        fn exe(&self) -> PathBuf {
            self.dir.join("Moonlight.exe")
        }
        fn apply(&self) -> Result<(), MoonlightError> {
            calibrate_moonlight_host(&self.root, &self.journal(), &self.exe(), "abc", IP, 47991)
        }
        fn restore(&self) {
            restore_journal_if_safe(&self.root, &self.journal()).unwrap();
            assert!(!self.journal().exists())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if memory_mode() {
                REGISTRY.with_borrow_mut(|r| r.retain(|path, _| !path.starts_with(&self.root)));
                fs::remove_dir_all(&self.dir).unwrap();
                return;
            }
            let code = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(&self.root).as_ptr()) };
            assert!(matches!(code, ERROR_SUCCESS | ERROR_FILE_NOT_FOUND));
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }
    fn verify(k: &Key) {
        for name in ["localaddress", "manualaddress"] {
            assert_eq!(k.text(name).unwrap().as_deref(), Some(IP))
        }
        for name in ["localport", "manualport"] {
            assert_eq!(k.raw(name).unwrap(), Some(Value::number(47991)))
        }
        for name in ["remoteport", "ipv6port"] {
            assert_eq!(k.raw(name).unwrap(), Some(Value::number(48000)))
        }
        for name in ["remoteaddress", "ipv6address"] {
            assert_eq!(k.raw(name).unwrap(), Some(Value::string("")))
        }
        assert_eq!(k.raw("activeaddress").unwrap(), None);
    }
    #[test]
    fn backup_precedence_and_unrelated_pc() {
        let f = Fixture::new();
        f.key("").set("mdns", "true").unwrap();
        f.key("hosts")
            .write("size", Some(Value::number(2)))
            .unwrap();
        let other = f.host(r"hosts\2", "xyz");
        let snapshot = || {
            [
                "uuid",
                "hostname",
                "serverid",
                "localaddress",
                "localport",
                "manualaddress",
                "manualport",
                "remoteaddress",
                "remoteport",
                "ipv6address",
                "ipv6port",
                "srvcert",
            ]
            .map(|n| other.raw(n).unwrap())
        };
        let before = snapshot();
        f.key("hostsbackup").set("size", "2").unwrap();
        f.host(r"hostsbackup\1", "xyz");
        let backup = f.host(r"hostsbackup\2", "abc");
        backup.set("localaddress", "192.168.1.2").unwrap();
        backup
            .set("srvcert", std::str::from_utf8(CERT).unwrap())
            .unwrap();
        let cert = backup.raw("srvcert").unwrap();
        let info = inspect_moonlight_host(&f.root, "AbC").unwrap();
        assert!(info.paired && info.has_srvcert && !info.ambiguous);
        assert_eq!(info.matched_arrays, ["hostsbackup", "hosts"]);
        assert_eq!(info.current_local, "192.168.1.2");
        f.apply().unwrap();
        let primary = f.key(r"hosts\1");
        verify(&primary);
        verify(&backup);
        assert_eq!(
            primary.raw("srvcert").unwrap(),
            Some(Value(REG_BINARY, CERT.to_vec()))
        );
        assert_eq!(backup.raw("srvcert").unwrap(), cert);
        assert_eq!(snapshot(), before);
        assert_eq!(
            f.key("hostsbackup").raw("size").unwrap(),
            Some(Value::string("2"))
        );
        assert_eq!(f.key("hosts").raw("size").unwrap(), Some(Value::number(2)));
        assert_eq!(f.key("").text("mdns").unwrap().unwrap(), "false");
        f.restore();
        assert_eq!(f.key("").text("mdns").unwrap().unwrap(), "true");
        assert_eq!(snapshot(), before);
    }
    #[test]
    fn crash_recovery_preserves_preferred_ip_and_absence() {
        let f = Fixture::new();
        let k = f.key(r"hosts\1");
        k.write("ipv6address", None).unwrap();
        f.apply().unwrap();
        assert!(f.journal().exists());
        f.restore();
        f.restore();
        assert_eq!(f.key("").raw("mdns").unwrap(), None);
        assert_eq!(k.raw("ipv6address").unwrap(), None);
        assert_eq!(k.text("remoteaddress").unwrap().unwrap(), "203.0.113.4");
        for name in ["localaddress", "manualaddress"] {
            assert_eq!(k.text(name).unwrap().unwrap(), IP)
        }
    }
    #[test]
    fn user_edits_survive_recovery() {
        let f = Fixture::new();
        f.apply().unwrap();
        let k = f.key(r"hosts\1");
        k.set("remoteaddress", "new").unwrap();
        f.key("").set("mdns", "true").unwrap();
        f.restore();
        assert_eq!(k.text("remoteaddress").unwrap().unwrap(), "new");
        assert_eq!(k.text("ipv6address").unwrap().unwrap(), "2001:db8::1");
        assert_eq!(f.key("").text("mdns").unwrap().unwrap(), "true");
    }
    #[test]
    fn reused_slot_is_skipped() {
        let f = Fixture::new();
        f.apply().unwrap();
        let k = f.key(r"hosts\1");
        k.set("uuid", "different").unwrap();
        f.restore();
        assert_eq!(k.text("remoteaddress").unwrap().unwrap(), "");
    }
    #[test]
    fn refuses_unpaired_and_portable() {
        let f = Fixture::new();
        let k = f.key(r"hosts\1");
        fs::write(f.dir.join("Moonlight.ini"), "").unwrap();
        assert_eq!(f.apply(), Err(MoonlightError::PortableUnsupported));
        fs::remove_file(f.dir.join("Moonlight.ini")).unwrap();
        k.write("uuid", None).unwrap();
        assert_eq!(f.apply(), Err(MoonlightError::Unpaired));
        k.set("uuid", "abc").unwrap();
        k.write("srvcert", Some(Value(REG_BINARY, Vec::new())))
            .unwrap();
        assert_eq!(f.apply(), Err(MoonlightError::Unpaired));
        assert!(!f.journal().exists());
        assert_eq!(k.text("localaddress").unwrap().unwrap(), "10.126.126.1");
        assert_eq!(f.key("").raw("mdns").unwrap(), None);
    }
    #[test]
    fn cancelled_launch_rolls_back() {
        let f = Fixture::new();
        let result = launch_calibrated(&f.root, &f.journal(), &f.exe(), "abc", IP, 0, "", || {
            Err("stale".into())
        });
        assert_eq!(result, Err(MoonlightError::Failure("stale".into())));
        assert!(!f.journal().exists());
        assert_eq!(f.key("").raw("mdns").unwrap(), None);
        assert_eq!(
            f.key(r"hosts\1").raw("localport").unwrap(),
            Some(Value::number(47989))
        );
    }
    #[test]
    fn guards_and_missing_executable() {
        assert_eq!(require_idle(&[42]), Err(MoonlightError::Running));
        let missing = std::env::temp_dir()
            .join(format!("missing-{}", rand::random::<u64>()))
            .join("Moonlight.exe");
        assert!(spawn_moonlight_direct(&missing, IP, "").is_err());
        assert!(spawn_moonlight_gui(&missing).is_err());
        // Never send WM_CLOSE to a user's GUI in tests.
        let _close: fn(Duration) -> Result<bool, String> = request_graceful_close_moonlight;
        assert!(!find_moonlight_pids().contains(&std::process::id()));
    }
    #[test]
    fn serverinfo() {
        let info=parse_apollo_serverinfo_xml(r#"<root status_code="200"><uniqueid> ABC </uniqueid><hostname>A &amp; B</hostname><LocalIP>10.126.127.1</LocalIP><HttpsPort>47984</HttpsPort><ExternalPort>47989</ExternalPort><PairStatus>1</PairStatus></root>"#).unwrap();
        assert_eq!(info.uniqueid, "ABC");
        assert_eq!(info.hostname, "A & B");
        assert_eq!(info.local_ip, IP);
        assert_eq!(info.https_port, Some(47984));
        assert_eq!(info.external_port, Some(47989));
        assert_eq!(info.pair_status, Some(1));
    }
    #[test]
    fn invalid_serverinfo() {
        assert!(parse_apollo_serverinfo_xml("<root/>").is_err());
        assert!(parse_apollo_serverinfo_xml("<uniqueid> </uniqueid>").is_err());
        assert!(
            parse_apollo_serverinfo_xml("<uniqueid>a</uniqueid><uniqueid>b</uniqueid>").is_err()
        );
        assert!(parse_apollo_serverinfo_xml(&format!(
            "<uniqueid>a</uniqueid>{}",
            " ".repeat(65536)
        ))
        .is_err());
    }
}
