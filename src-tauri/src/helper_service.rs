use crate::apollo_gate::{Apollo126Policy, GateManager, StreamTarget};
use crate::apollo_monitor::ApolloFlowMonitor;
use crate::link_code::{
    format_endpoint, generate_hex_secret, persist_wg_conf_endpoint, render_easytier_conf,
    render_wg_host_conf,
};
use crate::models::{streamlink_data_dir, AppConfig};
use crate::network_probe::{get_runtime_wg_endpoint, service_is_running};
use crate::provisioner::{
    has_easytier_binaries_in_dir, ps_escape_path, run_elevated_powershell_and_wait,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const HELPER_SERVICE_NAME: &str = "StreamLinkHelper";
pub const HELPER_PATHS_FILE: &str = r"C:\ProgramData\StreamLink\helper_paths.json";
pub const HELPER_RUNTIME_FILE: &str = r"C:\ProgramData\StreamLink\ipc\runtime.json";
pub const HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HelperPaths {
    pub wg_conf_path: String,
    pub wg_interface: String,
    pub et_dir: String,
    pub apollo_conf_path: String,
    pub role: String,
    pub network_mode: String,
    pub apollo_exe: String,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            wg_conf_path: r"C:\Tools\WireGuard\wg_v6.conf".to_string(),
            wg_interface: "wg_v6".to_string(),
            et_dir: r"C:\Tools\EasyTier".to_string(),
            apollo_conf_path: r"C:\Program Files\Apollo\config\sunshine.conf".to_string(),
            role: String::new(),
            network_mode: "all_scenario".into(),
            apollo_exe: crate::network_probe::find_apollo_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }
}

impl HelperPaths {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let wg_conf_path = if cfg.wg_conf_path.trim().is_empty() {
            r"C:\Tools\WireGuard\wg_v6.conf".to_string()
        } else {
            cfg.wg_conf_path.trim().to_string()
        };
        let wg_interface = if cfg.wg_interface.trim().is_empty() {
            "wg_v6".to_string()
        } else {
            cfg.wg_interface.trim().to_string()
        };
        let et_dir = if cfg.et_dir.trim().is_empty() {
            r"C:\Tools\EasyTier".to_string()
        } else {
            cfg.et_dir.trim().to_string()
        };
        Self {
            wg_conf_path,
            wg_interface,
            et_dir,
            apollo_conf_path: r"C:\Program Files\Apollo\config\sunshine.conf".to_string(),
            role: cfg.mode.clone(),
            network_mode: cfg.network_mode.clone(),
            apollo_exe: crate::network_probe::find_apollo_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }

    pub fn matches_config(&self, cfg: &AppConfig) -> bool {
        let desired = Self::from_config(cfg);
        matches!(desired.role.as_str(), "host" | "client")
            && matches!(desired.network_mode.as_str(), "all_scenario" | "direct")
            && self.role == desired.role
            && self.network_mode == desired.network_mode
            && self.apollo_exe.eq_ignore_ascii_case(&desired.apollo_exe)
            && self
                .apollo_conf_path
                .eq_ignore_ascii_case(&desired.apollo_conf_path)
            && self
                .wg_interface
                .eq_ignore_ascii_case(&desired.wg_interface)
            && self
                .wg_conf_path
                .eq_ignore_ascii_case(&desired.wg_conf_path)
            && self.et_dir.eq_ignore_ascii_case(&desired.et_dir)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperRuntimeInfo {
    pub port: u16,
    pub token: String,
    #[allow(dead_code)]
    pub version: String,
    #[allow(dead_code)]
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReapplyTunnelsPayload {
    pub display_name: String,
    pub wg_privkey: String,
    pub peer_wg_pubkey: String,
    pub wg_psk: String,
    pub wg_port: u16,
    pub et_network_name: String,
    pub et_network_secret: String,
    pub custom_et_peers: Vec<String>,
}

impl ReapplyTunnelsPayload {
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            display_name: cfg.display_name.clone(),
            wg_privkey: cfg.wg_privkey.clone(),
            peer_wg_pubkey: cfg.peer_wg_pubkey.clone(),
            wg_psk: cfg.wg_psk.clone(),
            wg_port: cfg.wg_port,
            et_network_name: cfg.et_network_name.clone(),
            et_network_secret: cfg.et_network_secret.clone(),
            custom_et_peers: cfg.custom_et_peers.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HelperAction {
    Ping,
    SetApollo126Gate {
        owner_id: String,
        policy: Apollo126Policy,
        epoch: u64,
        lease_ms: u32,
    },
    GetApollo126Gate,
    EnsureStreamFirewall,
    GetApolloFlowStats,
    SetMoonlightLaunchGuard {
        target: StreamTarget,
        launch_id: u64,
        lease_ms: u32,
    },
    ClearMoonlightLaunchGuard {
        launch_id: u64,
    },
    ReapplyHostTunnels {
        payload: ReapplyTunnelsPayload,
    },
    SetApolloDisplayMode {
        mode: String,
    },
    ControlWgService {
        service_action: String,
    },
    UpdateWgEndpoint {
        peer_pubkey: String,
        new_ip: String,
        wg_port: u16,
    },
    GetWgEndpoint {
        peer_pubkey: String,
    },
    ClearLegacyAutostart,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HelperRequest {
    token: String,
    #[serde(flatten)]
    action: HelperAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    pub message: String,
    pub version: String,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

fn tokens_equal_ct(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn validate_b64_key32(val: &str, label: &str) -> Result<(), String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!("{label} 长度无效"));
    }
    let bytes = STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|_| format!("{label} 不是合法的 Base64 密钥"))?;
    if bytes.len() != 32 {
        return Err(format!("{label} 长度必须为 32 字节"));
    }
    Ok(())
}

pub fn validate_wg_interface(val: &str) -> Result<(), String> {
    let t = val.trim();
    if t.is_empty() || t.len() > 32 {
        return Err("WireGuard 网卡名长度无效".to_string());
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("WireGuard 网卡名包含非法字符".to_string());
    }
    Ok(())
}

pub fn validate_safe_token_field(val: &str, max_len: usize, label: &str) -> Result<(), String> {
    let t = val.trim();
    if t.is_empty() || t.len() > max_len {
        return Err(format!("{label} 长度无效"));
    }
    if t.chars()
        .any(|c| c.is_control() || c == '"' || c == '\'' || c == '\\')
    {
        return Err(format!("{label} 包含非法字符"));
    }
    Ok(())
}

pub fn validate_peer_uris(peers: &[String]) -> Result<(), String> {
    if peers.len() > 16 {
        return Err("EasyTier 节点数量超过上限 (16)".to_string());
    }
    for raw in peers {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if p.len() > 256
            || p.chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
        {
            return Err("EasyTier 节点地址格式无效".to_string());
        }
        let lower = p.to_ascii_lowercase();
        if !(lower.starts_with("tcp://")
            || lower.starts_with("udp://")
            || lower.starts_with("wg://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://"))
        {
            return Err("EasyTier 节点协议不受支持".to_string());
        }
    }
    Ok(())
}

pub fn validate_reapply_payload(p: &ReapplyTunnelsPayload) -> Result<(), String> {
    validate_b64_key32(&p.wg_privkey, "wg_privkey")?;
    validate_b64_key32(&p.peer_wg_pubkey, "peer_wg_pubkey")?;
    validate_b64_key32(&p.wg_psk, "wg_psk")?;
    if p.wg_port == 0 {
        return Err("wg_port 不能为 0".to_string());
    }
    if !p.display_name.trim().is_empty() {
        validate_safe_token_field(&p.display_name, 64, "display_name")?;
    }
    validate_safe_token_field(&p.et_network_name, 128, "et_network_name")?;
    validate_safe_token_field(&p.et_network_secret, 128, "et_network_secret")?;
    validate_peer_uris(&p.custom_et_peers)?;
    Ok(())
}

pub fn validate_user_sid(sid: &str) -> bool {
    let t = sid.trim();
    t.starts_with("S-1-5-")
        && t.len() >= 10
        && t.len() <= 80
        && t.chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == 'S')
}

pub fn get_current_user_sid() -> Option<String> {
    let out = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((_, rhs)) = trimmed.rsplit_once(',') {
            let sid = rhs.trim().trim_matches('"').trim();
            if validate_user_sid(sid) {
                return Some(sid.to_string());
            }
        }
    }
    None
}

fn service_exists(name: &str) -> bool {
    let out = Command::new("sc")
        .args(["query", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(res) => res.status.success(),
        Err(_) => false,
    }
}

fn service_is_stopped(name: &str) -> bool {
    let out = Command::new("sc")
        .args(["query", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(res) = out else {
        return true;
    };
    if !res.status.success() {
        return true;
    }
    let text = String::from_utf8_lossy(&res.stdout);
    text.contains("STOPPED")
}

fn wait_until(timeout: Duration, poll: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(poll);
    }
    pred()
}

fn can_fast_restart_easytier(et_dir: &Path) -> bool {
    if !service_exists("easytier") {
        return false;
    }
    // Check locale-independent registry ImagePath for the easytier service
    let reg = Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\easytier",
            "/v",
            "ImagePath",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(out) = reg else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout)
        .to_ascii_lowercase()
        .replace('/', "\\");
    let core_lc = et_dir
        .join("easytier-core.exe")
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    let conf_lc = et_dir
        .join("config.toml")
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    if !text.contains(&core_lc) || !text.contains(&conf_lc) {
        return false;
    }

    // Ensure no conflicting second easytier* service is active
    if let Ok(active) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "active"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if active.status.success() {
            let listing = String::from_utf8_lossy(&active.stdout);
            for line in listing.lines() {
                if let Some(rest) = line.trim().strip_prefix("SERVICE_NAME:") {
                    let svc = rest.trim();
                    if svc.to_ascii_lowercase().contains("easytier")
                        && !svc.eq_ignore_ascii_case("easytier")
                    {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn stop_all_other_easytier_services() {
    if let Ok(active) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "active"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if active.status.success() {
            let listing = String::from_utf8_lossy(&active.stdout);
            for line in listing.lines() {
                if let Some(rest) = line.trim().strip_prefix("SERVICE_NAME:") {
                    let svc = rest.trim();
                    if svc.to_ascii_lowercase().contains("easytier") {
                        let _ = Command::new("sc")
                            .args(["stop", svc])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                    }
                }
            }
        }
    }
}

fn reload_wireguard_tunnel_native(
    wg_conf_path: &str,
    wg_interface: &str,
    wg_conf_body: &str,
) -> Result<String, String> {
    let t0 = Instant::now();
    let conf_path = Path::new(wg_conf_path);
    if let Some(parent) = conf_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建 WireGuard 配置目录失败: {e}"))?;
    }
    std::fs::write(conf_path, wg_conf_body.as_bytes())
        .map_err(|e| format!("写入 wg_v6.conf 失败: {e}"))?;

    let wg_exe = Path::new(r"C:\Program Files\WireGuard\wireguard.exe");
    if !wg_exe.exists() {
        return Ok("wg:not_installed".to_string());
    }

    let svc_name = format!("WireGuardTunnel${wg_interface}");
    if service_exists(&svc_name) {
        let _ = Command::new(wg_exe)
            .args(["/uninstalltunnelservice", wg_interface])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = wait_until(Duration::from_secs(6), Duration::from_millis(100), || {
            !service_exists(&svc_name)
        });
        std::thread::sleep(Duration::from_millis(100));
    }

    let out = Command::new(wg_exe)
        .args(["/installtunnelservice", wg_conf_path])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("启动 wireguard.exe 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "WireGuard 隧道重载失败 (exit {:?}): {err}",
            out.status.code()
        ));
    }
    let _ = wait_until(Duration::from_secs(6), Duration::from_millis(100), || {
        service_is_running(&svc_name)
    });
    Ok(format!("wg:{}ms", t0.elapsed().as_millis()))
}

fn process_is_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {image_name}");
    Command::new("tasklist")
        .args(["/NH", "/FI", &filter])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .to_ascii_lowercase()
                .contains(&image_name.to_ascii_lowercase())
        })
        .unwrap_or(false)
}

fn ensure_easytier_core_stopped() {
    if !wait_until(Duration::from_millis(1200), Duration::from_millis(80), || {
        !process_is_running("easytier-core.exe")
    }) {
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", "easytier-core.exe"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = wait_until(Duration::from_secs(2), Duration::from_millis(80), || {
            !process_is_running("easytier-core.exe")
        });
    }
    // Give Wintun adapter & port 11010 brief teardown settle time
    std::thread::sleep(Duration::from_millis(250));
}

fn reload_easytier_service_native(et_dir_str: &str, et_conf_body: &str) -> Result<String, String> {
    let t0 = Instant::now();
    let et_dir = Path::new(et_dir_str);
    if !has_easytier_binaries_in_dir(et_dir) {
        return Err(format!("EasyTier 程序目录缺失: {et_dir_str}"));
    }
    let conf_path = et_dir.join("config.toml");
    std::fs::write(&conf_path, et_conf_body.as_bytes())
        .map_err(|e| format!("写入 EasyTier config.toml 失败: {e}"))?;

    // Fast path: service already installed with exact core & config path -> in-place sc stop/start
    if can_fast_restart_easytier(et_dir) {
        let _ = Command::new("sc")
            .args(["stop", "easytier"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let stopped = wait_until(Duration::from_secs(4), Duration::from_millis(80), || {
            service_is_stopped("easytier")
        });
        if stopped {
            ensure_easytier_core_stopped();
            let start_out = Command::new("sc")
                .args(["start", "easytier"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if let Ok(res) = start_out {
                if res.status.success()
                    && wait_until(Duration::from_secs(4), Duration::from_millis(80), || {
                        service_is_running("easytier")
                    })
                {
                    // Verify service remains stable after Wintun initialization
                    std::thread::sleep(Duration::from_millis(500));
                    if service_is_running("easytier") && process_is_running("easytier-core.exe") {
                        return Ok(format!("et_fast:{}ms", t0.elapsed().as_millis()));
                    }
                }
            }
        }
    }

    // Fallback path: clean reinstall of EasyTier service
    let et_cli = et_dir.join("easytier-cli.exe");
    let et_core = et_dir.join("easytier-core.exe");
    stop_all_other_easytier_services();
    let _ = Command::new(&et_cli)
        .args(["service", "stop"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new(&et_cli)
        .args(["service", "uninstall"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "easytier-core.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = wait_until(Duration::from_secs(5), Duration::from_millis(100), || {
        !service_exists("easytier")
    });
    ensure_easytier_core_stopped();

    let install_out = Command::new(&et_cli)
        .args([
            "service",
            "install",
            "--core-path",
            &et_core.to_string_lossy(),
            "--service-work-dir",
            et_dir_str,
            "--",
            "-c",
            &conf_path.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("EasyTier 服务安装调用失败: {e}"))?;
    if !install_out.status.success() {
        let stderr = String::from_utf8_lossy(&install_out.stderr).trim().to_string();
        return Err(format!(
            "EasyTier 服务重装失败 (exit {:?}): {stderr}",
            install_out.status.code()
        ));
    }

    let start_out = Command::new(&et_cli)
        .args(["service", "start"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("EasyTier 服务启动调用失败: {e}"))?;
    if !start_out.status.success() {
        let stderr = String::from_utf8_lossy(&start_out.stderr).trim().to_string();
        return Err(format!(
            "EasyTier 服务启动失败 (exit {:?}): {stderr}",
            start_out.status.code()
        ));
    }
    let _ = wait_until(Duration::from_secs(5), Duration::from_millis(100), || {
        service_is_running("easytier")
    });
    std::thread::sleep(Duration::from_millis(500));
    if !service_is_running("easytier") {
        return Err("EasyTier 服务启动后异常退出".to_string());
    }
    Ok(format!("et_reinstall:{}ms", t0.elapsed().as_millis()))
}

fn retire_legacy_streamsync_native() {
    let mut found_legacy_task = false;
    for task in ["StreamSyncHost", "StreamSyncClient"] {
        let exists = Command::new("schtasks")
            .args(["/Query", "/TN", task])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            found_legacy_task = true;
            let _ = Command::new("schtasks")
                .args(["/End", "/TN", task])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = Command::new("schtasks")
                .args(["/Delete", "/TN", task, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    if found_legacy_task {
        let _ = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Get-CimInstance Win32_Process -EA 0 | Where-Object { ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and $_.CommandLine -like '*stream_sync.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -EA 0 }",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

fn ensure_stream_firewall(paths: &HelperPaths) -> Result<(), String> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK.lock().unwrap();
    if !matches!(paths.role.as_str(), "host" | "client") {
        return Err("invalid role".into());
    }
    let script = crate::provisioner::stream_firewall_script(&paths.role, &paths.network_mode);
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

pub fn execute_reapply_host_tunnels_native(
    paths: &HelperPaths,
    payload: &ReapplyTunnelsPayload,
) -> Result<String, String> {
    validate_wg_interface(&paths.wg_interface)?;
    validate_reapply_payload(payload)?;

    let wg_conf = render_wg_host_conf(
        &payload.wg_privkey,
        &payload.peer_wg_pubkey,
        &payload.wg_psk,
        payload.wg_port,
        None,
    );
    let host_label = if payload.display_name.trim().is_empty() {
        "StreamLink-Host"
    } else {
        payload.display_name.trim()
    };
    let et_conf = render_easytier_conf(
        host_label,
        "10.126.126.1/24",
        &payload.et_network_name,
        &payload.et_network_secret,
        "",
        "",
        &payload.custom_et_peers,
    );

    let (wg_res, et_res) = std::thread::scope(|s| {
        let wg_h = s.spawn(|| {
            reload_wireguard_tunnel_native(&paths.wg_conf_path, &paths.wg_interface, &wg_conf)
        });
        let et_h = s.spawn(|| reload_easytier_service_native(&paths.et_dir, &et_conf));
        let leg_h = s.spawn(retire_legacy_streamsync_native);
        let _ = leg_h.join();
        let wr = wg_h
            .join()
            .unwrap_or_else(|_| Err("WireGuard 重载线程异常".to_string()));
        let er = et_h
            .join()
            .unwrap_or_else(|_| Err("EasyTier 重载线程异常".to_string()));
        (wr, er)
    });

    let wg_note = wg_res?;
    let et_note = et_res?;
    ensure_stream_firewall(paths)?;
    Ok(format!("{wg_note}, {et_note}"))
}

pub fn update_apollo_ini_content(raw: &str, mode: &str) -> Result<String, String> {
    let (dd_opt, headless) = match mode {
        "only_virtual" => ("ensure_only_display", "enabled"),
        "keep_physical" => ("ensure_primary", "disabled"),
        _ => return Err("不支持的屏幕模式".to_string()),
    };
    let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
    let mut found_dd = false;
    let mut found_hl = false;
    for line in &mut lines {
        let trimmed = line.trim_start();
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim();
            if key == "dd_configuration_option" {
                *line = format!("dd_configuration_option = {dd_opt}");
                found_dd = true;
            } else if key == "headless_mode" {
                *line = format!("headless_mode = {headless}");
                found_hl = true;
            }
        }
    }
    if !found_dd {
        lines.push(format!("dd_configuration_option = {dd_opt}"));
    }
    if !found_hl {
        lines.push(format!("headless_mode = {headless}"));
    }
    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn execute_set_apollo_display_mode_native(
    apollo_conf_path: &str,
    mode: &str,
) -> Result<String, String> {
    if mode != "only_virtual" && mode != "keep_physical" {
        return Err("不支持的屏幕模式".to_string());
    }
    let conf = Path::new(apollo_conf_path);
    if Path::new(r"C:\Program Files\Apollo").exists() {
        if let Some(parent) = conf.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 Apollo 配置目录失败: {e}"))?;
        }
    }
    if conf.parent().map(|p| p.exists()).unwrap_or(false) {
        let existing = std::fs::read_to_string(conf).unwrap_or_default();
        let updated = update_apollo_ini_content(&existing, mode)?;
        std::fs::write(conf, updated.as_bytes())
            .map_err(|e| format!("写入 Apollo sunshine.conf 失败: {e}"))?;
    }

    // Restart any Apollo / Sunshine service natively via sc stop + sc start
    if let Ok(out) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "all"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let listing = String::from_utf8_lossy(&out.stdout);
            for line in listing.lines() {
                if let Some(rest) = line.trim().strip_prefix("SERVICE_NAME:") {
                    let svc = rest.trim();
                    let lc = svc.to_ascii_lowercase();
                    if lc.contains("apollo") || lc.contains("sunshine") {
                        let _ = Command::new("sc")
                            .args(["stop", svc])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        let _ =
                            wait_until(Duration::from_secs(4), Duration::from_millis(100), || {
                                service_is_stopped(svc)
                            });
                        let _ = Command::new("sc")
                            .args(["start", svc])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                    }
                }
            }
        }
    }
    Ok(format!("apollo_mode:{mode}"))
}

pub fn execute_control_wg_service_native(
    wg_interface: &str,
    service_action: &str,
) -> Result<String, String> {
    validate_wg_interface(wg_interface)?;
    if service_action != "start" && service_action != "stop" {
        return Err("不支持的服务动作".to_string());
    }
    let svc = format!("WireGuardTunnel${wg_interface}");
    let out = Command::new("net")
        .args([service_action, &svc])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 net {service_action} 失败: {e}"))?;
    if out.status.success() {
        Ok(format!("wg_{service_action}:ok"))
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("net {service_action} {svc} 失败: {stderr}"))
    }
}

pub fn execute_update_wg_endpoint_native(
    paths: &HelperPaths,
    peer_pubkey: &str,
    new_ip: &str,
    wg_port: u16,
) -> Result<String, String> {
    validate_wg_interface(&paths.wg_interface)?;
    validate_b64_key32(peer_pubkey, "peer_pubkey")?;
    let _: IpAddr = new_ip
        .trim()
        .parse()
        .map_err(|_| "目标 IP 地址无效".to_string())?;
    if wg_port == 0 {
        return Err("wg_port 不能为 0".to_string());
    }
    let ep = format_endpoint(new_ip.trim(), wg_port)?;
    let wg_exe = r"C:\Program Files\WireGuard\wg.exe";
    let out = Command::new(wg_exe)
        .args([
            "set",
            &paths.wg_interface,
            "peer",
            peer_pubkey.trim(),
            "endpoint",
            &ep,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 wg.exe 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("wg set 失败: {stderr}"));
    }
    let vip = if std::fs::read_to_string(&paths.wg_conf_path)
        .unwrap_or_default()
        .contains("10.126.127.1")
    {
        "10.126.127.2"
    } else {
        "10.126.127.1"
    };
    let _ = Command::new("ping")
        .args(["-n", "1", "-w", "500", vip])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let _ = persist_wg_conf_endpoint(&paths.wg_conf_path, new_ip.trim(), wg_port);
    Ok(ep)
}

pub fn execute_clear_legacy_autostart_native() -> Result<String, String> {
    let _ = Command::new("schtasks")
        .args(["/Delete", "/TN", "StreamLinkAutoStart", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok("cleared".to_string())
}

fn write_ipc_frame(stream: &mut TcpStream, body: &[u8]) -> Result<(), String> {
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err("IPC 消息超过长度上限".to_string());
    }
    let len_bytes = (body.len() as u32).to_be_bytes();
    stream
        .write_all(&len_bytes)
        .and_then(|_| stream.write_all(body))
        .map_err(|e| format!("IPC 写入失败: {e}"))
}

fn read_ipc_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("IPC 读取长度失败: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("IPC 帧大小无效: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("IPC 读取正文失败: {e}"))?;
    Ok(buf)
}

fn load_helper_paths(paths_file: &Path) -> HelperPaths {
    std::fs::read_to_string(paths_file)
        .ok()
        .and_then(|s| serde_json::from_str::<HelperPaths>(&s).ok())
        .unwrap_or_default()
}

fn lease_clock() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn reconcile_gate(
    paths: &HelperPaths,
    gates: &GateManager,
) -> Result<crate::apollo_gate::GateStatus, String> {
    if paths.role != "host" {
        return Err("host role required".into());
    }
    let status = gates.get_host_gate(lease_clock());
    if status.verified
        && (paths.network_mode == "direct") == (status.desired == Apollo126Policy::DirectOnly)
    {
        Ok(status)
    } else {
        Err(status
            .error
            .unwrap_or_else(|| "Gate reconciliation awaits controller renewal".into()))
    }
}

fn dispatch_helper_action(
    paths: &HelperPaths,
    gates: &GateManager,
    monitor: &ApolloFlowMonitor,
    action: HelperAction,
) -> HelperResponse {
    let t0 = Instant::now();
    let now = lease_clock();
    let gate_result = match &action {
        HelperAction::SetApollo126Gate {
            owner_id,
            policy,
            epoch,
            lease_ms,
        } => Some(
            if paths.role != "host"
                || (paths.network_mode == "direct") != (*policy == Apollo126Policy::DirectOnly)
            {
                Err("host role or policy mismatch".into())
            } else {
                gates
                    .set_host_gate(owner_id, *policy, *epoch, *lease_ms, now)
                    .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
            },
        ),
        HelperAction::GetApollo126Gate => Some(if paths.role != "host" {
            Err("host role required".into())
        } else {
            Ok(serde_json::to_value(gates.get_host_gate(now)).unwrap())
        }),
        HelperAction::GetApolloFlowStats => Some(if paths.role != "host" {
            Err("host role required".into())
        } else {
            Ok(serde_json::to_value(monitor.snapshot()).unwrap())
        }),
        HelperAction::SetMoonlightLaunchGuard {
            target,
            launch_id,
            lease_ms,
        } => Some(if paths.role != "client" {
            Err("client role required".into())
        } else {
            gates
                .set_client_launch_guard(*target, *launch_id, *lease_ms, now)
                .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
        }),
        HelperAction::ClearMoonlightLaunchGuard { launch_id } => Some(if paths.role != "client" {
            Err("client role required".into())
        } else {
            gates
                .clear_client_launch_guard(*launch_id)
                .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
        }),
        HelperAction::EnsureStreamFirewall => Some(ensure_stream_firewall(paths).and_then(|_| {
            if paths.role == "host" {
                let missing = crate::network_probe::find_apollo_exe().is_none();
                // ICMP can be reconciled even when a block cannot be verified.
                let status = if missing {
                    gates.get_host_gate(lease_clock())
                } else {
                    reconcile_gate(paths, gates)?
                };
                let mut data = serde_json::to_value(status).map_err(|e| e.to_string())?;
                data["apollo_rules_skipped"] = serde_json::json!(missing);
                data["note"] =
                    serde_json::json!(if missing {
                        "Apollo not installed. ICMP reconciled, program rules skipped."
                    } else {
                        "Apollo and ICMP rules reconciled"
                    });
                Ok(data)
            } else {
                Ok(serde_json::json!({"reconciled":true,"apollo_rules_skipped":false}))
            }
        })),
        _ => None,
    };
    if let Some(result) = gate_result {
        return HelperResponse {
            ok: result.is_ok(),
            message: result.as_ref().err().cloned().unwrap_or_default(),
            version: HELPER_VERSION.into(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            data: result.ok().or_else(|| {
                if let HelperAction::SetApollo126Gate { policy, epoch, .. } = action {
                    if paths.role == "host" {
                        let status = gates.get_host_gate(lease_clock());
                        if !status.verified && status.epoch == epoch && status.desired == policy {
                            return serde_json::to_value(status).ok();
                        }
                    }
                }
                None
            }),
        };
    }
    match action {
        HelperAction::SetApollo126Gate { .. }
        | HelperAction::GetApollo126Gate
        | HelperAction::GetApolloFlowStats
        | HelperAction::SetMoonlightLaunchGuard { .. }
        | HelperAction::ClearMoonlightLaunchGuard { .. }
        | HelperAction::EnsureStreamFirewall => unreachable!(),
        HelperAction::Ping => HelperResponse {
            ok: true,
            message: "pong".to_string(),
            version: HELPER_VERSION.to_string(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            data: serde_json::to_value(paths).ok(),
        },
        HelperAction::ReapplyHostTunnels { payload } => {
            match (|| {
                if paths.role != "host" {
                    return Err("host role required".into());
                }
                let result = execute_reapply_host_tunnels_native(paths, &payload)?;
                reconcile_gate(paths, gates)?;
                Ok(result)
            })() {
                Ok(detail) => HelperResponse {
                    ok: true,
                    message: detail,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
                Err(err) => HelperResponse {
                    ok: false,
                    message: err,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
            }
        }
        HelperAction::SetApolloDisplayMode { mode } => {
            match execute_set_apollo_display_mode_native(&paths.apollo_conf_path, &mode) {
                Ok(detail) => HelperResponse {
                    ok: true,
                    message: detail,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
                Err(err) => HelperResponse {
                    ok: false,
                    message: err,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
            }
        }
        HelperAction::ControlWgService { service_action } => {
            match execute_control_wg_service_native(&paths.wg_interface, &service_action) {
                Ok(detail) => HelperResponse {
                    ok: true,
                    message: detail,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
                Err(err) => HelperResponse {
                    ok: false,
                    message: err,
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                },
            }
        }
        HelperAction::UpdateWgEndpoint {
            peer_pubkey,
            new_ip,
            wg_port,
        } => match execute_update_wg_endpoint_native(paths, &peer_pubkey, &new_ip, wg_port) {
            Ok(ep) => HelperResponse {
                ok: true,
                message: ep,
                version: HELPER_VERSION.to_string(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                data: None,
            },
            Err(err) => HelperResponse {
                ok: false,
                message: err,
                version: HELPER_VERSION.to_string(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                data: None,
            },
        },
        HelperAction::GetWgEndpoint { peer_pubkey } => {
            if !peer_pubkey.trim().is_empty()
                && validate_b64_key32(&peer_pubkey, "peer_pubkey").is_err()
            {
                return HelperResponse {
                    ok: false,
                    message: "peer_pubkey 格式无效".to_string(),
                    version: HELPER_VERSION.to_string(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    data: None,
                };
            }
            let ep = get_runtime_wg_endpoint(
                r"C:\Program Files\WireGuard\wg.exe",
                &paths.wg_interface,
                peer_pubkey.trim(),
            );
            HelperResponse {
                ok: true,
                message: "ok".to_string(),
                version: HELPER_VERSION.to_string(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                data: Some(serde_json::json!({ "endpoint": ep })),
            }
        }
        HelperAction::ClearLegacyAutostart => match execute_clear_legacy_autostart_native() {
            Ok(msg) => HelperResponse {
                ok: true,
                message: msg,
                version: HELPER_VERSION.to_string(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                data: None,
            },
            Err(err) => HelperResponse {
                ok: false,
                message: err,
                version: HELPER_VERSION.to_string(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                data: None,
            },
        },
    }
}

fn handle_ipc_connection(
    mut stream: TcpStream,
    expected_token: String,
    paths_file: PathBuf,
    gates: Arc<GateManager>,
    monitor: Arc<ApolloFlowMonitor>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);

    let resp = match read_ipc_frame(&mut stream) {
        Ok(raw) => match serde_json::from_slice::<HelperRequest>(&raw) {
            Ok(req) => {
                if !tokens_equal_ct(&req.token, &expected_token) {
                    HelperResponse {
                        ok: false,
                        message: "unauthorized".to_string(),
                        version: HELPER_VERSION.to_string(),
                        elapsed_ms: 0,
                        data: None,
                    }
                } else {
                    let paths = load_helper_paths(&paths_file);
                    dispatch_helper_action(&paths, &gates, &monitor, req.action)
                }
            }
            Err(e) => HelperResponse {
                ok: false,
                message: format!("invalid request: {e}"),
                version: HELPER_VERSION.to_string(),
                elapsed_ms: 0,
                data: None,
            },
        },
        Err(e) => HelperResponse {
            ok: false,
            message: e,
            version: HELPER_VERSION.to_string(),
            elapsed_ms: 0,
            data: None,
        },
    };
    if let Ok(encoded) = serde_json::to_vec(&resp) {
        let _ = write_ipc_frame(&mut stream, &encoded);
    }
}

pub fn run_ipc_server(
    runtime_file: &Path,
    paths_file: &Path,
    stop_flag: Arc<AtomicBool>,
    on_ready: impl FnOnce(),
) -> Result<(), String> {
    if let Some(parent) = runtime_file.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建 Helper IPC 目录失败: {e}"))?;
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("绑定 Helper IPC 端口失败: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("读取 Helper IPC 端口失败: {e}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("设置 Helper IPC 非阻塞失败: {e}"))?;

    let token = generate_hex_secret(32);
    let info = HelperRuntimeInfo {
        port,
        token: token.clone(),
        version: HELPER_VERSION.to_string(),
        pid: std::process::id(),
    };
    let info_bytes = serde_json::to_vec_pretty(&info).map_err(|e| e.to_string())?;
    std::fs::write(runtime_file, &info_bytes)
        .map_err(|e| format!("写入 Helper runtime.json 失败: {e}"))?;

    #[cfg(test)]
    let gates = Arc::new(GateManager::new(Arc::new(
        crate::apollo_gate::FakeGateBackend::default(),
    )));
    #[cfg(not(test))]
    let gates = Arc::new(GateManager::native());
    let monitor = Arc::new(ApolloFlowMonitor::new());
    let paths = load_helper_paths(paths_file);
    if paths.role == "host" {
        let policy = if paths.network_mode == "direct" {
            Apollo126Policy::DirectOnly
        } else {
            Apollo126Policy::AllowFallback
        };
        if let Err(e) = gates.set_host_gate("helper-boot", policy, 1, 0, lease_clock()) {
            eprintln!("Helper startup gate reconciliation failed: {e}");
        }
    }
    let watchdog_gates = gates.clone();
    let watchdog_stop = stop_flag.clone();
    let watchdog = std::thread::spawn(move || {
        while !watchdog_stop.load(Ordering::Relaxed) {
            watchdog_gates.tick_leases(lease_clock());
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    let mut workers = Vec::new();
    on_ready();

    while !stop_flag.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let tok = token.clone();
                let pf = paths_file.to_path_buf();
                let gm = gates.clone();
                let fm = monitor.clone();
                workers.push(std::thread::spawn(move || {
                    handle_ipc_connection(stream, tok, pf, gm, fm)
                }));
                workers.retain(|w| !w.is_finished());
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
    let _ = watchdog.join();
    let _ = std::fs::remove_file(runtime_file);
    gates.shutdown_cleanup()
}

// ============================================================
// Windows Service Control Manager (SCM) glue (advapi32.dll)
// ============================================================

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
const NO_ERROR: u32 = 0;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

type ServiceStatusHandle = isize;

#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: *mut u16,
    lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        lp_service_name: *const u16,
        lp_handler_proc: unsafe extern "system" fn(
            u32,
            u32,
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
        ) -> u32,
        lp_context: *mut core::ffi::c_void,
    ) -> ServiceStatusHandle;
    fn SetServiceStatus(
        h_service_status: ServiceStatusHandle,
        lp_service_status: *const ServiceStatus,
    ) -> i32;
}

static SCM_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static SCM_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn report_scm_status(state: u32, controls: u32, exit_code: u32, wait_hint: u32) {
    let handle = SCM_STATUS_HANDLE.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let status = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: controls,
        dw_win32_exit_code: exit_code,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: wait_hint,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn scm_ctrl_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut core::ffi::c_void,
    _lp_context: *mut core::ffi::c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_scm_status(SERVICE_STOP_PENDING, 0, NO_ERROR, 3000);
            SCM_STOP_REQUESTED.store(true, Ordering::SeqCst);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn scm_service_main(_argc: u32, _argv: *mut *mut u16) {
    let svc_name_w: Vec<u16> = HELPER_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = RegisterServiceCtrlHandlerExW(
        svc_name_w.as_ptr(),
        scm_ctrl_handler,
        std::ptr::null_mut(),
    );
    if handle == 0 {
        return;
    }
    SCM_STATUS_HANDLE.store(handle, Ordering::SeqCst);
    SCM_STOP_REQUESTED.store(false, Ordering::SeqCst);
    report_scm_status(SERVICE_START_PENDING, 0, NO_ERROR, 5000);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bridge = Arc::clone(&stop_flag);
    std::thread::spawn(move || {
        while !stop_bridge.load(Ordering::Relaxed) {
            if SCM_STOP_REQUESTED.load(Ordering::SeqCst) {
                stop_bridge.store(true, Ordering::SeqCst);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let res = run_ipc_server(
        Path::new(HELPER_RUNTIME_FILE),
        Path::new(HELPER_PATHS_FILE),
        Arc::clone(&stop_flag),
        || {
            report_scm_status(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                NO_ERROR,
                0,
            );
        },
    );
    stop_flag.store(true, Ordering::SeqCst);
    let exit_code = match res {
        Ok(()) => NO_ERROR,
        Err(ref e) => {
            let _ = std::fs::write(r"C:\ProgramData\StreamLink\helper_boot.log", e.as_bytes());
            1
        }
    };
    report_scm_status(SERVICE_STOPPED, 0, exit_code, 0);
}

pub fn run_windows_service() -> Result<(), String> {
    let mut svc_name_w: Vec<u16> = HELPER_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let table = [
        ServiceTableEntryW {
            lp_service_name: svc_name_w.as_mut_ptr(),
            lp_service_proc: Some(scm_service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null_mut(),
            lp_service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err("StartServiceCtrlDispatcherW 失败（必须由 Windows 服务管理器启动）".to_string());
    }
    Ok(())
}

// ============================================================
// Client API (used by non-elevated StreamLink GUI)
// ============================================================

pub fn call_helper_at(
    runtime_file: &Path,
    action: HelperAction,
    read_timeout: Duration,
) -> Result<HelperResponse, String> {
    let raw = std::fs::read_to_string(runtime_file)
        .map_err(|e| format!("读取 Helper 运行信息失败: {e}"))?;
    let info: HelperRuntimeInfo =
        serde_json::from_str(&raw).map_err(|e| format!("解析 Helper 运行信息失败: {e}"))?;
    let addr: SocketAddr = format!("127.0.0.1:{}", info.port)
        .parse()
        .map_err(|e| format!("Helper 地址无效: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1200))
        .map_err(|e| format!("连接本地免弹窗助手失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);

    let req = HelperRequest {
        token: info.token,
        action,
    };
    let req_bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    write_ipc_frame(&mut stream, &req_bytes)?;
    let resp_bytes = read_ipc_frame(&mut stream)?;
    serde_json::from_slice::<HelperResponse>(&resp_bytes)
        .map_err(|e| format!("解析 Helper 响应失败: {e}"))
}

pub fn call_helper(action: HelperAction, read_timeout: Duration) -> Result<HelperResponse, String> {
    call_helper_at(Path::new(HELPER_RUNTIME_FILE), action, read_timeout)
}

pub fn probe_helper_status() -> Option<(String, HelperPaths)> {
    let resp = call_helper(HelperAction::Ping, Duration::from_millis(1200)).ok()?;
    if !resp.ok {
        return None;
    }
    let paths = serde_json::from_value::<HelperPaths>(resp.data?).ok()?;
    Some((resp.version, paths))
}

pub fn is_helper_ready_for(cfg: &AppConfig) -> bool {
    let Some((ver, paths)) = probe_helper_status() else {
        return false;
    };
    ver == HELPER_VERSION && paths.matches_config(cfg)
}

/// Strictly ASCII PowerShell 5.1 snippet that installs/upgrades and starts the StreamLinkHelper Windows service.
pub fn build_install_helper_ps_block(
    src_exe: &Path,
    staged_paths_json: &Path,
    owner_sid: Option<&str>,
) -> String {
    let src_esc = ps_escape_path(src_exe);
    let paths_stage_esc = ps_escape_path(staged_paths_json);
    let ipc_owner_sid = match owner_sid {
        Some(sid) if validate_user_sid(sid) && sid != "S-1-5-32-545" => sid,
        _ => "S-1-5-32-544",
    };
    format!(
        "# StreamLink Local Helper Service (zero-UAC background helper)\n\
$helperDir = 'C:\\ProgramData\\StreamLink'\n\
$helperIpc = 'C:\\ProgramData\\StreamLink\\ipc'\n\
$helperExe = 'C:\\ProgramData\\StreamLink\\StreamLinkHelper.exe'\n\
$helperPaths = 'C:\\ProgramData\\StreamLink\\helper_paths.json'\n\
$helperRuntime = 'C:\\ProgramData\\StreamLink\\ipc\\runtime.json'\n\
$helperBootLog = 'C:\\ProgramData\\StreamLink\\helper_boot.log'\n\
function Set-SlDirAcl([string]$Path, [hashtable]$Rules) {{\n\
    $acl = [System.IO.Directory]::GetAccessControl($Path)\n\
    $acl.SetAccessRuleProtection($true, $false)\n\
    $sidType = [System.Security.Principal.SecurityIdentifier]\n\
    foreach ($r in @($acl.GetAccessRules($true, $false, $sidType))) {{ $acl.PurgeAccessRules($r.IdentityReference) }}\n\
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'\n\
    $prop = [System.Security.AccessControl.PropagationFlags]::None\n\
    $allow = [System.Security.AccessControl.AccessControlType]::Allow\n\
    foreach ($sidStr in $Rules.Keys) {{\n\
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidStr)\n\
        $rights = [System.Security.AccessControl.FileSystemRights]$Rules[$sidStr]\n\
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rights, $inh, $prop, $allow)\n\
        $acl.AddAccessRule($rule)\n\
    }}\n\
    [System.IO.Directory]::SetAccessControl($Path, $acl)\n\
}}\n\
if (Get-Service 'StreamLinkHelper' -EA 0) {{\n\
    Stop-Service -Name 'StreamLinkHelper' -Force -EA 0\n\
    for ($w = 0; $w -lt 25; $w++) {{ $s = Get-Service 'StreamLinkHelper' -EA 0; if (-not $s -or $s.Status -eq 'Stopped') {{ break }}; Start-Sleep -Milliseconds 150 }}\n\
}}\n\
Get-Process -Name 'StreamLinkHelper' -EA 0 | Stop-Process -Force -EA 0\n\
Start-Sleep -Milliseconds 200\n\
New-Item -ItemType Directory -Force -Path $helperDir | Out-Null\n\
New-Item -ItemType Directory -Force -Path $helperIpc | Out-Null\n\
Set-SlDirAcl $helperDir @{{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; 'S-1-5-32-545' = 'ReadAndExecute' }}\n\
$ipcRules = @{{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl' }}\n\
if (-not $ipcRules.ContainsKey('{ipc_owner_sid}')) {{ $ipcRules['{ipc_owner_sid}'] = 'ReadAndExecute' }}\n\
Set-SlDirAcl $helperIpc $ipcRules\n\
$srcExe = '{src_esc}'\n\
if ((Test-Path $srcExe) -and ($srcExe.ToLowerInvariant() -ne $helperExe.ToLowerInvariant())) {{\n\
    Copy-Item -LiteralPath $srcExe -Destination $helperExe -Force -ErrorAction Stop\n\
}}\n\
Copy-Item -LiteralPath '{paths_stage_esc}' -Destination $helperPaths -Force -ErrorAction Stop\n\
if ((Get-Variable -Name 'apolloBin' -ErrorAction SilentlyContinue) -and $apolloBin -and (Test-Path -LiteralPath $apolloBin)) {{\n\
    $slPaths = Get-Content -LiteralPath $helperPaths -Raw -Encoding UTF8 | ConvertFrom-Json\n\
    $slPaths.apollo_exe = $apolloBin\n\
    [IO.File]::WriteAllText($helperPaths, ($slPaths | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))\n\
}}\n\
foreach ($f in @($helperExe, $helperPaths)) {{\n\
    if (Test-Path -LiteralPath $f) {{\n\
        $facl = [System.IO.File]::GetAccessControl($f)\n\
        $facl.SetAccessRuleProtection($false, $false)\n\
        $sidType = [System.Security.Principal.SecurityIdentifier]\n\
        foreach ($r in @($facl.GetAccessRules($true, $false, $sidType))) {{ $facl.PurgeAccessRules($r.IdentityReference) }}\n\
        [System.IO.File]::SetAccessControl($f, $facl)\n\
    }}\n\
}}\n\
Remove-Item -LiteralPath $helperRuntime -Force -EA 0\n\
Remove-Item -LiteralPath $helperBootLog -Force -EA 0\n\
$global:LASTEXITCODE = 0\n\
if (Get-Service 'StreamLinkHelper' -EA 0) {{\n\
    & sc.exe delete StreamLinkHelper 2>&1 | Out-Null\n\
    $global:LASTEXITCODE = 0\n\
    for ($w = 0; $w -lt 25; $w++) {{ if (-not (Get-Service 'StreamLinkHelper' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 150 }}\n\
}}\n\
$svcBin = '\"C:\\ProgramData\\StreamLink\\StreamLinkHelper.exe\" --helper-service'\n\
New-Service -Name 'StreamLinkHelper' -BinaryPathName $svcBin -DisplayName 'StreamLink Local Helper' -StartupType Automatic -Description 'StreamLink zero-UAC local tunnel and display helper' -ErrorAction Stop | Out-Null\n\
& sc.exe failure StreamLinkHelper reset= 86400 actions= restart/5000/restart/5000/restart/10000 2>&1 | Out-Null\n\
$global:LASTEXITCODE = 0\n\
try {{\n\
    Start-Service -Name 'StreamLinkHelper' -ErrorAction Stop\n\
}} catch {{\n\
    $inner = if ($_.Exception.InnerException) {{ $_.Exception.InnerException.Message }} else {{ '' }}\n\
    $bootLog = if (Test-Path -LiteralPath $helperBootLog) {{ Get-Content -LiteralPath $helperBootLog -Raw -EA 0 }} else {{ '' }}\n\
    $qc = (& sc.exe qc StreamLinkHelper 2>&1) -join ' | '\n\
    $ev = (Get-WinEvent -FilterHashtable @{{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-2) }} -MaxEvents 4 -EA 0 | ForEach-Object {{ $_.Message }}) -join ' | '\n\
    throw \"Start-Service failed: $($_.Exception.Message) | Inner=[$inner] | BootLog=[$bootLog] | QC=[$qc] | SCM=[$ev]\"\n\
}}\n\
for ($w = 0; $w -lt 40; $w++) {{ if (Test-Path $helperRuntime) {{ break }}; Start-Sleep -Milliseconds 150 }}\n\
$global:LASTEXITCODE = 0\n"
    )
}

pub fn stage_helper_paths_json(stage_dir: &Path, cfg: &AppConfig) -> Result<PathBuf, String> {
    std::fs::create_dir_all(stage_dir).map_err(|e| e.to_string())?;
    let paths = HelperPaths::from_config(cfg);
    let out = stage_dir.join("helper_paths.json");
    let raw = serde_json::to_string_pretty(&paths).map_err(|e| e.to_string())?;
    std::fs::write(&out, raw.as_bytes())
        .map_err(|e| format!("写入暂存 helper_paths.json 失败: {e}"))?;
    Ok(out)
}

pub fn install_or_upgrade_helper_elevated(cfg: &AppConfig, exe_path: &Path) -> Result<(), String> {
    let stage_dir = streamlink_data_dir().join("staging");
    let staged_paths = stage_helper_paths_json(&stage_dir, cfg)?;
    let owner_sid = Some(get_current_user_sid().ok_or("Cannot resolve Helper IPC owner SID")?);
    let block = build_install_helper_ps_block(exe_path, &staged_paths, owner_sid.as_deref());
    let ps1_path = stage_dir.join("install_helper.ps1");
    let marker = stage_dir.join("install_helper.done");
    let script = format!(
        "$ErrorActionPreference = 'Continue'\n{block}\nWrite-Host 'STREAMLINK_HELPER_INSTALL_OK'\n"
    );
    std::fs::write(&ps1_path, script.as_bytes())
        .map_err(|e| format!("写入助手安装脚本失败: {e}"))?;
    run_elevated_powershell_and_wait(&ps1_path, &marker, "HELPER_OK")
}

/// Set or remove per-user auto-start via HKCU Run key (zero UAC, ~15ms).
pub fn set_user_autostart_registry(enabled: bool, exe_path: &Path) -> Result<(), String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    if enabled {
        let cmd_val = format!("\"{}\" --tray", exe_path.display());
        let out = Command::new("reg")
            .args(["add", key, "/v", "StreamLink", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("设置开机自启注册表失败: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("写入开机自启失败: {stderr}"));
        }
    } else {
        let _ = Command::new("reg")
            .args(["delete", key, "/v", "StreamLink", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link_code::{generate_psk, generate_wg_keypair};

    #[test]
    fn test_helper_validation_guards() {
        let (privk, pubk) = generate_wg_keypair();
        let psk = generate_psk();
        let valid = ReapplyTunnelsPayload {
            display_name: "MY-PC".to_string(),
            wg_privkey: privk.clone(),
            peer_wg_pubkey: pubk.clone(),
            wg_psk: psk.clone(),
            wg_port: 51820,
            et_network_name: "sl-12345678".to_string(),
            et_network_secret: "abcdef123456".to_string(),
            custom_et_peers: vec!["tcp://easytier.weiai.org.cn:11010".to_string()],
        };
        assert!(validate_reapply_payload(&valid).is_ok());

        let mut bad_key = valid.clone();
        bad_key.wg_privkey = "not-a-32-byte-key".to_string();
        assert!(validate_reapply_payload(&bad_key).is_err());

        let mut bad_name = valid.clone();
        bad_name.et_network_name = "sl-ok\nmalicious=1".to_string();
        assert!(validate_reapply_payload(&bad_name).is_err());

        let mut bad_peer = valid.clone();
        bad_peer.custom_et_peers = vec!["http://evil.invalid".to_string()];
        assert!(validate_reapply_payload(&bad_peer).is_err());

        assert!(validate_wg_interface("wg_v6").is_ok());
        assert!(validate_wg_interface("wg; calc.exe").is_err());
        assert!(validate_user_sid("S-1-5-21-123456789-123456789-123456789-1001"));
        assert!(!validate_user_sid("S-1-5-21;whoami"));
    }

    #[test]
    fn test_update_apollo_ini_content() {
        let initial = "fps = 120\ndd_configuration_option = ensure_primary\nheadless_mode = disabled\n";
        let only = update_apollo_ini_content(initial, "only_virtual").unwrap();
        assert!(only.contains("dd_configuration_option = ensure_only_display"));
        assert!(only.contains("headless_mode = enabled"));
        assert!(only.contains("fps = 120"));

        let added = update_apollo_ini_content("", "keep_physical").unwrap();
        assert!(added.contains("dd_configuration_option = ensure_primary"));
        assert!(added.contains("headless_mode = disabled"));
        assert!(update_apollo_ini_content("", "invalid_mode").is_err());
    }

    #[test]
    fn test_helper_ipc_server_auth_and_ping_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("sl_helper_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let runtime_file = tmp.join("runtime.json");
        let paths_file = tmp.join("helper_paths.json");

        let sample_paths = HelperPaths {
            wg_conf_path: r"C:\Tools\WireGuard\wg_v6.conf".to_string(),
            wg_interface: "wg_v6".to_string(),
            et_dir: r"C:\Users\Demo\Tools\EasyTier".to_string(),
            apollo_conf_path: r"C:\Program Files\Apollo\config\sunshine.conf".to_string(),
            role: "host".into(),
            ..HelperPaths::default()
        };
        std::fs::write(&paths_file, serde_json::to_vec(&sample_paths).unwrap()).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let rf_srv = runtime_file.clone();
        let pf_srv = paths_file.clone();
        let stop_srv = Arc::clone(&stop);
        let ready_srv = Arc::clone(&ready);
        let handle = std::thread::spawn(move || {
            run_ipc_server(&rf_srv, &pf_srv, stop_srv, move || {
                ready_srv.store(true, Ordering::SeqCst);
            })
        });

        assert!(wait_until(
            Duration::from_secs(3),
            Duration::from_millis(20),
            || ready.load(Ordering::SeqCst) && runtime_file.exists()
        ));

        // 1. Valid Ping roundtrip
        let ping_resp = call_helper_at(&runtime_file, HelperAction::Ping, Duration::from_secs(2))
            .expect("ping helper");
        assert!(ping_resp.ok);
        assert_eq!(ping_resp.version, HELPER_VERSION);
        let returned_paths: HelperPaths =
            serde_json::from_value(ping_resp.data.unwrap()).unwrap();
        assert_eq!(returned_paths.et_dir, sample_paths.et_dir);

        // 2. Bad token must be rejected
        let info: HelperRuntimeInfo =
            serde_json::from_str(&std::fs::read_to_string(&runtime_file).unwrap()).unwrap();
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", info.port)).unwrap();
        let bad_req = HelperRequest {
            token: "0".repeat(64),
            action: HelperAction::Ping,
        };
        write_ipc_frame(&mut s, &serde_json::to_vec(&bad_req).unwrap()).unwrap();
        let bad_resp: HelperResponse = serde_json::from_slice(&read_ipc_frame(&mut s).unwrap()).unwrap();
        assert!(!bad_resp.ok);
        assert_eq!(bad_resp.message, "unauthorized");

        let call = |action| call_helper_at(&runtime_file, action, Duration::from_secs(3)).unwrap();
        assert!(!call(HelperAction::ClearMoonlightLaunchGuard { launch_id: 1 }).ok);
        let set = |epoch| {
            call(HelperAction::SetApollo126Gate {
                owner_id: "controller".into(),
                policy: Apollo126Policy::Prefer127,
                epoch,
                lease_ms: 15000,
            })
        };
        assert!(set(2).ok);
        assert!(!set(1).ok);
        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..6).map(|_| scope.spawn(|| set(3).ok)).collect();
            assert_eq!(
                calls
                    .into_iter()
                    .map(|c| c.join().unwrap())
                    .filter(|v| *v)
                    .count(),
                1
            );
        });
        let status = call(HelperAction::GetApollo126Gate).data.unwrap();
        assert_eq!(status["epoch"], 3);
        assert_eq!(status["verified"], true);
        assert_eq!(status["effective"], "blocked_new_126");

        // 3. Invalid mode rejected cleanly
        let bad_mode = call_helper_at(
            &runtime_file,
            HelperAction::SetApolloDisplayMode {
                mode: "evil".to_string(),
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(!bad_mode.ok);

        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap().unwrap();
        assert!(!runtime_file.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_gate_dispatch_rejects_failed_readback() {
        let backend = Arc::new(crate::apollo_gate::FakeGateBackend::default());
        *backend.mismatch.lock().unwrap() = true;
        let gates = GateManager::new(backend);
        let monitor = ApolloFlowMonitor::new();
        let paths = HelperPaths {
            role: "host".into(),
            ..Default::default()
        };
        let response = dispatch_helper_action(
            &paths,
            &gates,
            &monitor,
            HelperAction::SetApollo126Gate {
                owner_id: "test".into(),
                policy: Apollo126Policy::Prefer127,
                epoch: 1,
                lease_ms: 15000,
            },
        );
        assert!(!response.ok);
        let status = response.data.unwrap();
        assert_eq!(status["verified"], false);
        assert_eq!(status["effective"], "degraded");
        assert_eq!(status["epoch"], 1);
        assert!(!gates.get_host_gate(lease_clock()).verified);
    }

    #[test]
    fn test_install_helper_ps_block_ascii_and_acl() {
        let block = build_install_helper_ps_block(
            Path::new(r"C:\Users\O'Brien\Downloads\StreamLink.exe"),
            Path::new(r"C:\Temp\helper_paths.json"),
            Some("S-1-5-21-100-200-300-1001"),
        );
        assert!(block.is_ascii());
        assert!(block.contains("O''Brien"));
        assert!(block.contains("'S-1-5-18' = 'FullControl'"));
        assert!(block.contains("'S-1-5-32-544' = 'FullControl'"));
        assert!(block.contains("S-1-5-21-100-200-300-1001"));
        let restricted = build_install_helper_ps_block(Path::new("x"), Path::new("y"), None);
        assert!(!restricted.contains("$ipcRules['S-1-5-32-545']"));
        assert!(block.contains("New-Service -Name 'StreamLinkHelper'"));
    }
}
