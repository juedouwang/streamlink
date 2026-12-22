use crate::link_code::{generate_wg_keypair, is_global_ip};
use crate::models::{AppConfig, EnvProbeReport, InstalledApps, DEFAULT_PUBLIC_ET_PEERS};
use crate::win32_media::is_admin;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn get_outbound_global_ipv6(probe_target: &str) -> Option<String> {
    let target = if probe_target.trim().is_empty() {
        "2400:3200::1"
    } else {
        probe_target.trim()
    };
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect((target, 51820)).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_ipv6() && is_global_ip(ip) {
        Some(ip.to_string())
    } else {
        None
    }
}

pub fn get_outbound_local_ipv4(probe_target: &str) -> Option<String> {
    let target = if probe_target.trim().is_empty() {
        "223.5.5.5"
    } else {
        probe_target.trim()
    };
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((target, 11010)).ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

pub fn tcp_reachable(host: &str, port: u16, timeout_ms: u64) -> bool {
    let Ok(ip) = host.trim().parse::<IpAddr>() else {
        return false;
    };
    let addr = SocketAddr::new(ip, port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

pub fn ping_rtt_ms(ip: &str, count: u32, timeout_ms: u32) -> Option<u32> {
    let out = Command::new("ping")
        .args(["-n", &count.to_string(), "-w", &timeout_ms.to_string(), ip])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // Look for last summary ms or first reply ms (works on Chinese/English Windows)
    let mut last_ms: Option<u32> = None;
    for line in text.lines() {
        let lower = line.to_lowercase();
        if let Some(idx) = lower.rfind("ms") {
            let prefix = &line[..idx];
            let digits: String = prefix
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(v) = digits.parse::<u32>() {
                last_ms = Some(v);
            }
        }
    }
    Some(last_ms.unwrap_or(1))
}

pub fn get_runtime_wg_endpoint(wg_exe: &str, iface: &str, peer_pubkey: &str) -> Option<String> {
    let exe = if Path::new(wg_exe).exists() {
        wg_exe
    } else {
        r"C:\Program Files\WireGuard\wg.exe"
    };
    if !Path::new(exe).exists() {
        return None;
    }
    let out = Command::new(exe)
        .args(["show", iface, "endpoints"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(pk) = parts.next() else {
            continue;
        };
        let Some(ep) = parts.next() else {
            continue;
        };
        if (peer_pubkey.is_empty() || pk == peer_pubkey) && ep != "(none)" {
            return Some(ep.to_string());
        }
    }
    None
}

pub fn read_conf_wg_endpoint(conf_path: &str) -> Option<String> {
    let raw = std::fs::read_to_string(conf_path).ok()?;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("Endpoint") {
            if let Some((_, rhs)) = t.split_once('=') {
                let v = rhs.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub fn service_is_running(name: &str) -> bool {
    let out = Command::new("sc")
        .args(["query", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(res) = out else {
        return false;
    };
    if !res.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&res.stdout);
    text.contains("RUNNING")
}

pub fn find_easytier_cli() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Tools\EasyTier\easytier-cli.exe")];
    if let Ok(up) = std::env::var("USERPROFILE") {
        candidates.push(PathBuf::from(up).join(r"Tools\EasyTier\easytier-cli.exe"));
    }
    candidates.into_iter().find(|p| p.exists())
}

pub fn find_moonlight_exe() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(r"C:\Program Files\Moonlight Game Streaming\Moonlight.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Moonlight Game Streaming\Moonlight.exe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

pub fn find_apollo_exe() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(r"C:\Program Files\Apollo\sunshine.exe"),
        PathBuf::from(r"C:\Program Files\Apollo\apollo.exe"),
        PathBuf::from(r"C:\Program Files\Sunshine\sunshine.exe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

pub fn read_easytier_peers_summary() -> Vec<String> {
    let Some(cli) = find_easytier_cli() else {
        return Vec::new();
    };
    let Ok(out) = Command::new(cli)
        .arg("peer")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with('|') && !s.contains("---"))
        .take(6)
        .collect()
}

pub fn clash_verge_profiles_dir() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok()?;
    let p = PathBuf::from(appdata).join(r"io.github.clash-verge-rev.clash-verge-rev\profiles");
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

pub fn has_clash_conflict() -> bool {
    let Some(dir) = clash_verge_profiles_dir() else {
        return false;
    };
    let merge = std::fs::read_to_string(dir.join("Merge.yaml")).unwrap_or_default();
    let script = std::fs::read_to_string(dir.join("Script.js")).unwrap_or_default();
    let merge_ok = merge.contains("198.18.0.0/16") && merge.contains("route-address");
    let script_ok = script.contains("10.126.127.0/24") && script.contains("10.126.126.0/24");
    !(merge_ok && script_ok)
}

pub fn fetch_direct_public_ip(is_v6: bool) -> String {
    let urls: &[&str] = if is_v6 {
        &["https://6.ipw.cn", "http://v6.ident.me"]
    } else {
        &["http://ip.3322.net", "http://4.ipw.cn"]
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return String::new();
    };
    rt.block_on(async {
        let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(2500))
            .build()
        else {
            return String::new();
        };
        for u in urls {
            if let Ok(resp) = client.get(*u).send().await {
                if let Ok(txt) = resp.text().await {
                    let candidate = txt.trim();
                    if let Ok(addr) = candidate.parse::<IpAddr>() {
                        if (addr.is_ipv6() == is_v6) && is_global_ip(addr) {
                            return addr.to_string();
                        }
                    }
                }
            }
        }
        String::new()
    })
}

pub fn derive_pubkey_from_priv_b64(priv_b64: &str) -> Option<String> {
    let bytes = STANDARD.decode(priv_b64.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    let sec = StaticSecret::from(arr);
    let pk = PublicKey::from(&sec);
    Some(STANDARD.encode(pk.as_bytes()))
}

fn find_existing_streamsync_json() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Tools\StreamSync\config.json")];
    if let Ok(up) = std::env::var("USERPROFILE") {
        candidates.push(PathBuf::from(&up).join(r"Tools\StreamSync\config.json"));
    }
    candidates.into_iter().find(|p| p.exists())
}

fn find_existing_easytier_toml() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Tools\EasyTier\config.toml")];
    if let Ok(up) = std::env::var("USERPROFILE") {
        candidates.push(PathBuf::from(&up).join(r"Tools\EasyTier\config.toml"));
    }
    candidates.into_iter().find(|p| p.exists())
}

fn extract_toml_field(raw: &str, key: &str) -> String {
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(rhs) = rest.strip_prefix('=') {
                return rhs.trim().trim_matches('"').trim_matches('\'').to_string();
            }
        }
    }
    String::new()
}

fn extract_ini_field(raw: &str, key: &str) -> String {
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with(key) && t[key.len()..].trim_start().starts_with('=') {
            if let Some((_, rhs)) = t.split_once('=') {
                return rhs.trim().to_string();
            }
        }
    }
    String::new()
}

/// Read-only detection of a pre-existing installation on this PC so already-configured hosts/clients
/// can adopt telemetry and controls cleanly without touching running services.
pub fn detect_existing_config_readonly() -> Option<(String, AppConfig)> {
    let ss_path = find_existing_streamsync_json();
    let wg_path = PathBuf::from(r"C:\Tools\WireGuard\wg_v6.conf");
    let et_path = find_existing_easytier_toml();

    if ss_path.is_none() && !wg_path.exists() {
        return None;
    }

    let mut cfg = AppConfig::default();
    if let Some(ref p) = ss_path {
        if let Ok(raw) = std::fs::read_to_string(p) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                cfg.mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("unconfigured").to_string();
                if cfg.mode == "host" || cfg.mode == "client" {
                    cfg.sync_port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(51821) as u16;
                    cfg.sync_token = v.get("auth_token").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cfg.wg_interface = v.get("wg_interface").and_then(|x| x.as_str()).unwrap_or("wg_v6").to_string();
                    cfg.wg_conf_path = v.get("wg_conf_path").and_then(|x| x.as_str()).unwrap_or(r"C:\Tools\WireGuard\wg_v6.conf").to_string();
                    cfg.peer_wg_pubkey = v.get("peer_wg_pubkey").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cfg.wg_port = v.get("wg_port").and_then(|x| x.as_u64()).unwrap_or(51820) as u16;
                    cfg.mic_enabled = v.get("mic_enabled").and_then(|x| x.as_bool()).unwrap_or(true);
                    cfg.mic_port = v.get("mic_port").and_then(|x| x.as_u64()).unwrap_or(51822) as u16;
                    cfg.host_ipv4_fallback = v.get("host_ipv4_fallback").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cfg.host_ipv6_probe = v.get("host_ipv6_probe").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if let Some(arr) = v.get("host_targets").and_then(|x| x.as_array()) {
                        let list: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
                        if !list.is_empty() {
                            cfg.host_targets = list;
                        }
                    }
                }
            }
        }
    }

    if wg_path.exists() {
        if let Ok(raw) = std::fs::read_to_string(&wg_path) {
            let privk = extract_ini_field(&raw, "PrivateKey");
            if !privk.is_empty() {
                cfg.wg_privkey = privk.clone();
                if let Some(pk) = derive_pubkey_from_priv_b64(&privk) {
                    cfg.wg_pubkey = pk;
                }
            }
            if cfg.peer_wg_pubkey.is_empty() {
                cfg.peer_wg_pubkey = extract_ini_field(&raw, "PublicKey");
            }
            cfg.wg_psk = extract_ini_field(&raw, "PresharedKey");
            let addr = extract_ini_field(&raw, "Address");
            if cfg.mode == "unconfigured" {
                cfg.mode = if addr.contains("10.126.127.1") {
                    "host".to_string()
                } else {
                    "client".to_string()
                };
            }
        }
    }

    if let Some(ref ep) = et_path {
        cfg.et_dir = ep.parent().unwrap_or(Path::new(r"C:\Tools\EasyTier")).to_string_lossy().to_string();
        if let Ok(raw) = std::fs::read_to_string(ep) {
            let net = extract_toml_field(&raw, "network_name");
            let sec = extract_toml_field(&raw, "network_secret");
            if !net.is_empty() {
                cfg.et_network_name = net;
            }
            if !sec.is_empty() {
                cfg.et_network_secret = sec;
            }
            if raw.contains("public.easytier") {
                cfg.custom_et_peers = DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect();
            }
        }
    }

    if cfg.mode == "unconfigured" {
        return None;
    }
    if cfg.mode == "host" && cfg.host_ipv4_fallback.is_empty() {
        // Defer live public IP detection to probe step
        let _ = generate_wg_keypair;
    }
    let role = cfg.mode.clone();
    Some((role, cfg))
}

pub fn probe_environment(cfg: &AppConfig) -> EnvProbeReport {
    let local_v6 = get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
    let local_v4 = get_outbound_local_ipv4("223.5.5.5").unwrap_or_default();

    let h_v4 = std::thread::spawn(|| fetch_direct_public_ip(false));
    let h_v6 = std::thread::spawn(|| fetch_direct_public_ip(true));
    let pub_v4 = h_v4.join().unwrap_or_default();
    let mut pub_v6 = h_v6.join().unwrap_or_default();
    if pub_v6.is_empty() && !local_v6.is_empty() {
        pub_v6 = local_v6.clone();
    }

    let has_public_ipv4 = !pub_v4.is_empty() && pub_v4 == local_v4;
    let has_v6 = !pub_v6.is_empty() || !local_v6.is_empty();

    let (_, wave_ins) = crate::win32_media::list_wave_devices();
    let (wave_outs, _) = crate::win32_media::list_wave_devices();
    let has_vbcable = wave_outs
        .iter()
        .chain(wave_ins.iter())
        .any(|(_, n)| n.to_lowercase().contains("cable"));

    let apollo_installed = find_apollo_exe().is_some();
    let moonlight_installed = find_moonlight_exe().is_some();
    let wg_installed = Path::new(r"C:\Program Files\WireGuard\wg.exe").exists();
    let et_installed = find_easytier_cli().is_some();
    let clash_installed = clash_verge_profiles_dir().is_some();

    let apollo_running = service_is_running("ApolloService") || service_is_running("SunshineService");
    let wg_running = service_is_running(&format!("WireGuardTunnel${}", cfg.wg_interface));
    let et_running = service_is_running("easytier");

    let target_127 = if cfg.mode == "host" { "10.126.127.2" } else { "10.126.127.1" };
    let target_126 = if cfg.mode == "host" { "10.126.126.2" } else { "10.126.126.1" };

    let (rtt_127, rtt_126) = if wg_running || et_running {
        let r1 = if wg_running { ping_rtt_ms(target_127, 2, 400) } else { None };
        let r2 = if et_running { ping_rtt_ms(target_126, 2, 400) } else { None };
        (r1, r2)
    } else {
        (None, None)
    };

    let wg_ep = get_runtime_wg_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey)
        .or_else(|| read_conf_wg_endpoint(&cfg.wg_conf_path))
        .unwrap_or_default();

    let existing = detect_existing_config_readonly();
    let (can_adopt, role_hint) = match existing {
        Some((r, _)) => (true, r),
        None => (false, String::new()),
    };

    EnvProbeReport {
        is_admin: is_admin(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_string()),
        local_ipv4: local_v4,
        local_ipv6: local_v6,
        public_ipv4: pub_v4,
        public_ipv6: pub_v6,
        has_public_ipv4,
        has_ipv6: has_v6,
        apps: InstalledApps {
            apollo: apollo_installed,
            moonlight: moonlight_installed,
            wireguard: wg_installed,
            easytier: et_installed,
            vbcable: has_vbcable,
            clash_verge: clash_installed,
        },
        apollo_running,
        wg_service_running: wg_running,
        et_service_running: et_running,
        rtt_127_ms: rtt_127,
        rtt_126_ms: rtt_126,
        wg_endpoint: wg_ep,
        et_peers_summary: read_easytier_peers_summary(),
        clash_conflict: has_clash_conflict(),
        can_adopt_existing: can_adopt,
        existing_role_hint: role_hint,
    }
}


