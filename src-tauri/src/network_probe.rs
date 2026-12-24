use crate::link_code::is_global_ip;
use crate::models::{
    migrate_et_peers, AppConfig, EnvProbeReport, InstalledApps, DEFAULT_ET_DIRECT_DOMAINS,
    DEFAULT_PUBLIC_ET_PEERS,
};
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

pub const IPV4_ECHO_URLS: &[&str] = &[
    "https://ip.3322.net",
    "https://myip.ipip.net/s",
    "https://ipv4.icanhazip.com",
    "https://api4.ipify.org",
    "https://v4.ident.me",
];

pub const IPV6_ECHO_URLS: &[&str] = &[
    "https://ipv6.icanhazip.com",
    "https://api6.ipify.org",
    "https://v6.ident.me",
    "https://api-ipv6.ip.sb/ip",
    "https://speed.neu6.edu.cn/getIP.php",
];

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

fn extract_line_ms_values(line: &str) -> Vec<u32> {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut vals = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("ms") {
        let idx = search_from + rel;
        search_from = idx + 2;
        if let Some(next_ch) = lower[idx + 2..].chars().next() {
            if next_ch.is_ascii_alphanumeric() {
                continue;
            }
        }
        let mut end = idx;
        while end > 0 && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
            end -= 1;
        }
        let mut start = end;
        let mut seen_dot = false;
        while start > 0 {
            let b = bytes[start - 1];
            if b.is_ascii_digit() {
                start -= 1;
            } else if b == b'.' && !seen_dot && start < end {
                seen_dot = true;
                start -= 1;
            } else {
                break;
            }
        }
        if start == end || bytes[start] == b'.' {
            continue;
        }
        let num_str = &lower[start..end];
        let mut op_pos = start;
        while op_pos > 0 && (bytes[op_pos - 1] == b' ' || bytes[op_pos - 1] == b'\t') {
            op_pos -= 1;
        }
        if op_pos == 0 || (bytes[op_pos - 1] != b'=' && bytes[op_pos - 1] != b'<') {
            continue;
        }
        if let Ok(v) = num_str.parse::<f64>() {
            if v.is_finite() && v >= 0.0 {
                vals.push(v.round() as u32);
            }
        }
    }
    vals
}

pub(crate) fn parse_ping_rtt_ms(text: &str) -> Option<u32> {
    let mut summary_avg: Option<u32> = None;
    let mut reply_vals: Vec<u32> = Vec::new();
    for line in text.lines() {
        let vals = extract_line_ms_values(line);
        if vals.len() >= 2 {
            // Summary line: "Minimum = Xms, Maximum = Yms, Average = Zms"
            // or Chinese: "最短 = Xms，最长 = Yms，平均 = Zms" (last value is Average).
            summary_avg = vals.last().copied();
        } else if let Some(&v) = vals.first() {
            reply_vals.push(v);
        }
    }
    if summary_avg.is_some() {
        return summary_avg;
    }
    if reply_vals.is_empty() {
        None
    } else {
        let sum: u64 = reply_vals.iter().map(|&v| v as u64).sum();
        Some(((sum + (reply_vals.len() as u64 / 2)) / reply_vals.len() as u64) as u32)
    }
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
    parse_ping_rtt_ms(&text)
}

pub fn get_runtime_wg_endpoint(wg_exe: &str, iface: &str, peer_pubkey: &str) -> Option<String> {
    if !is_admin() {
        if let Ok(resp) = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::GetWgEndpoint {
                peer_pubkey: peer_pubkey.to_string(),
            },
            Duration::from_millis(1200),
        ) {
            if resp.ok {
                return resp
                    .data
                    .and_then(|v| v.get("endpoint").and_then(|e| e.as_str()).map(|s| s.to_string()))
                    .filter(|s| !s.is_empty());
            }
        }
    }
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
    let script_ok = script.contains("10.126.127.0/24")
        && script.contains("10.126.126.0/24")
        && DEFAULT_ET_DIRECT_DOMAINS.iter().all(|d| script.contains(d));
    !(merge_ok && script_ok)
}

pub fn fetch_direct_public_ip(is_v6: bool) -> String {
    let urls: &[&str] = if is_v6 {
        IPV6_ECHO_URLS
    } else {
        IPV4_ECHO_URLS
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
                if !resp.status().is_success() {
                    continue;
                }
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

fn unquote_toml_value(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    s.trim_matches('\'').to_string()
}

fn extract_toml_field(raw: &str, key: &str) -> String {
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(rhs) = rest.strip_prefix('=') {
                return unquote_toml_value(rhs);
            }
        }
    }
    String::new()
}

fn extract_easytier_peer_uris(raw: &str) -> Vec<String> {
    let mut peers = Vec::new();
    let mut in_peer_section = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            in_peer_section = t == "[[peer]]";
            continue;
        }
        if in_peer_section {
            if let Some(rest) = t.strip_prefix("uri") {
                let rest = rest.trim_start();
                if let Some(rhs) = rest.strip_prefix('=') {
                    let uri = unquote_toml_value(rhs);
                    if !uri.is_empty() {
                        peers.push(uri);
                    }
                }
            }
        }
    }
    migrate_et_peers(peers)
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
            let migrated_peers = extract_easytier_peer_uris(&raw);
            if !migrated_peers.is_empty() {
                cfg.custom_et_peers = migrated_peers;
            } else {
                cfg.custom_et_peers = DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect();
            }
        }
    }

    if cfg.mode == "unconfigured" {
        return None;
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

    let (wave_outs, wave_ins) = crate::win32_media::list_wave_devices();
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

    // Empty means no live evidence. Persisted configuration is not a runtime endpoint.
    let wg_ep = if wg_running {
        get_runtime_wg_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey)
            .unwrap_or_default()
    } else {
        String::new()
    };

    let existing = detect_existing_config_readonly();
    let (can_adopt, role_hint) = match existing {
        Some((r, _)) => (true, r),
        None => (false, String::new()),
    };

    let (helper_ready, helper_version, helper_compatible) =
        match crate::helper_service::probe_helper_status() {
            Some((ver, paths)) => {
                let compatible =
                    ver == crate::helper_service::HELPER_VERSION && paths.matches_config(cfg);
                (true, ver, compatible)
            }
            None => (false, String::new(), false),
        };

    EnvProbeReport {
        is_admin: is_admin(),
        helper_ready,
        helper_compatible,
        helper_needs_upgrade: !helper_compatible
            && (helper_ready || matches!(cfg.mode.as_str(), "host" | "client")),
        helper_version,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serverinfo_direct_http_and_limit() {
        use std::io::{Read, Write};
        for size in [0, 65536] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0; 1];
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                assert!(request.starts_with(b"GET /serverinfo HTTP/1.0\r\n"));
                let _ = write!(
                    socket,
                    "HTTP/1.0 200 OK\r\n\r\n<root><uniqueid>test</uniqueid>{}</root>",
                    " ".repeat(size)
                );
            });
            let result = probe_apollo_serverinfo("127.0.0.1", port, 1200);
            worker.join().unwrap();
            if size == 0 {
                assert_eq!(result.unwrap().uniqueid, "test");
            } else {
                assert!(result.unwrap_err().contains("64 KiB"));
            }
        }
    }

    #[test]
    fn test_parse_ping_rtt_ms_english_and_chinese() {
        let en_multi = "\
Pinging 10.126.127.1 with 32 bytes of data:
Reply from 10.126.127.1: bytes=32 time=12ms TTL=128
Reply from 10.126.127.1: bytes=32 time=14ms TTL=128

Ping statistics for 10.126.127.1:
    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 12ms, Maximum = 14ms, Average = 13ms
";
        assert_eq!(parse_ping_rtt_ms(en_multi), Some(13));

        let en_sub_ms = "\
Pinging 10.126.127.1 with 32 bytes of data:
Reply from 10.126.127.1: bytes=32 time<1ms TTL=128
Reply from 10.126.127.1: bytes=32 time<1ms TTL=128

Ping statistics for 10.126.127.1:
    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 0ms, Maximum = 0ms, Average = 0ms
";
        assert_eq!(parse_ping_rtt_ms(en_sub_ms), Some(0));
        assert_eq!(
            parse_ping_rtt_ms("Reply from 10.126.127.1: bytes=32 time<1ms TTL=128"),
            Some(1)
        );

        let zh_multi = "\
正在 Ping 10.126.127.1 具有 32 字节的数据:
来自 10.126.127.1 的回复: 字节=32 时间=12ms TTL=128
来自 10.126.127.1 的回复: 字节=32 时间=14ms TTL=128

10.126.127.1 的 Ping 统计信息:
    数据包: 已发送 = 2，已接收 = 2，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 12ms，最长 = 14ms，平均 = 13ms
";
        assert_eq!(parse_ping_rtt_ms(zh_multi), Some(13));

        let zh_sub_ms_single = "来自 10.126.127.1 的回复: 字节=32 时间<1ms TTL=128";
        assert_eq!(parse_ping_rtt_ms(zh_sub_ms_single), Some(1));

        // Simulate GBK bytes decoded via String::from_utf8_lossy on Chinese Windows
        let gbk_lossy = "\u{FFFD}\u{FFFD} 10.126.127.1 \u{FFFD}\u{FFFD}: \u{FFFD}=32 \u{FFFD}<1ms TTL=128\n\
                         \u{FFFD} = 0ms\u{FFFD}\u{FFFD} = 0ms\u{FFFD}\u{FFFD} = 0ms\n";
        assert_eq!(parse_ping_rtt_ms(gbk_lossy), Some(0));

        // Unreachable / 100% loss must return None (even if Windows ping.exe exits 0)
        let unreachable = "\
Pinging 10.126.127.1 with 32 bytes of data:
Reply from 192.168.1.1: Destination host unreachable.
Request timed out.

Ping statistics for 10.126.127.1:
    Packets: Sent = 2, Received = 0, Lost = 2 (100% loss),
";
        assert_eq!(parse_ping_rtt_ms(unreachable), None);
        assert_eq!(
            parse_ping_rtt_ms("Pinging host12ms.local with 32 bytes of data:"),
            None
        );
        assert_eq!(
            parse_ping_rtt_ms("Reply from 10.126.127.1: bytes=32 time = 15 ms TTL=128"),
            Some(15)
        );
    }

    #[test]
    fn test_extract_easytier_peer_uris_migrates_dead_public_peers() {
        let legacy_toml = r#"
hostname = "Old \"PC\""
ipv4 = "10.126.126.1/24"

[network_identity]
network_name = "sl-legacy"
network_secret = "sec\\123"

[[peer]]
uri = "tcp://public.easytier.top:11010"

[[peer]]
uri = "tcp://public.easytier.cn:11010"

[[peer]]
uri = "tcp://my-custom.node:11010"

[flags]
dev_name = "easytier0"
"#;
        assert_eq!(extract_toml_field(legacy_toml, "network_name"), "sl-legacy");
        assert_eq!(extract_toml_field(legacy_toml, "network_secret"), r"sec\123");
        assert_eq!(extract_toml_field(legacy_toml, "hostname"), r#"Old "PC""#);

        let peers = extract_easytier_peer_uris(legacy_toml);
        assert_eq!(peers[0], "tcp://my-custom.node:11010");
        assert!(!peers.iter().any(|p| p.contains("public.easytier.")));
        for def in DEFAULT_PUBLIC_ET_PEERS {
            assert!(peers.iter().any(|p| p == def), "missing default peer {def}");
        }
    }

    #[test]
    fn test_echo_urls_exclude_dead_ipw() {
        assert!(!IPV4_ECHO_URLS.is_empty());
        assert!(!IPV6_ECHO_URLS.is_empty());
        for u in IPV4_ECHO_URLS.iter().chain(IPV6_ECHO_URLS.iter()) {
            assert!(u.starts_with("https://"), "echo url should be HTTPS: {u}");
            assert!(!u.contains("ipw.cn"), "dead ipw.cn must not be used: {u}");
        }
    }
}

// A direct socket bypasses system proxies. Both time and allocation are bounded.
pub fn probe_apollo_serverinfo(
    ip: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<crate::moonlight::ApolloServerInfo, String> {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::new(ip.parse().map_err(|_| "invalid Apollo IP")?, port);
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(1, 5000));
    let deadline = std::time::Instant::now() + timeout;
    let mut socket =
        std::net::TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    write!(
        socket,
        "GET /serverinfo HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("Apollo probe deadline exceeded".into());
        }
        socket
            .set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        let mut buf = [0; 4096];
        let n = socket.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if data.len() + n > 65536 {
            return Err("Apollo response exceeds 64 KiB".into());
        }
        data.extend_from_slice(&buf[..n]);
    }
    let response = std::str::from_utf8(&data).map_err(|e| e.to_string())?;
    let (headers, xml) = response
        .split_once("\r\n\r\n")
        .ok_or("invalid HTTP response")?;
    if !headers
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .is_some_and(|s| s == "200")
    {
        return Err("Apollo HTTP response was unsuccessful".into());
    }
    crate::moonlight::parse_apollo_serverinfo_xml(xml)
}
