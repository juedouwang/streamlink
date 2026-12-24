use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_PUBLIC_ET_PEERS: &[&str] = &[
    "tcp://easytier.weiai.org.cn:11010",
    "tcp://225284.xyz:11010",
    "tcp://sh.akkio.cc:33355",
    "tcp://hk.akkio.cc:33355",
];

pub const DEFAULT_ET_DIRECT_DOMAINS: &[&str] = &[
    "weiai.org.cn",
    "225284.xyz",
    "akkio.cc",
    "easytier.cn",
    "easytier.top",
];

pub fn is_deprecated_public_et_peer(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.contains("public.easytier.top")
        || lower.contains("public.easytier.cn")
        || lower.contains("easytier.gd.nkbpal.cn")
}

/// Remove retired/NXDOMAIN public EasyTier bootstrap peers while preserving any custom peers,
/// replacing retired public entries with the current verified `DEFAULT_PUBLIC_ET_PEERS`.
pub fn migrate_et_peers(peers: Vec<String>) -> Vec<String> {
    let mut had_deprecated = false;
    let mut kept: Vec<String> = Vec::new();
    for p in peers {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_deprecated_public_et_peer(trimmed) {
            had_deprecated = true;
            continue;
        }
        if !kept.iter().any(|x| x == trimmed) {
            kept.push(trimmed.to_string());
        }
    }
    if had_deprecated {
        for def in DEFAULT_PUBLIC_ET_PEERS {
            if !kept.iter().any(|x| x == *def) {
                kept.push((*def).to_string());
            }
        }
    }
    kept
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub mode: String, // "unconfigured" | "host" | "client"
    pub display_name: String,
    pub network_mode: String,      // "all_scenario" | "direct"
    pub host_display_mode: String, // "only_virtual" | "keep_physical"
    pub link_code: String,

    pub wg_exe: String,
    pub wg_interface: String,
    pub wg_conf_path: String,
    pub wg_privkey: String,
    pub wg_pubkey: String,
    pub peer_wg_pubkey: String,
    pub wg_psk: String,
    pub wg_port: u16,

    pub et_dir: String,
    pub et_network_name: String,
    pub et_network_secret: String,
    pub custom_et_peers: Vec<String>,

    pub sync_port: u16,
    pub sync_token: String,
    pub mic_port: u16,

    pub host_ipv4_fallback: String,
    pub host_ipv6_probe: String,
    pub host_targets: Vec<String>,
    pub signaling_url: String,

    pub clipboard_enabled: bool,
    pub mic_enabled: bool,
    pub mic_gate_mode: String,
    pub mic_output_device: String,
    pub mic_input_device: String,
    pub mic_vad_enabled: bool,
    pub apollo_log_path: String,
    pub auto_start: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let comp = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "StreamLink-PC".to_string());
        Self {
            mode: "unconfigured".to_string(),
            display_name: comp,
            network_mode: "all_scenario".to_string(),
            host_display_mode: "only_virtual".to_string(),
            link_code: String::new(),
            wg_exe: r"C:\Program Files\WireGuard\wg.exe".to_string(),
            wg_interface: "wg_v6".to_string(),
            wg_conf_path: r"C:\Tools\WireGuard\wg_v6.conf".to_string(),
            wg_privkey: String::new(),
            wg_pubkey: String::new(),
            peer_wg_pubkey: String::new(),
            wg_psk: String::new(),
            wg_port: 51820,
            et_dir: r"C:\Tools\EasyTier".to_string(),
            et_network_name: String::new(),
            et_network_secret: String::new(),
            custom_et_peers: DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect(),
            sync_port: 51821,
            sync_token: String::new(),
            mic_port: 51822,
            host_ipv4_fallback: String::new(),
            host_ipv6_probe: String::new(),
            host_targets: vec!["10.126.126.1".to_string(), "10.126.127.1".to_string()],
            signaling_url: String::new(),
            clipboard_enabled: true,
            mic_enabled: true,
            mic_gate_mode: "apollo".to_string(),
            mic_output_device: "cable input".to_string(),
            mic_input_device: String::new(),
            mic_vad_enabled: true,
            apollo_log_path: r"C:\Program Files\Apollo\config\sunshine.log".to_string(),
            auto_start: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCodePayload {
    pub v: u8,
    pub host_name: String,
    pub network_mode: String,
    pub host_ipv4: String,
    pub host_ipv6: String,
    pub wg_port: u16,
    pub host_wg_pub: String,
    pub client_wg_priv: String,
    pub client_wg_pub: String,
    pub wg_psk: String,
    pub et_name: String,
    pub et_secret: String,
    pub sync_port: u16,
    pub sync_token: String,
    pub mic_port: u16,
    pub mic_enabled: bool,
    pub et_peers: Vec<String>,
    pub signaling_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstalledApps {
    pub apollo: bool,
    pub moonlight: bool,
    pub wireguard: bool,
    pub easytier: bool,
    pub vbcable: bool,
    pub clash_verge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EnvProbeReport {
    #[serde(default)]
    pub helper_compatible: bool,
    #[serde(default)]
    pub helper_needs_upgrade: bool,
    pub is_admin: bool,
    pub helper_ready: bool,
    pub helper_version: String,
    pub hostname: String,
    pub local_ipv4: String,
    pub local_ipv6: String,
    pub public_ipv4: String,
    pub public_ipv6: String,
    pub has_public_ipv4: bool,
    pub has_ipv6: bool,
    pub apps: InstalledApps,
    pub apollo_running: bool,
    pub wg_service_running: bool,
    pub et_service_running: bool,
    pub rtt_127_ms: Option<u32>,
    pub rtt_126_ms: Option<u32>,
    pub wg_endpoint: String,
    pub et_peers_summary: Vec<String>,
    pub clash_conflict: bool,
    pub can_adopt_existing: bool,
    pub existing_role_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshLinkCodeResult {
    pub config: AppConfig,
    pub elapsed_ms: u64,
    pub used_helper: bool,
    pub helper_just_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeTelemetry {
    #[serde(default)]
    pub apollo_session: String,
    #[serde(default)]
    pub apollo_stream_path: String,
    #[serde(default)]
    pub apollo_gate_126: String,
    #[serde(default)]
    pub apollo_gate_verified: bool,
    #[serde(default)]
    pub apollo_pending_target: String,
    #[serde(default)]
    pub apollo_video_127_bps: Option<u64>,
    #[serde(default)]
    pub apollo_video_126_bps: Option<u64>,
    #[serde(default)]
    pub client_127_ok: Option<bool>,
    #[serde(default)]
    pub client_127_rtt_ms: Option<u32>,
    #[serde(default)]
    pub client_health_age_ms: Option<u64>,
    #[serde(default)]
    pub manual_override_126_remaining_ms: Option<u64>,
    #[serde(default)]
    pub path_error: String,
    #[serde(default)]
    pub last_gate_reason: String,
    #[serde(default)]
    pub peer_gate_capable: bool,
    pub mode: String,
    pub carrier_state: String, // "ipv6_direct" | "ipv4_fallback" | "public_relay" | "idle" | "external"
    pub rtt_127_ms: Option<u32>,
    pub rtt_126_ms: Option<u32>,
    pub sync_connected: bool,
    pub active_control_host: String,
    pub wg_endpoint: String,
    pub apollo_streaming: bool,
    pub mic_gate_active: bool,
    pub mic_rms: u32,
    pub external_sync_detected: bool,
    pub last_event: String,
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSetupOptions {
    pub network_mode: String,      // "all_scenario" | "direct"
    pub mic_enabled: bool,
    pub host_display_mode: String, // "only_virtual" | "keep_physical"
    pub auto_start: bool,
    pub signaling_url: String,
    pub custom_et_peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSetupOptions {
    pub link_code: String,
    pub mic_enabled: bool,
    pub auto_start: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionProgress {
    pub step: u8,
    pub total: u8,
    pub message: String,
    pub done: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStateSnapshot {
    pub config: AppConfig,
    pub probe: EnvProbeReport,
    pub runtime: RuntimeTelemetry,
}

pub fn streamlink_data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .unwrap_or_else(|_| r"C:\Users\Public".to_string());
    PathBuf::from(base).join("StreamLink")
}

pub fn config_file_path() -> PathBuf {
    streamlink_data_dir().join("config.json")
}

pub fn load_config() -> AppConfig {
    let path = config_file_path();
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
            cfg.custom_et_peers = migrate_et_peers(cfg.custom_et_peers);
            return cfg;
        }
    }
    AppConfig::default()
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let dir = streamlink_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("Serialize config error: {e}"))?;
    std::fs::write(config_file_path(), json).map_err(|e| format!("Write config error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_et_peers_and_direct_domains_match() {
        assert!(!DEFAULT_PUBLIC_ET_PEERS.is_empty());
        for peer in DEFAULT_PUBLIC_ET_PEERS {
            assert!(
                !is_deprecated_public_et_peer(peer),
                "default peer must not be deprecated: {peer}"
            );
            let host_port = peer
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(peer);
            let host = host_port.split(':').next().unwrap_or("");
            assert!(
                DEFAULT_ET_DIRECT_DOMAINS
                    .iter()
                    .any(|dom| host == *dom || host.ends_with(&format!(".{dom}"))),
                "peer host {host} must be covered by DEFAULT_ET_DIRECT_DOMAINS"
            );
        }
    }

    #[test]
    fn test_migrate_et_peers() {
        let migrated = migrate_et_peers(vec![
            "tcp://public.easytier.top:11010".to_string(),
            "tcp://public.easytier.cn:11010".to_string(),
        ]);
        assert_eq!(
            migrated,
            DEFAULT_PUBLIC_ET_PEERS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );

        let mixed = migrate_et_peers(vec![
            "tcp://my-selfhosted.example:11010".to_string(),
            "tcp://public.easytier.top:11010".to_string(),
        ]);
        assert_eq!(mixed[0], "tcp://my-selfhosted.example:11010");
        assert!(mixed.contains(&DEFAULT_PUBLIC_ET_PEERS[0].to_string()));
        assert!(!mixed.iter().any(|p| p.contains("public.easytier.top")));

        // Direct mode (empty) stays empty
        assert!(migrate_et_peers(Vec::new()).is_empty());

        // Custom-only peers stay untouched
        let custom = migrate_et_peers(vec!["tcp://custom.example:11010".to_string()]);
        assert_eq!(custom, vec!["tcp://custom.example:11010".to_string()]);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchDesktopResult {
    pub mode: String,
    pub target_ip: String,
    pub message: String,
}
