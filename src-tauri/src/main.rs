#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apollo_gate;
mod apollo_monitor;
mod helper_service;
mod link_code;
mod models;
mod moonlight;
mod network_probe;
mod provisioner;
mod signaling;
mod sync_engine;
mod win32_media;

use apollo_gate::StreamTarget;
use models::LaunchDesktopResult;
use link_code::{decode_link_code, is_ipv4_endpoint, persist_wg_conf_endpoint};
use models::{
    load_config, save_config, AppConfig, AppStateSnapshot, ClientSetupOptions, EnvProbeReport,
    HostSetupOptions, LinkCodePayload, RefreshLinkCodeResult, RuntimeTelemetry,
    DEFAULT_PUBLIC_ET_PEERS,
};
use network_probe::{detect_existing_config_readonly, probe_environment};
use provisioner::{
    apply_apollo_display_mode_smart, apply_auto_start_smart, open_browser_url,
    patch_local_clash_verge, prepare_host_config_fast, reapply_host_tunnels_smart,
    run_client_setup_pipeline, run_host_setup_pipeline,
};
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use sync_engine::SyncController;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State};

struct SharedState {
    sync: Arc<SyncController>,
    probe_cache: std::sync::Mutex<EnvProbeReport>,
}

fn resolve_preferred_host_ip(runtime: &RuntimeTelemetry, probe: &EnvProbeReport) -> &'static str {
    if runtime.rtt_127_ms.is_some() {
        return "10.126.127.1";
    }
    if runtime.rtt_126_ms.is_some() {
        return "10.126.126.1";
    }
    if probe.rtt_127_ms.is_some() {
        return "10.126.127.1";
    }
    if probe.rtt_126_ms.is_some() {
        return "10.126.126.1";
    }
    let ctrl_ip = runtime
        .active_control_host
        .split(':')
        .next()
        .unwrap_or("")
        .trim();
    if ctrl_ip == "10.126.127.1" {
        return "10.126.127.1";
    }
    if ctrl_ip == "10.126.126.1" {
        return "10.126.126.1";
    }
    "10.126.127.1"
}

fn find_cli_arg_value(args: &[String], flag: &str) -> Option<Result<String, String>> {
    let prefix = format!("{flag}=");
    for i in 0..args.len() {
        if args[i] == flag {
            return match args.get(i + 1) {
                Some(v) if !v.is_empty() && !v.starts_with("--") => Ok(v.clone()),
                _ => Err(format!("Missing value for {flag}")),
            }
            .into();
        }
        if let Some(val) = args[i].strip_prefix(&prefix) {
            return if val.is_empty() {
                Some(Err(format!("Missing value for {flag}")))
            } else {
                Some(Ok(val.to_string()))
            };
        }
    }
    None
}

#[tauri::command]
async fn get_state(state: State<'_, SharedState>) -> Result<AppStateSnapshot, String> {
    let cfg = load_config();
    let probe = state.probe_cache.lock().unwrap().clone();
    let runtime = state.sync.snapshot_telemetry();
    Ok(AppStateSnapshot {
        config: cfg,
        probe,
        runtime,
    })
}

#[tauri::command]
async fn probe_env(state: State<'_, SharedState>) -> Result<EnvProbeReport, String> {
    let cfg = load_config();
    let report = tokio::task::spawn_blocking(move || probe_environment(&cfg))
        .await
        .map_err(|e| e.to_string())?;
    *state.probe_cache.lock().unwrap() = report.clone();
    Ok(report)
}

#[tauri::command]
async fn adopt_existing(state: State<'_, SharedState>) -> Result<AppConfig, String> {
    let Some((_, cfg)) = detect_existing_config_readonly() else {
        return Err("未检测到可接管的旧配置".to_string());
    };
    save_config(&cfg)?;
    state.sync.restart(cfg.clone());
    Ok(cfg)
}

#[tauri::command]
fn validate_link_code(code: String) -> Result<LinkCodePayload, String> {
    decode_link_code(&code)
}

#[tauri::command]
async fn setup_host(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    options: HostSetupOptions,
) -> Result<AppConfig, String> {
    let app_ev = app.clone();
    let cfg = run_host_setup_pipeline(options, move |prog| {
        let _ = app_ev.emit("provision-progress", prog);
    })
    .await?;
    state.sync.restart(cfg.clone());
    let cfg_probe = cfg.clone();
    if let Ok(rep) = tokio::task::spawn_blocking(move || probe_environment(&cfg_probe)).await {
        *state.probe_cache.lock().unwrap() = rep;
    }
    Ok(cfg)
}

#[tauri::command]
async fn setup_client(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    options: ClientSetupOptions,
) -> Result<AppConfig, String> {
    let app_ev = app.clone();
    let cfg = run_client_setup_pipeline(options, move |prog| {
        let _ = app_ev.emit("provision-progress", prog);
    })
    .await?;
    state.sync.restart(cfg.clone());
    let cfg_probe = cfg.clone();
    if let Ok(rep) = tokio::task::spawn_blocking(move || probe_environment(&cfg_probe)).await {
        *state.probe_cache.lock().unwrap() = rep;
    }
    Ok(cfg)
}

#[tauri::command]
async fn generate_fresh_link_code(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    options: HostSetupOptions,
) -> Result<RefreshLinkCodeResult, String> {
    let existing = load_config();
    let cached_probe = state.probe_cache.lock().unwrap().clone();
    let existing_for_prep = existing.clone();
    let mut cfg = tokio::task::spawn_blocking(move || {
        prepare_host_config_fast(&options, &cached_probe, &existing_for_prep)
    })
    .await
    .map_err(|e| e.to_string())??;
    if existing.mode == "host" {
        if !existing.wg_exe.trim().is_empty() {
            cfg.wg_exe = existing.wg_exe;
        }
        if !existing.wg_interface.trim().is_empty() {
            cfg.wg_interface = existing.wg_interface;
        }
        if !existing.wg_conf_path.trim().is_empty() {
            cfg.wg_conf_path = existing.wg_conf_path;
        }
        cfg.clipboard_enabled = existing.clipboard_enabled;
        cfg.mic_gate_mode = existing.mic_gate_mode;
        cfg.mic_output_device = existing.mic_output_device;
        cfg.mic_input_device = existing.mic_input_device;
        cfg.mic_vad_enabled = existing.mic_vad_enabled;
        if !existing.apollo_log_path.trim().is_empty() {
            cfg.apollo_log_path = existing.apollo_log_path;
        }
    }
    cfg.et_dir = provisioner::resolve_easytier_dir(&existing.et_dir);
    // Apply new wg_v6.conf & EasyTier config.toml and restart services BEFORE persisting config.json.
    // Uses zero-UAC StreamLinkHelper (~1.0-1.5s) once installed; if user cancels first-time UAC,
    // the previous working config stays completely intact.
    let cfg_apply = cfg.clone();
    let exe_path =
        std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("StreamLink.exe"));
    let (elapsed_ms, used_helper, helper_just_installed) =
        tokio::task::spawn_blocking(move || reapply_host_tunnels_smart(&cfg_apply, &exe_path))
            .await
            .map_err(|e| e.to_string())??;

    save_config(&cfg)?;
    state.sync.restart(cfg.clone());

    let cfg_probe = cfg.clone();
    let app_bg = app.clone();
    std::thread::spawn(move || {
        let rep = probe_environment(&cfg_probe);
        if let Some(st) = app_bg.try_state::<SharedState>() {
            *st.probe_cache.lock().unwrap() = rep.clone();
        }
        let _ = app_bg.emit("env-probed", rep);
    });

    Ok(RefreshLinkCodeResult {
        config: cfg,
        elapsed_ms,
        used_helper,
        helper_just_installed,
    })
}

#[tauri::command]
fn set_toggles(state: State<'_, SharedState>, clipboard_enabled: bool, mic_enabled: bool) -> Result<(), String> {
    state.sync.set_toggles(clipboard_enabled, mic_enabled);
    Ok(())
}

fn recover_moonlight() -> Result<(), String> {
    if moonlight::find_moonlight_pids().is_empty() {
        moonlight::restore_journal_if_safe(
            moonlight::DEFAULT_REG_ROOT,
            &models::streamlink_data_dir().join(moonlight::JOURNAL_FILENAME),
        )?;
    }
    Ok(())
}

fn guard_launch(target: StreamTarget, launch_id: u64) -> Result<(), String> {
    let status: apollo_gate::ClientLaunchGuardStatus =
        sync_engine::helper_data(helper_service::HelperAction::SetMoonlightLaunchGuard {
            target,
            launch_id,
            lease_ms: 30000,
        })?;
    if !status.active
        || !status.verified
        || status.target != Some(target)
        || status.launch_id != launch_id
    {
        return Err("Moonlight launch guard unverified".into());
    }
    Ok(())
}

fn active_stream_result(path: &str) -> LaunchDesktopResult {
    LaunchDesktopResult {
        mode: "already_streaming".into(),
        target_ip: String::new(),
        message: if path.is_empty() || path == "unknown" {
            "远程桌面已经连接，直接使用 Moonlight 即可".into()
        } else {
            format!("远程桌面已经连接（{path}），直接使用 Moonlight 即可")
        },
    }
}

struct LaunchLease {
    sync: Arc<SyncController>,
    connection: u64,
    request: String,
    id: u64,
    guarded: bool,
}

impl Drop for LaunchLease {
    fn drop(&mut self) {
        if self.guarded {
            let clear =
                helper_service::HelperAction::ClearMoonlightLaunchGuard { launch_id: self.id };
            if let Err(e) = sync_engine::helper_data::<apollo_gate::ClientLaunchGuardStatus>(clear)
            {
                self.sync.push_log(&e);
            }
        }
        self.sync.release_stream(self.connection, &self.request);
    }
}

fn launch_worker(sync: Arc<SyncController>, direct: bool) -> Result<LaunchDesktopResult, String> {
    static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LAUNCH
        .try_lock()
        .map_err(|_| "Moonlight launch in progress")?;
    recover_moonlight()?;
    let exe = network_probe::find_moonlight_exe().ok_or("Moonlight.exe not found")?;
    if !direct {
        moonlight::spawn_moonlight_gui(&exe)?;
        return Ok(LaunchDesktopResult {
            mode: "gui".into(),
            target_ip: String::new(),
            message: "Moonlight opened".into(),
        });
    }

    let cfg = load_config();
    if cfg.mode != "client" {
        return Err("Client configuration required".into());
    }
    sync.recheck();
    let t = sync.snapshot_telemetry();
    if t.apollo_session == "active" {
        return Ok(active_stream_result(&t.apollo_stream_path));
    }
    if matches!(t.apollo_session.as_str(), "starting" | "ending") {
        return Err(format!(
            "Apollo {} on {}",
            t.apollo_session, t.apollo_stream_path
        ));
    }
    if !moonlight::find_moonlight_pids().is_empty() {
        if t.apollo_session != "idle" || !t.sync_connected {
            return Err("Cannot verify Moonlight is idle".into());
        }
        if !moonlight::request_graceful_close_moonlight(Duration::from_secs(3))? {
            return Err("Close Moonlight before launching".into());
        }
        recover_moonlight()?;
    }
    let manual =
        cfg.network_mode == "all_scenario" && t.manual_override_126_remaining_ms.unwrap_or(0) > 0;
    let (target, ip) = if t.client_127_ok == Some(true) && !manual {
        (StreamTarget::Wg127, "10.126.127.1")
    } else if cfg.network_mode == "all_scenario" {
        (StreamTarget::Et126, "10.126.126.1")
    } else {
        return Err("Apollo 127 unavailable in direct mode".into());
    };
    let req = link_code::generate_hex_secret(16);
    let connection = sync.prepare_stream(target, &req)?;
    let mut lease = LaunchLease {
        sync: sync.clone(),
        connection,
        request: req,
        id: sync_engine::now_epoch_ms(),
        guarded: false,
    };
    if helper_service::is_helper_ready_for(&cfg) {
        lease.guarded = true;
        guard_launch(target, lease.id)?;
    } else if target == StreamTarget::Wg127 {
        return Err("Repair the client Helper to verify the 127 launch guard".into());
    }
    if target == StreamTarget::Wg127
        && !network_probe::service_is_running(&format!("WireGuardTunnel${}", cfg.wg_interface))
    {
        return Err("WireGuard stopped during admission".into());
    }
    let info = network_probe::probe_apollo_serverinfo(ip, 47989, 1200)?;
    let root = moonlight::DEFAULT_REG_ROOT;
    let journal = models::streamlink_data_dir().join(moonlight::JOURNAL_FILENAME);
    let host = moonlight::inspect_moonlight_host(root, &info.uniqueid)?;
    let check = || {
        let fresh = sync.snapshot_telemetry();
        if !sync.connection_valid(connection)
            || !fresh.apollo_gate_verified
            || (target == StreamTarget::Et126) != (fresh.apollo_gate_126 == "allowed")
            || matches!(
                fresh.apollo_session.as_str(),
                "active" | "ending" | "unknown"
            )
        {
            return Err("Host admission changed".into());
        }
        if target == StreamTarget::Et126 && !manual && fresh.client_127_ok == Some(true) {
            return Err("127 recovered. Retry launch".into());
        }
        Ok(())
    };
    if !host.paired || host.ambiguous || !host.has_srvcert {
        check()?;
        moonlight::spawn_moonlight_gui(&exe)?;
        open_browser_url(&format!("https://{ip}:47990/pin"))?;
        return Ok(LaunchDesktopResult {
            mode: "pairing_gui".into(),
            target_ip: ip.into(),
            message: format!("Pair Moonlight with {ip} and retry"),
        });
    }
    if moonlight::detect_portable_moonlight(&exe) {
        return Err("Portable Moonlight.ini unsupported".into());
    }
    moonlight::launch_calibrated(
        root,
        &journal,
        &exe,
        &info.uniqueid,
        ip,
        47989,
        "Virtual Display",
        check,
    )
    .map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let mut renewed = std::time::Instant::now();
        while !moonlight::find_moonlight_pids().is_empty() {
            if lease.guarded && renewed.elapsed() >= Duration::from_secs(10) {
                if let Err(e) = guard_launch(target, lease.id) {
                    sync.push_log(&e);
                }
                renewed = std::time::Instant::now();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if let Err(e) = recover_moonlight() {
            sync.push_log(&e);
        }
        drop(lease);
    });
    Ok(LaunchDesktopResult {
        mode: "direct".into(),
        target_ip: ip.into(),
        message: format!("Moonlight launched for {ip}"),
    })
}

async fn prepare_and_launch_desktop(
    state: State<'_, SharedState>,
    direct_stream: bool,
) -> Result<LaunchDesktopResult, String> {
    let sync = state.sync.clone();
    tokio::task::spawn_blocking(move || launch_worker(sync, direct_stream))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn launch_desktop(
    state: State<'_, SharedState>,
    direct_stream: bool,
) -> Result<LaunchDesktopResult, String> {
    prepare_and_launch_desktop(state, direct_stream).await
}

#[tauri::command]
async fn recheck_and_calibrate(state: State<'_, SharedState>) -> Result<EnvProbeReport, String> {
    let sync = state.sync.clone();
    tokio::task::spawn_blocking(move || sync.recheck())
        .await
        .map_err(|e| e.to_string())?;
    probe_env(state).await
}

#[tauri::command]
async fn repair_helper_service(state: State<'_, SharedState>) -> Result<EnvProbeReport, String> {
    tokio::task::spawn_blocking(|| -> Result<(), String> {
        let cfg = load_config();
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        helper_service::install_or_upgrade_helper_elevated(&cfg, &exe)?;
        if !helper_service::is_helper_ready_for(&cfg) {
            return Err("Helper verification failed".into());
        }
        let resp = helper_service::call_helper(
            helper_service::HelperAction::EnsureStreamFirewall,
            Duration::from_secs(30),
        )?;
        if !resp.ok {
            return Err(resp.message);
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())??;
    recheck_and_calibrate(state).await
}

#[tauri::command]
async fn set_manual_126_override(
    state: State<'_, SharedState>,
    enabled: bool,
    duration_secs: u64,
) -> Result<(), String> {
    let sync = state.sync.clone();
    tokio::task::spawn_blocking(move || {
        sync.manual_override(if enabled {
            duration_secs.clamp(1, 900) * 1000
        } else {
            0
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_pairing(state: State<'_, SharedState>) -> Result<(), String> {
    let cfg = load_config();
    let url = if cfg.mode == "host" {
        "https://localhost:47990/pin".to_string()
    } else {
        let runtime = state.sync.snapshot_telemetry();
        let probe = state.probe_cache.lock().unwrap().clone();
        let target = resolve_preferred_host_ip(&runtime, &probe);
        format!("https://{target}:47990/pin")
    };
    open_browser_url(&url)
}

#[tauri::command]
fn force_upgrade_v6(state: State<'_, SharedState>) -> Result<(), String> {
    state.sync.request_manual_v6_upgrade();
    Ok(())
}

#[tauri::command]
fn patch_clash_bypass() -> Result<Vec<String>, String> {
    patch_local_clash_verge()
}

#[tauri::command]
async fn set_host_display_mode(mode: String) -> Result<AppConfig, String> {
    let mut cfg = load_config();
    cfg.host_display_mode = if mode == "keep_physical" {
        "keep_physical".to_string()
    } else {
        "only_virtual".to_string()
    };
    let m = cfg.host_display_mode.clone();
    let cfg_apply = cfg.clone();
    let exe =
        std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("StreamLink.exe"));
    tokio::task::spawn_blocking(move || apply_apollo_display_mode_smart(&cfg_apply, &m, &exe))
        .await
        .map_err(|e| e.to_string())??;
    save_config(&cfg)?;
    Ok(cfg)
}

#[tauri::command]
async fn toggle_auto_start(enabled: bool) -> Result<AppConfig, String> {
    let mut cfg = load_config();
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("StreamLink.exe"));
    tokio::task::spawn_blocking(move || apply_auto_start_smart(enabled, &exe))
        .await
        .map_err(|e| e.to_string())??;
    cfg.auto_start = enabled;
    save_config(&cfg)?;
    Ok(cfg)
}

#[tauri::command]
async fn save_advanced_settings(
    state: State<'_, SharedState>,
    signaling_url: String,
    custom_et_peers: Vec<String>,
) -> Result<AppConfig, String> {
    let mut cfg = load_config();
    cfg.signaling_url = signaling_url.trim().to_string();
    cfg.custom_et_peers = custom_et_peers
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    save_config(&cfg)?;
    state.sync.restart(cfg.clone());
    Ok(cfg)
}

#[tauri::command]
fn reset_config(state: State<'_, SharedState>) -> Result<AppConfig, String> {
    let cfg = AppConfig::default();
    save_config(&cfg)?;
    state.sync.restart(cfg.clone());
    Ok(cfg)
}

fn run_cli_self_test() -> Result<(), String> {
    let (gate, _) =
        apollo_gate::reduce_gate(&Default::default(), apollo_gate::GateEvent::Direct(true), 0);
    assert_eq!(gate.desired, apollo_gate::Apollo126Policy::DirectOnly);
    let mut flow = apollo_monitor::FlowWindowTracker::default();
    flow.record(1, apollo_monitor::StreamPath::Wg127, 100000);
    assert!(flow.stats(2, true).1.unwrap_or_default() > 0);
    let info =
        moonlight::parse_apollo_serverinfo_xml("<root><uniqueid>selftest</uniqueid></root>")?;
    assert_eq!(info.uniqueid, "selftest");
    // Invalid addresses must be rejected before registry or process changes.
    let absent = Path::new("");
    assert!(moonlight::spawn_moonlight_direct(absent, "invalid", "Virtual Display").is_err());
    assert!(moonlight::calibrate_moonlight_host("", absent, absent, "", "invalid", 47989).is_err());
    // 1. LinkCode codec + Curve25519 keypair + endpoint helper
    let (hpriv, hpub) = link_code::generate_wg_keypair();
    let (cpriv, cpub) = link_code::generate_wg_keypair();
    assert_eq!(network_probe::derive_pubkey_from_priv_b64(&hpriv).as_deref(), Some(hpub.as_str()));
    let default_peers: Vec<String> = DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect();
    let payload = LinkCodePayload {
        v: 1,
        host_name: "SELFTEST-HOST".into(),
        network_mode: "all_scenario".into(),
        host_ipv4: "223.5.5.5".into(),
        host_ipv6: "2400:3200::1".into(),
        wg_port: 51820,
        host_wg_pub: hpub.clone(),
        client_wg_priv: cpriv.clone(),
        client_wg_pub: cpub.clone(),
        wg_psk: link_code::generate_psk(),
        et_name: "sl-test".into(),
        et_secret: "sec-test".into(),
        sync_port: 51821,
        sync_token: "tok-test".into(),
        mic_port: 51822,
        mic_enabled: true,
        et_peers: default_peers.clone(),
        signaling_url: String::new(),
    };
    let code = link_code::encode_link_code(&payload)?;
    let decoded = decode_link_code(&code)?;
    assert_eq!(decoded.host_name, "SELFTEST-HOST");
    assert!(is_ipv4_endpoint("223.5.5.5:51820"));
    assert!(!is_ipv4_endpoint("[2400:3200::1]:51820"));

    // 2. Config renderers & PowerShell single-quote escaping
    let wg_host = link_code::render_wg_host_conf(&hpriv, &cpub, &payload.wg_psk, payload.wg_port, None);
    let wg_cli = link_code::render_wg_client_conf(
        &cpriv,
        &hpub,
        &payload.wg_psk,
        payload.wg_port,
        &payload.host_ipv6,
        &payload.host_ipv4,
    );
    let et_host = link_code::render_easytier_conf(
        "SELFTEST-HOST",
        "10.126.126.1/24",
        &payload.et_name,
        &payload.et_secret,
        "",
        "",
        &default_peers,
    );
    if !wg_host.contains("Address = 10.126.127.1/24") || !wg_cli.contains("Endpoint = [2400:3200::1]:51820") {
        return Err("WireGuard config rendering check failed".to_string());
    }
    if !et_host.contains("udp://0.0.0.0:11010") || et_host.contains("[::]") {
        return Err("EasyTier config rendering check failed".to_string());
    }
    if provisioner::ps_escape_single_quoted(r"C:\Users\O'Brien") != r"C:\Users\O''Brien" {
        return Err("PowerShell single-quote escaping check failed".to_string());
    }

    // 3. VAD + SM16 Mic packet + Loopback UDP SM16 + Loopback TCP Sync frame roundtrip
    let mut vg = win32_media::AdaptiveVoiceGate::new(3, 22);
    let noise: Vec<u8> = [360i16; win32_media::MIC_FRAME_BYTES / 2]
        .iter()
        .flat_map(|s| s.to_le_bytes())
        .collect();
    let speech: Vec<u8> = [3000i16; win32_media::MIC_FRAME_BYTES / 2]
        .iter()
        .flat_map(|s| s.to_le_bytes())
        .collect();
    for _ in 0..5 {
        assert!(vg.process(&noise).is_empty());
    }
    let voiced = vg.process(&speech);
    assert_eq!(voiced.len(), 4);

    let pkt = win32_media::build_mic_packet(b"tok", 7, &speech);
    let udp_rx = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("UDP bind failed: {e}"))?;
    let _ = udp_rx.set_read_timeout(Some(Duration::from_secs(2)));
    let udp_addr = udp_rx.local_addr().map_err(|e| e.to_string())?;
    let udp_tx = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("UDP tx bind failed: {e}"))?;
    udp_tx.send_to(&pkt, udp_addr).map_err(|e| format!("UDP send failed: {e}"))?;
    let mut udp_buf = [0u8; 2048];
    let (n, _) = udp_rx.recv_from(&mut udp_buf).map_err(|e| format!("UDP recv failed: {e}"))?;
    let (seq, out_pcm) = win32_media::parse_mic_packet(&udp_buf[..n], b"tok").ok_or("SM16 parse failed")?;
    assert_eq!(seq, 7);
    assert_eq!(out_pcm, speech);
    if win32_media::parse_mic_packet(&udp_buf[..n], b"bad").is_some() {
        return Err("SM16 bad token should be rejected".to_string());
    }

    // Loopback TCP Sync frame + clipboard pack/unpack roundtrip
    let sample_utf8 = b"StreamLink --self-test TCP loopback".to_vec();
    let sample_digest = win32_media::hash_text_digest(&sample_utf8);
    let mut clip_items = HashMap::new();
    clip_items.insert("utf8".to_string(), sample_utf8.clone());
    let (clip_meta, clip_pay) = sync_engine::pack_clipboard("text", &clip_items, &sample_digest)?;
    let wire = sync_engine::encode_wire_frame(&clip_meta, &clip_pay)?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("TCP bind failed: {e}"))?;
    let tcp_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let srv = std::thread::spawn(move || -> Result<(), String> {
        let (mut s, _) = listener.accept().map_err(|e| e.to_string())?;
        s.write_all(&wire).map_err(|e| e.to_string())
    });
    let mut cli = TcpStream::connect(tcp_addr).map_err(|e| format!("TCP connect failed: {e}"))?;
    let _ = cli.set_read_timeout(Some(Duration::from_secs(2)));
    let (rx_meta, rx_pay) = sync_engine::recv_frame_json(&mut cli)?;
    srv.join().map_err(|_| "TCP loopback thread panicked".to_string())??;
    if rx_meta.get("type").and_then(|v| v.as_str()) != Some("clip") {
        return Err("Loopback Sync frame type mismatch".to_string());
    }
    let unpacked = sync_engine::unpack_clipboard(&rx_meta, &rx_pay);
    if unpacked.get("utf8") != Some(&sample_utf8) {
        return Err("Loopback Sync clipboard payload mismatch".to_string());
    }

    let (outs, ins) = win32_media::list_wave_devices();
    let clip_seq = win32_media::get_clipboard_sequence();

    // 4. Temp wg_conf persist-before-start check
    let _ = persist_wg_conf_endpoint("", "2400:3200::1", 51820)?;

    // 5. Read-only live environment probe (never alters existing setup)
    let v6 = network_probe::get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
    let v4 = network_probe::get_outbound_local_ipv4("223.5.5.5").unwrap_or_default();

    if !cfg!(debug_assertions) && cfg!(dev) {
        return Err(
            "Release binary was compiled in dev mode (missing `--features custom-protocol`): frontend dist is not embedded!"
                .to_string(),
        );
    }

    println!(
        "STREAMLINK SELF-TEST OK! FrontendEmbedded={} | OutboundIPv6={} | LocalIPv4={} | Admin={} | WaveOut={} | WaveIn={} | ClipSeq={}",
        !cfg!(dev),
        if v6.is_empty() { "none" } else { &v6 },
        if v4.is_empty() { "none" } else { &v4 },
        win32_media::is_admin(),
        outs.len(),
        ins.len(),
        clip_seq
    );
    Ok(())
}

fn run_cli_test_signaling(url: &str) -> Result<(), String> {
    let base_url = url.trim();
    if base_url.is_empty() {
        return Err("Signaling URL cannot be empty".to_string());
    }
    let tok = link_code::generate_hex_secret(16);
    let room_id = signaling::room_id_from_token(&tok);
    let host_v6 = "2400:3200::1";
    let host_v4 = "223.5.5.5";
    let client_v6 = "2400:3200::2";
    let client_v4 = "114.114.114.114";
    let wg_port: u16 = 51820;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio runtime error: {e}"))?;

    rt.block_on(async {
        let r1 = signaling::publish_and_fetch_room(base_url, &tok, "host", host_v6, host_v4, wg_port).await?;
        let h1 = r1.host.as_ref().ok_or("Host peer missing after host publish")?;
        if h1.ipv6 != host_v6 || h1.ipv4 != host_v4 || h1.port != wg_port {
            return Err(format!("Host peer mismatch after publish: {h1:?}"));
        }

        let r2 = signaling::publish_and_fetch_room(base_url, &tok, "client", client_v6, client_v4, wg_port).await?;
        let h2 = r2.host.as_ref().ok_or("Host peer missing in client publish response")?;
        let c2 = r2.client.as_ref().ok_or("Client peer missing in client publish response")?;
        if h2.ipv6 != host_v6 || h2.ipv4 != host_v4 || h2.port != wg_port {
            return Err(format!("Host peer mismatch in client view: {h2:?}"));
        }
        if c2.ipv6 != client_v6 || c2.ipv4 != client_v4 || c2.port != wg_port {
            return Err(format!("Client peer mismatch in client view: {c2:?}"));
        }

        let r3 = signaling::publish_and_fetch_room(base_url, &tok, "host", host_v6, host_v4, wg_port).await?;
        let c3 = r3.client.as_ref().ok_or("Client peer missing in host refresh response")?;
        if c3.ipv6 != client_v6 || c3.ipv4 != client_v4 || c3.port != wg_port {
            return Err(format!("Client peer mismatch in host view: {c3:?}"));
        }

        let r4 = signaling::fetch_room(base_url, &tok).await?;
        let h4 = r4.host.as_ref().ok_or("Host peer missing in GET fetch_room")?;
        let c4 = r4.client.as_ref().ok_or("Client peer missing in GET fetch_room")?;
        if h4.ipv6 != host_v6 || c4.ipv6 != client_v6 {
            return Err(format!("GET fetch_room mismatch: host={h4:?} client={c4:?}"));
        }
        Ok::<(), String>(())
    })?;

    println!(
        "SIGNALING E2E OK! url={base_url} room={room_id} host_v6={host_v6} client_v6={client_v6}"
    );
    Ok(())
}

fn run_cli_render_e2e_configs(out_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("Failed creating output dir: {e}"))?;

    let (host_priv, host_pub) = link_code::generate_wg_keypair();
    let (client_priv, client_pub) = link_code::generate_wg_keypair();
    let psk = link_code::generate_psk();
    let et_name = format!("sl-e2e-{}", link_code::generate_hex_secret(4));
    let et_secret = link_code::generate_hex_secret(10);
    let sync_token = link_code::generate_hex_secret(16);
    let wg_port: u16 = 51820;
    let sync_port: u16 = 51821;
    let mic_port: u16 = 51822;
    let et_peers: Vec<String> = DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect();

    let payload = LinkCodePayload {
        v: 1,
        host_name: "sl-e2e-host".to_string(),
        network_mode: "all_scenario".to_string(),
        host_ipv4: "223.5.5.5".to_string(),
        host_ipv6: "2400:3200::1".to_string(),
        wg_port,
        host_wg_pub: host_pub.clone(),
        client_wg_priv: client_priv.clone(),
        client_wg_pub: client_pub.clone(),
        wg_psk: psk.clone(),
        et_name: et_name.clone(),
        et_secret: et_secret.clone(),
        sync_port,
        sync_token: sync_token.clone(),
        mic_port,
        mic_enabled: true,
        et_peers: et_peers.clone(),
        signaling_url: String::new(),
    };
    let link_code_str = link_code::encode_link_code(&payload)?;
    let decoded = decode_link_code(&link_code_str)?;

    let wg_host_conf = link_code::render_wg_host_conf(
        &host_priv,
        &decoded.client_wg_pub,
        &decoded.wg_psk,
        decoded.wg_port,
        None,
    );
    let wg_client_conf = link_code::render_wg_client_conf(
        &decoded.client_wg_priv,
        &decoded.host_wg_pub,
        &decoded.wg_psk,
        decoded.wg_port,
        &decoded.host_ipv6,
        &decoded.host_ipv4,
    );
    let et_host_toml = link_code::render_easytier_conf(
        "sl-e2e-host",
        "10.126.126.1/24",
        &decoded.et_name,
        &decoded.et_secret,
        "",
        "",
        &decoded.et_peers,
    );
    let et_client_toml = link_code::render_easytier_conf(
        "sl-e2e-client",
        "10.126.126.2/24",
        &decoded.et_name,
        &decoded.et_secret,
        &decoded.host_ipv4,
        &decoded.host_ipv6,
        &decoded.et_peers,
    );

    std::fs::write(out_dir.join("wg_v6.conf"), wg_host_conf.as_bytes())
        .map_err(|e| format!("Write wg_v6.conf failed: {e}"))?;
    std::fs::write(out_dir.join("wg_v6_client.conf"), wg_client_conf.as_bytes())
        .map_err(|e| format!("Write wg_v6_client.conf failed: {e}"))?;
    std::fs::write(out_dir.join("et_host.toml"), et_host_toml.as_bytes())
        .map_err(|e| format!("Write et_host.toml failed: {e}"))?;
    std::fs::write(out_dir.join("et_client.toml"), et_client_toml.as_bytes())
        .map_err(|e| format!("Write et_client.toml failed: {e}"))?;

    let meta = serde_json::json!({
        "link_code": link_code_str,
        "host_wg_pub": host_pub,
        "client_wg_pub": client_pub,
        "wg_port": wg_port,
        "wg_interface": "wg_v6",
        "et_network_name": et_name,
        "et_network_secret": et_secret,
        "et_public_peers": et_peers,
        "sync_port": sync_port,
        "sync_token": sync_token,
        "mic_port": mic_port,
        "files": {
            "wg_host_conf": "wg_v6.conf",
            "wg_client_conf": "wg_v6_client.conf",
            "et_host_toml": "et_host.toml",
            "et_client_toml": "et_client.toml",
        }
    });
    let meta_json = serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("meta.json"), meta_json.as_bytes())
        .map_err(|e| format!("Write meta.json failed: {e}"))?;

    println!(
        "E2E CONFIGS RENDERED OK! dir={} host_wg_pub={} et_net={}",
        out_dir.display(),
        host_pub,
        et_name
    );
    Ok(())
}

fn run_cli_install_helper_e2e(et_dir: &str) -> Result<(), String> {
    let mut cfg = AppConfig::default();
    cfg.mode = "host".into();
    cfg.network_mode = "all_scenario".into();
    cfg.et_dir = et_dir.trim().to_string();
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    helper_service::install_or_upgrade_helper_elevated(&cfg, &exe)?;
    let (ver, paths) = helper_service::probe_helper_status()
        .ok_or_else(|| "StreamLinkHelper installed but Ping failed".to_string())?;
    if ver != helper_service::HELPER_VERSION {
        return Err(format!("Helper version mismatch: {ver}"));
    }
    println!(
        "HELPER INSTALL E2E OK! version={ver} et_dir={} wg_conf={}",
        paths.et_dir, paths.wg_conf_path
    );
    Ok(())
}

fn run_cli_test_helper_ipc() -> Result<(), String> {
    let (ver, paths) = helper_service::probe_helper_status()
        .ok_or_else(|| "StreamLinkHelper not reachable via IPC".to_string())?;
    if ver != helper_service::HELPER_VERSION {
        return Err(format!("Helper version mismatch: {ver}"));
    }
    let (hpriv, _hpub) = link_code::generate_wg_keypair();
    let (_cpriv, cpub) = link_code::generate_wg_keypair();
    let psk = link_code::generate_psk();
    let et_name = format!("sl-e2e-{}", link_code::generate_hex_secret(4));
    let et_secret = link_code::generate_hex_secret(10);
    let payload = helper_service::ReapplyTunnelsPayload {
        display_name: "E2E-HELPER-HOST".to_string(),
        wg_privkey: hpriv,
        peer_wg_pubkey: cpub,
        wg_psk: psk,
        wg_port: 51820,
        et_network_name: et_name.clone(),
        et_network_secret: et_secret,
        custom_et_peers: Vec::new(),
    };
    let t0 = std::time::Instant::now();
    let resp = helper_service::call_helper(
        helper_service::HelperAction::ReapplyHostTunnels { payload },
        Duration::from_secs(20),
    )?;
    if !resp.ok {
        return Err(format!("Helper ReapplyHostTunnels failed: {}", resp.message));
    }
    let elapsed_ms = t0.elapsed().as_millis();
    // Verify config.toml on disk actually received the brand-new et_name
    let et_conf_path = Path::new(&paths.et_dir).join("config.toml");
    let et_conf = std::fs::read_to_string(&et_conf_path)
        .map_err(|e| format!("Failed reading {}: {e}", et_conf_path.display()))?;
    if !et_conf.contains(&et_name) {
        return Err("EasyTier config.toml was not updated with new network name".to_string());
    }
    // Verify invalid mode is rejected by allowlist guard
    let bad_mode = helper_service::call_helper(
        helper_service::HelperAction::SetApolloDisplayMode {
            mode: "invalid_test".to_string(),
        },
        Duration::from_secs(5),
    )?;
    if bad_mode.ok {
        return Err("Helper should have rejected invalid Apollo display mode".to_string());
    }
    println!(
        "HELPER IPC E2E OK! version={ver} elapsed_ms={elapsed_ms} helper_ms={} detail=\"{}\" et_net={et_name}",
        resp.elapsed_ms,
        resp.message
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--helper-service") {
        if let Err(e) = helper_service::run_windows_service() {
            eprintln!("HELPER SERVICE FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--self-test") {
        if let Err(e) = run_cli_self_test() {
            eprintln!("SELF-TEST FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--test-wfp-e2e") {
        let res = std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| apollo_gate::run_wfp_e2e_self_test(&exe));
        match res {
            Ok(()) => {
                println!("WFP E2E SELF-TEST OK!");
                return;
            }
            Err(e) => {
                eprintln!("WFP E2E SELF-TEST FAILED: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some(et_res) = find_cli_arg_value(&args, "--install-helper-e2e") {
        let res = et_res.and_then(|dir| run_cli_install_helper_e2e(&dir));
        if let Err(e) = res {
            eprintln!("INSTALL HELPER E2E FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--test-helper-ipc") {
        if let Err(e) = run_cli_test_helper_ipc() {
            eprintln!("HELPER IPC E2E FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(sig_res) = find_cli_arg_value(&args, "--test-signaling") {
        let res = sig_res.and_then(|url| run_cli_test_signaling(&url));
        if let Err(e) = res {
            eprintln!("SIGNALING E2E FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(dir_res) = find_cli_arg_value(&args, "--render-e2e-configs") {
        let res = dir_res.and_then(|dir| run_cli_render_e2e_configs(Path::new(&dir)));
        if let Err(e) = res {
            eprintln!("RENDER E2E CONFIGS FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }

    let start_in_tray = args.iter().any(|a| a == "--tray");
    let cfg = load_config();
    let sync = SyncController::new(cfg.clone());
    if let Err(e) = recover_moonlight() {
        sync.push_log(&e);
    }
    if cfg.mode == "host" || cfg.mode == "client" {
        sync.start();
    }

    let initial_probe = EnvProbeReport {
        is_admin: win32_media::is_admin(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_string()),
        ..Default::default()
    };

    let shared = SharedState {
        sync,
        probe_cache: std::sync::Mutex::new(initial_probe),
    };

    tauri::Builder::default()
        .manage(shared)
        .setup(move |app| {
            let show_i = MenuItem::with_id(app, "show", "打开 StreamLink 控制台", true, None::<&str>)?;
            let desktop_i = MenuItem::with_id(app, "desktop", "进入远程桌面", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &desktop_i, &quit_i])?;

            let mut builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("StreamLink 极速远控")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "desktop" => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let state = app.state::<SharedState>();
                            match prepare_and_launch_desktop(state.clone(), true).await {
                                Ok(result) => state.sync.push_log(&result.message),
                                Err(e) => {
                                    state.sync.push_log(&e);
                                    let _ = app.emit("launch-error", &e);
                                    if let Some(w) = app.get_webview_window("main") {
                                        let _ = w.show();
                                        let _ = w.unminimize();
                                        let _ = w.set_focus();
                                    }
                                }
                            }
                        });
                    }
                    "quit" => {
                        if let Some(st) = app.try_state::<SharedState>() {
                            st.sync.stop_all();
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        if let Some(w) = tray.app_handle().get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _tray = builder.build(app)?;

            if start_in_tray {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

            // Asynchronous initial probe so window renders instantaneously
            let app_handle = app.handle().clone();
            std::thread::spawn(move || {
                let c = load_config();
                let rep = probe_environment(&c);
                if let Some(st) = app_handle.try_state::<SharedState>() {
                    *st.probe_cache.lock().unwrap() = rep.clone();
                }
                let _ = app_handle.emit("env-probed", rep);
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let cfg = load_config();
                if cfg.mode == "host" || cfg.mode == "client" {
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            probe_env,
            adopt_existing,
            validate_link_code,
            setup_host,
            setup_client,
            generate_fresh_link_code,
            set_toggles,
            launch_desktop,
            recheck_and_calibrate,
            repair_helper_service,
            set_manual_126_override,
            open_pairing,
            force_upgrade_v6,
            patch_clash_bypass,
            set_host_display_mode,
            toggle_auto_start,
            save_advanced_settings,
            reset_config,
        ])
        .run(tauri::generate_context!())
        .expect("error while running StreamLink");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_active_stream_is_reported_as_success() {
        let result = active_stream_result("wg127");
        assert_eq!(result.mode, "already_streaming");
        assert!(result.message.contains("wg127"));
        assert!(result.message.contains("Moonlight"));
    }

    #[test]
    fn test_resolve_preferred_host_ip_precedence() {
        let mut rt = RuntimeTelemetry::default();
        let mut pr = EnvProbeReport::default();

        // Default fallback when nothing is reachable
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.127.1");

        // Fallback to active_control_host when ICMP pings are unavailable
        rt.active_control_host = "10.126.126.1".to_string();
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.126.1");

        // Probe rtt_126 beats default
        rt.active_control_host.clear();
        pr.rtt_126_ms = Some(28);
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.126.1");

        // Probe rtt_127 beats probe rtt_126
        pr.rtt_127_ms = Some(14);
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.127.1");

        // Live runtime rtt_126 beats stale probe rtt_127 when WG dropped
        rt.rtt_126_ms = Some(30);
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.126.1");

        // Live runtime rtt_127 always wins
        rt.rtt_127_ms = Some(10);
        assert_eq!(resolve_preferred_host_ip(&rt, &pr), "10.126.127.1");
    }

    #[test]
    fn test_find_cli_arg_value() {
        let args = vec![
            "StreamLink.exe".to_string(),
            "--test-signaling".to_string(),
            "http://127.0.0.1:8787".to_string(),
        ];
        assert_eq!(
            find_cli_arg_value(&args, "--test-signaling"),
            Some(Ok("http://127.0.0.1:8787".to_string()))
        );
        assert_eq!(find_cli_arg_value(&args, "--render-e2e-configs"), None);

        let eq_args = vec![
            "StreamLink.exe".to_string(),
            "--render-e2e-configs=C:\\Temp\\e2e".to_string(),
        ];
        assert_eq!(
            find_cli_arg_value(&eq_args, "--render-e2e-configs"),
            Some(Ok("C:\\Temp\\e2e".to_string()))
        );

        let missing = vec!["StreamLink.exe".to_string(), "--test-signaling".to_string()];
        assert!(matches!(
            find_cli_arg_value(&missing, "--test-signaling"),
            Some(Err(_))
        ));
    }

    #[test]
    fn test_render_e2e_configs_files_and_metadata() {
        let dir = std::env::temp_dir().join(format!("sl_e2e_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        run_cli_render_e2e_configs(&dir).expect("render e2e configs");

        let wg_host = std::fs::read_to_string(dir.join("wg_v6.conf")).unwrap();
        let wg_cli = std::fs::read_to_string(dir.join("wg_v6_client.conf")).unwrap();
        let et_host = std::fs::read_to_string(dir.join("et_host.toml")).unwrap();
        let et_cli = std::fs::read_to_string(dir.join("et_client.toml")).unwrap();
        let meta_raw = std::fs::read_to_string(dir.join("meta.json")).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();

        assert!(wg_host.contains("Address = 10.126.127.1/24"));
        assert!(wg_host.contains("ListenPort = 51820"));
        assert!(wg_cli.contains("Address = 10.126.127.2/24"));
        assert!(wg_cli.contains(meta["host_wg_pub"].as_str().unwrap()));
        assert!(et_host.contains("ipv4 = \"10.126.126.1/24\""));
        assert!(et_cli.contains("ipv4 = \"10.126.126.2/24\""));
        assert!(!et_host.contains("[::]"));
        assert!(!et_cli.contains("[::]"));
        assert!(meta["link_code"].as_str().unwrap().starts_with("SL1-"));
        assert_eq!(meta["wg_interface"].as_str(), Some("wg_v6"));
        assert_eq!(meta["wg_port"].as_u64(), Some(51820));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
