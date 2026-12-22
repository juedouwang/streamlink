#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod link_code;
mod models;
mod network_probe;
mod provisioner;
mod signaling;
mod sync_engine;
mod win32_media;

use link_code::{decode_link_code, is_ipv4_endpoint, persist_wg_conf_endpoint};
use models::{
    load_config, save_config, AppConfig, AppStateSnapshot, ClientSetupOptions, EnvProbeReport,
    HostSetupOptions, LinkCodePayload,
};
use network_probe::{detect_existing_config_readonly, probe_environment};
use provisioner::{
    apply_apollo_display_mode_elevated, apply_auto_start_elevated, launch_moonlight_desktop,
    open_browser_url, patch_local_clash_verge, prepare_host_config, run_client_setup_pipeline,
    run_host_setup_pipeline,
};
use std::sync::Arc;
use sync_engine::SyncController;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State};

struct SharedState {
    sync: Arc<SyncController>,
    probe_cache: std::sync::Mutex<EnvProbeReport>,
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
    state: State<'_, SharedState>,
    options: HostSetupOptions,
) -> Result<AppConfig, String> {
    let cfg = tokio::task::spawn_blocking(move || prepare_host_config(&options))
        .await
        .map_err(|e| e.to_string())??;
    save_config(&cfg)?;
    state.sync.restart(cfg.clone());
    Ok(cfg)
}

#[tauri::command]
fn set_toggles(state: State<'_, SharedState>, clipboard_enabled: bool, mic_enabled: bool) -> Result<(), String> {
    state.sync.set_toggles(clipboard_enabled, mic_enabled);
    Ok(())
}

#[tauri::command]
fn launch_desktop(direct_stream: bool) -> Result<(), String> {
    let cfg = load_config();
    let target = if cfg.host_targets.contains(&"10.126.127.1".to_string()) {
        "10.126.127.1"
    } else {
        "10.126.126.1"
    };
    launch_moonlight_desktop(target, direct_stream)
}

#[tauri::command]
fn open_pairing() -> Result<(), String> {
    let cfg = load_config();
    let url = if cfg.mode == "host" {
        "https://localhost:47990/pin"
    } else {
        "https://10.126.127.1:47990/pin"
    };
    open_browser_url(url)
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
    tokio::task::spawn_blocking(move || apply_apollo_display_mode_elevated(&m))
        .await
        .map_err(|e| e.to_string())??;
    save_config(&cfg)?;
    Ok(cfg)
}

#[tauri::command]
async fn toggle_auto_start(enabled: bool) -> Result<AppConfig, String> {
    let mut cfg = load_config();
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("StreamLink.exe"));
    tokio::task::spawn_blocking(move || apply_auto_start_elevated(enabled, &exe))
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
    // 1. LinkCode codec + Curve25519 keypair + endpoint helper
    let (hpriv, hpub) = link_code::generate_wg_keypair();
    let (cpriv, cpub) = link_code::generate_wg_keypair();
    assert_eq!(network_probe::derive_pubkey_from_priv_b64(&hpriv).as_deref(), Some(hpub.as_str()));
    let payload = LinkCodePayload {
        v: 1,
        host_name: "SELFTEST-HOST".into(),
        network_mode: "all_scenario".into(),
        host_ipv4: "223.5.5.5".into(),
        host_ipv6: "2400:3200::1".into(),
        wg_port: 51820,
        host_wg_pub: hpub,
        client_wg_priv: cpriv,
        client_wg_pub: cpub,
        wg_psk: link_code::generate_psk(),
        et_name: "sl-test".into(),
        et_secret: "sec-test".into(),
        sync_port: 51821,
        sync_token: "tok-test".into(),
        mic_port: 51822,
        mic_enabled: true,
        et_peers: vec!["tcp://public.easytier.top:11010".into()],
        signaling_url: String::new(),
    };
    let code = link_code::encode_link_code(&payload)?;
    let decoded = decode_link_code(&code)?;
    assert_eq!(decoded.host_name, "SELFTEST-HOST");
    assert!(is_ipv4_endpoint("223.5.5.5:51820"));
    assert!(!is_ipv4_endpoint("[2400:3200::1]:51820"));

    // 2. VAD + SM16 Mic packet + Win32 Clipboard pack/unpack + WinMM device scan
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
    let (seq, out_pcm) = win32_media::parse_mic_packet(&pkt, b"tok").ok_or("SM16 parse failed")?;
    assert_eq!(seq, 7);
    assert_eq!(out_pcm, speech);

    let (outs, ins) = win32_media::list_wave_devices();
    let clip_seq = win32_media::get_clipboard_sequence();

    // 3. Temp wg_conf persist-before-start check
    let _ = persist_wg_conf_endpoint("", "2400:3200::1", 51820)?;

    // 4. Read-only live environment probe (never alters existing setup)
    let v6 = network_probe::get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
    let v4 = network_probe::get_outbound_local_ipv4("223.5.5.5").unwrap_or_default();

    println!(
        "STREAMLINK SELF-TEST OK! OutboundIPv6={} | LocalIPv4={} | Admin={} | WaveOut={} | WaveIn={} | ClipSeq={}",
        if v6.is_empty() { "none" } else { &v6 },
        if v4.is_empty() { "none" } else { &v4 },
        win32_media::is_admin(),
        outs.len(),
        ins.len(),
        clip_seq
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--self-test") {
        if let Err(e) = run_cli_self_test() {
            eprintln!("SELF-TEST FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }

    let start_in_tray = args.iter().any(|a| a == "--tray");
    let cfg = load_config();
    let sync = SyncController::new(cfg.clone());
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
                        let cfg = load_config();
                        let target = if cfg.host_targets.contains(&"10.126.127.1".to_string()) {
                            "10.126.127.1"
                        } else {
                            "10.126.126.1"
                        };
                        let _ = launch_moonlight_desktop(target, false);
                    }
                    "quit" => {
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
