use crate::link_code::{
    decode_link_code, encode_link_code, generate_hex_secret, generate_psk, generate_wg_keypair,
    render_easytier_conf, render_wg_client_conf, render_wg_host_conf,
};
use crate::models::{
    migrate_et_peers, save_config, streamlink_data_dir, AppConfig, ClientSetupOptions,
    HostSetupOptions, LinkCodePayload, ProvisionProgress, DEFAULT_ET_DIRECT_DOMAINS,
    DEFAULT_PUBLIC_ET_PEERS,
};
use crate::network_probe::{
    clash_verge_profiles_dir, fetch_direct_public_ip, find_apollo_exe, find_moonlight_exe,
    get_outbound_global_ipv6, get_outbound_local_ipv4,
};
use futures_util::StreamExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows_sys::Win32::UI::Shell::ShellExecuteW;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct DownloadSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub filename: &'static str,
    pub min_bytes: u64,
    pub urls: &'static [&'static str],
}

pub const HOST_DOWNLOADS: &[DownloadSpec] = &[
    DownloadSpec {
        id: "apollo",
        label: "Apollo 串流服务端",
        filename: "Apollo-0.4.6.exe",
        min_bytes: 5_000_000,
        urls: &[
            "https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe",
            "https://gh-proxy.com/https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe",
            "https://edgeone.gh-proxy.com/https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe",
            "https://gh.dpik.top/https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe",
            "https://wget.la/https://github.com/ClassicOldSong/Apollo/releases/download/v0.4.6/Apollo-0.4.6.exe",
        ],
    },
    DownloadSpec {
        id: "wireguard",
        label: "WireGuard 隧道引擎",
        filename: "wireguard-amd64-1.1.1.msi",
        min_bytes: 1_000_000,
        urls: &[
            "https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi",
        ],
    },
    DownloadSpec {
        id: "easytier",
        label: "EasyTier 跨网控制线",
        filename: "easytier-windows-x86_64-v2.6.4.zip",
        min_bytes: 5_000_000,
        urls: &[
            "https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://gh-proxy.com/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://edgeone.gh-proxy.com/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://gh.dpik.top/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://wget.la/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
        ],
    },
    DownloadSpec {
        id: "vbcable",
        label: "VB-CABLE 虚拟麦克风驱动",
        filename: "VBCABLE_Driver_Pack45.zip",
        min_bytes: 500_000,
        urls: &[
            "https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack45.zip",
        ],
    },
];

pub const CLIENT_DOWNLOADS: &[DownloadSpec] = &[
    DownloadSpec {
        id: "moonlight",
        label: "Moonlight 串流客户端",
        filename: "MoonlightSetup-6.2.0.exe",
        min_bytes: 5_000_000,
        urls: &[
            "https://github.com/moonlight-stream/moonlight-qt/releases/download/v6.2.0/MoonlightSetup-6.2.0.exe",
            "https://gh-proxy.com/https://github.com/moonlight-stream/moonlight-qt/releases/download/v6.2.0/MoonlightSetup-6.2.0.exe",
            "https://edgeone.gh-proxy.com/https://github.com/moonlight-stream/moonlight-qt/releases/download/v6.2.0/MoonlightSetup-6.2.0.exe",
            "https://gh.dpik.top/https://github.com/moonlight-stream/moonlight-qt/releases/download/v6.2.0/MoonlightSetup-6.2.0.exe",
            "https://wget.la/https://github.com/moonlight-stream/moonlight-qt/releases/download/v6.2.0/MoonlightSetup-6.2.0.exe",
        ],
    },
    DownloadSpec {
        id: "wireguard",
        label: "WireGuard 隧道引擎",
        filename: "wireguard-amd64-1.1.1.msi",
        min_bytes: 1_000_000,
        urls: &[
            "https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi",
        ],
    },
    DownloadSpec {
        id: "easytier",
        label: "EasyTier 跨网控制线",
        filename: "easytier-windows-x86_64-v2.6.4.zip",
        min_bytes: 5_000_000,
        urls: &[
            "https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://gh-proxy.com/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://edgeone.gh-proxy.com/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://gh.dpik.top/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
            "https://wget.la/https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip",
        ],
    },
];

/// Move a completed download into place and verify that the destination is usable.
/// Windows does not allow `rename` to overwrite an existing file, so a stale or
/// truncated destination must be removed before retrying the move.
async fn finalize_download(tmp_path: &Path, out_path: &Path, min_bytes: u64) -> Result<(), String> {
    if let Err(first_err) = tokio::fs::rename(tmp_path, out_path).await {
        if tokio::fs::metadata(out_path).await.is_err() {
            return Err(format!("Finalize download failed: {first_err}"));
        }
        tokio::fs::remove_file(out_path)
            .await
            .map_err(|e| format!("Replace existing download failed: {e}"))?;
        tokio::fs::rename(tmp_path, out_path)
            .await
            .map_err(|e| format!("Finalize download failed after replacement: {e}"))?;
    }

    let size = tokio::fs::metadata(out_path)
        .await
        .map_err(|e| format!("Verify downloaded file failed: {e}"))?
        .len();
    if size < min_bytes {
        let _ = tokio::fs::remove_file(out_path).await;
        return Err(format!("Downloaded file is too small: {size} bytes"));
    }
    Ok(())
}

pub async fn download_with_fallback(spec: &DownloadSpec, dl_dir: &Path) -> Result<PathBuf, String> {
    tokio::fs::create_dir_all(dl_dir).await.map_err(|e| e.to_string())?;
    let out_path = dl_dir.join(spec.filename);
    if let Ok(meta) = tokio::fs::metadata(&out_path).await {
        if meta.len() >= spec.min_bytes {
            return Ok(out_path);
        }
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| e.to_string())?;

    let mut last_err = String::new();
    for url in spec.urls {
        let tmp = dl_dir.join(format!("{}.part", spec.filename));
        let _ = tokio::fs::remove_file(&tmp).await;
        let Ok(resp) = client.get(*url).send().await else {
            last_err = format!("Connect failed: {url}");
            continue;
        };
        if !resp.status().is_success() {
            last_err = format!("HTTP {} from {url}", resp.status());
            continue;
        }
        let Ok(mut file) = tokio::fs::File::create(&tmp).await else {
            last_err = "Create part file failed".to_string();
            continue;
        };
        let mut stream = resp.bytes_stream();
        let mut total: u64 = 0;
        let mut stream_ok = true;
        while let Some(chunk_res) = stream.next().await {
            match chunk_res {
                Ok(bytes) => {
                    total += bytes.len() as u64;
                    if tokio::io::AsyncWriteExt::write_all(&mut file, &bytes).await.is_err() {
                        stream_ok = false;
                        break;
                    }
                }
                Err(e) => {
                    last_err = format!("Stream error {url}: {e}");
                    stream_ok = false;
                    break;
                }
            }
        }
        drop(file);
        if stream_ok && total >= spec.min_bytes {
            match finalize_download(&tmp, &out_path, spec.min_bytes).await {
                Ok(()) => return Ok(out_path),
                Err(e) => last_err = format!("{url}: {e}"),
            }
        }
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    Err(format!("下载 {} 失败: {last_err}", spec.label))
}

/// Apply Clash Verge Fake-IP & direct streaming bypass safely in user AppData (idempotent, keeps .bak backups).
pub fn patch_clash_verge_in_dir(profiles_dir: &Path) -> Result<Vec<String>, String> {
    if !profiles_dir.exists() {
        return Ok(Vec::new());
    }
    let mut changed = Vec::new();

    let merge_path = profiles_dir.join("Merge.yaml");
    let existing_merge = std::fs::read_to_string(&merge_path).unwrap_or_default();
    if !(existing_merge.contains("198.18.0.0/16") && existing_merge.contains("route-address")) {
        if merge_path.exists() {
            let _ = std::fs::copy(&merge_path, profiles_dir.join("Merge.yaml.streamlink.bak"));
        }
        let mut next = existing_merge.replace("\r\n", "\n");
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(
            "\n# Added by StreamLink: keep proxy TUN limited to Fake-IP so P2P streaming stays 0 VPN traffic\n\
             tun:\n\
             \x20 route-address:\n\
             \x20   - 198.18.0.0/16\n\
             \x20   - fdfe:dcba:9876::/64\n",
        );
        std::fs::write(&merge_path, next.as_bytes()).map_err(|e| format!("Write Merge.yaml failed: {e}"))?;
        changed.push("Merge.yaml".to_string());
    }

    let script_path = profiles_dir.join("Script.js");
    let existing_script = std::fs::read_to_string(&script_path).unwrap_or_default();
    let mut required_rules: Vec<String> = vec![
        "IP-CIDR,10.126.126.0/24,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.126.127.0/24,DIRECT,no-resolve".to_string(),
    ];
    for domain in DEFAULT_ET_DIRECT_DOMAINS {
        required_rules.push(format!("DOMAIN-SUFFIX,{domain},DIRECT"));
    }
    required_rules.extend([
        "PROCESS-NAME,wireguard.exe,DIRECT".to_string(),
        "PROCESS-NAME,easytier-core.exe,DIRECT".to_string(),
        "PROCESS-NAME,easytier-gui.exe,DIRECT".to_string(),
        "PROCESS-NAME,sunshine.exe,DIRECT".to_string(),
        "PROCESS-NAME,apollo.exe,DIRECT".to_string(),
        "PROCESS-NAME,Moonlight.exe,DIRECT".to_string(),
        "PROCESS-NAME,streamlink.exe,DIRECT".to_string(),
    ]);
    let already_has_all = required_rules.iter().all(|r| existing_script.contains(r.as_str()));
    if !already_has_all {
        if script_path.exists() {
            let _ = std::fs::copy(&script_path, profiles_dir.join("Script.js.streamlink.bak"));
        }
        let rules_js: Vec<String> = required_rules.iter().map(|r| format!("    \"{r}\"")).collect();
        let next_script = if existing_script.trim().is_empty() || !existing_script.contains("function main") {
            format!(
                "// StreamLink direct bypass rules\n\
                 function main(config, profileName) {{\n\
                 \x20 const slRules = [\n\
                 {}\n\
                 \x20 ];\n\
                 \x20 config.rules = [...slRules, ...(config.rules || []).filter(r => !slRules.includes(r))];\n\
                 \x20 return config;\n\
                 }}\n",
                rules_js.join(",\n")
            )
        } else {
            // Wrap existing main cleanly without breaking user rules or colliding with prior wrappers
            let mut prev_fn = "_prevStreamLinkMain".to_string();
            let mut idx = 2usize;
            while existing_script.contains(&prev_fn) {
                prev_fn = format!("_prevStreamLinkMain{idx}");
                idx += 1;
            }
            let renamed = existing_script.replacen("function main(", &format!("function {prev_fn}("), 1);
            format!(
                "{renamed}\n\
                 // StreamLink direct bypass wrapper\n\
                 function main(config, profileName) {{\n\
                 \x20 config = {prev_fn}(config, profileName);\n\
                 \x20 const slRules = [\n\
                 {}\n\
                 \x20 ];\n\
                 \x20 config.rules = [...slRules, ...(config.rules || []).filter(r => !slRules.includes(r))];\n\
                 \x20 return config;\n\
                 }}\n",
                rules_js.join(",\n")
            )
        };
        std::fs::write(&script_path, next_script.as_bytes()).map_err(|e| format!("Write Script.js failed: {e}"))?;
        changed.push("Script.js".to_string());
    }
    Ok(changed)
}

pub fn patch_local_clash_verge() -> Result<Vec<String>, String> {
    let Some(dir) = clash_verge_profiles_dir() else {
        return Ok(Vec::new());
    };
    patch_clash_verge_in_dir(&dir)
}

/// Escape a string for safe interpolation inside a PowerShell single-quoted literal `'...'`.
pub fn ps_escape_single_quoted(s: &str) -> String {
    s.replace('\'', "''")
}

pub fn ps_escape_path(p: &Path) -> String {
    ps_escape_single_quoted(&p.display().to_string())
}

fn core_audio_cs_snippet() -> &'static str {
    r#"
$cs = @'
using System;
using System.Runtime.InteropServices;
public static class SLCoreAudio {
    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] private class MMDeviceEnumeratorCom {}
    [ComImport, Guid("870AF99C-171D-4F9E-AF0D-E63DF40C2BC9")] private class PolicyConfigClientCom {}
    [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator { int EnumAudioEndpoints(int dataFlow, int stateMask, out IMMDeviceCollection devices); int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint); }
    [Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceCollection { int GetCount(out uint count); int Item(uint index, out IMMDevice device); }
    [Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice { int Activate(ref Guid iid, int clsCtx, IntPtr p, [MarshalAs(UnmanagedType.IUnknown)] out object i); int OpenPropertyStore(int a, out IPropertyStore props); int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id); }
    [StructLayout(LayoutKind.Sequential)] private struct PROPERTYKEY { public Guid fmtid; public uint pid; }
    [StructLayout(LayoutKind.Explicit)] private struct PROPVARIANT { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr p; }
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore { int GetCount(out uint count); int GetAt(uint i, out PROPERTYKEY key); int GetValue(ref PROPERTYKEY key, out PROPVARIANT val); }
    [Guid("F8679F50-850A-41CF-9C72-430F290290C8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPolicyConfig { int A(string id, IntPtr fmt); int B(string id, int d, IntPtr fmt); int C(string id); int D(string id, IntPtr e, IntPtr m); int E(string id, int d, IntPtr p1, IntPtr p2); int F(string id, IntPtr p); int G(string id, IntPtr m); int H(string id, IntPtr m); int I(string id, IntPtr k, IntPtr v); int J(string id, IntPtr k, IntPtr v); int SetDefaultEndpoint([MarshalAs(UnmanagedType.LPWStr)] string id, int role); int SetEndpointVisibility([MarshalAs(UnmanagedType.LPWStr)] string id, int v); }
    private static string Name(IMMDevice d) { IPropertyStore s; d.OpenPropertyStore(0, out s); var k = new PROPERTYKEY { fmtid = new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), pid = 14 }; PROPVARIANT v; s.GetValue(ref k, out v); return v.vt == 31 ? Marshal.PtrToStringUni(v.p) : ""; }
    public static string GetDefaultId(int flow) { try { var en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCom(); IMMDevice d; if (en.GetDefaultAudioEndpoint(flow, 0, out d) == 0 && d != null) { string id; d.GetId(out id); return id ?? ""; } } catch {} return ""; }
    public static string GetDefaultName(int flow) { try { var en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCom(); IMMDevice d; if (en.GetDefaultAudioEndpoint(flow, 0, out d) == 0 && d != null) return Name(d); } catch {} return ""; }
    public static bool HasMatch(int flow, string sub) { var en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCom(); IMMDeviceCollection col; en.EnumAudioEndpoints(flow, 1, out col); uint n; col.GetCount(out n); for (uint i = 0; i < n; i++) { IMMDevice d; col.Item(i, out d); string nm = Name(d); if (nm != null && nm.IndexOf(sub, StringComparison.OrdinalIgnoreCase) >= 0) return true; } return false; }
    public static void SetDefaultId(string id) { if (string.IsNullOrEmpty(id)) return; var pc = (IPolicyConfig)new PolicyConfigClientCom(); pc.SetDefaultEndpoint(id, 0); pc.SetDefaultEndpoint(id, 1); pc.SetDefaultEndpoint(id, 2); }
    public static bool SetDefaultMatch(int flow, string sub) { var en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCom(); IMMDeviceCollection col; en.EnumAudioEndpoints(flow, 1, out col); uint n; col.GetCount(out n); for (uint i = 0; i < n; i++) { IMMDevice d; col.Item(i, out d); string nm = Name(d); if (nm != null && nm.IndexOf(sub, StringComparison.OrdinalIgnoreCase) >= 0) { string id; d.GetId(out id); SetDefaultId(id); return true; } } return false; }
}
'@
Add-Type -TypeDefinition $cs
"#
}

/// Generate strictly ASCII PowerShell 5.1 Host provisioning script (no &&/||, UTF-8 no-BOM config writes).
pub fn build_host_provision_script(
    dl_dir: &Path,
    staging_dir: &Path,
    cfg: &AppConfig,
    streamlink_exe: &Path,
) -> String {
    let apollo_msi_exe = dl_dir.join("Apollo-0.4.6.exe");
    let wg_msi = dl_dir.join("wireguard-amd64-1.1.1.msi");
    let et_zip = dl_dir.join("easytier-windows-x86_64-v2.6.4.zip");
    let vb_zip = dl_dir.join("VBCABLE_Driver_Pack45.zip");
    let wg_stage = staging_dir.join("wg_v6.conf");
    let et_stage = staging_dir.join("et_config.toml");

    let apollo_esc = ps_escape_path(&apollo_msi_exe);
    let wg_msi_esc = ps_escape_path(&wg_msi);
    let et_zip_esc = ps_escape_path(&et_zip);
    let vb_zip_esc = ps_escape_path(&vb_zip);
    let wg_stage_esc = ps_escape_path(&wg_stage);
    let et_stage_esc = ps_escape_path(&et_stage);
    let wg_conf_dest = if cfg.wg_conf_path.trim().is_empty() {
        r"C:\Tools\WireGuard\wg_v6.conf"
    } else {
        cfg.wg_conf_path.trim()
    };
    let wg_conf_dest_esc = ps_escape_single_quoted(wg_conf_dest);
    let wg_iface = if cfg.wg_interface.trim().is_empty() {
        "wg_v6"
    } else {
        cfg.wg_interface.trim()
    };
    let wg_iface_esc = ps_escape_single_quoted(wg_iface);
    let et_dir = if cfg.et_dir.trim().is_empty() {
        r"C:\Tools\EasyTier"
    } else {
        cfg.et_dir.trim()
    };
    let et_dir_esc = ps_escape_single_quoted(et_dir);
    let helper_paths_stage = staging_dir.join("helper_paths.json");
    let owner_sid = crate::helper_service::get_current_user_sid();
    let helper_block = crate::helper_service::build_install_helper_ps_block(
        streamlink_exe,
        &helper_paths_stage,
        owner_sid.as_deref(),
    );

    let dd_opt = if cfg.host_display_mode == "keep_physical" {
        "ensure_primary"
    } else {
        "ensure_only_display"
    };
    let headless_val = if cfg.host_display_mode == "keep_physical" {
        "disabled"
    } else {
        "enabled"
    };

    let mic_block = if cfg.mic_enabled {
        format!(
            "{}\n\
$preRenderId = [SLCoreAudio]::GetDefaultId(0)\n\
$preRenderName = [SLCoreAudio]::GetDefaultName(0)\n\
if (-not [SLCoreAudio]::HasMatch(1, 'CABLE Output')) {{\n\
    $vbZip = '{}'\n\
    $vbDir = 'C:\\Tools\\VBCABLE'\n\
    if (Test-Path $vbZip) {{\n\
        New-Item -ItemType Directory -Force -Path $vbDir | Out-Null\n\
        Expand-Archive -Force $vbZip $vbDir\n\
        $vbExe = Join-Path $vbDir 'VBCABLE_Setup_x64.exe'\n\
        if (Test-Path $vbExe) {{\n\
            Start-Process -FilePath $vbExe -ArgumentList '-i','-h' -WorkingDirectory $vbDir -Wait\n\
            Start-Sleep -Seconds 3\n\
        }}\n\
    }}\n\
}}\n\
$vbReg = 'HKLM:\\SOFTWARE\\VB-Audio\\Cable'\n\
if (Test-Path $vbReg) {{\n\
    Set-ItemProperty -Path $vbReg -Name 'VBAudioCableWDM_Latency' -Type DWord -Value 2048\n\
    Get-PnpDevice -Class MEDIA -EA 0 | Where-Object {{ $_.FriendlyName -like '*VB-Audio Virtual Cable*' }} | ForEach-Object {{\n\
        Disable-PnpDevice -InstanceId $_.InstanceId -Confirm:$false -EA 0\n\
        Start-Sleep -Seconds 1\n\
        Enable-PnpDevice -InstanceId $_.InstanceId -Confirm:$false -EA 0\n\
    }}\n\
    Start-Sleep -Seconds 2\n\
}}\n\
for ($i = 0; $i -lt 5; $i++) {{ if ([SLCoreAudio]::SetDefaultMatch(1, 'CABLE Output')) {{ break }}; Start-Sleep -Seconds 1 }}\n\
$curRender = [SLCoreAudio]::GetDefaultName(0)\n\
if ($curRender -match 'CABLE|VB-Audio' -or -not $curRender) {{\n\
    if ($preRenderId -and $preRenderName -notmatch 'CABLE') {{ [SLCoreAudio]::SetDefaultId($preRenderId) }} else {{ [SLCoreAudio]::SetDefaultMatch(0, 'Steam Streaming Speakers') | Out-Null }}\n\
}}\n\
Remove-NetFirewallRule -DisplayName 'StreamSync-Mic-UDP-{}' -EA 0\n\
New-NetFirewallRule -DisplayName 'StreamSync-Mic-UDP-{}' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {} -RemoteAddress @('10.126.127.0/24','10.126.126.0/24') -Profile Any | Out-Null\n",
            core_audio_cs_snippet(),
            vb_zip_esc,
            cfg.mic_port,
            cfg.mic_port,
            cfg.mic_port
        )
    } else {
        String::new()
    };

    let apollo_fw_block = stream_firewall_script("host", &cfg.network_mode);

    format!(
        "$ErrorActionPreference = 'Continue'\n\
# 1. Apollo Host\n\
$apolloBin = (Get-ChildItem 'C:\\Program Files\\Apollo','C:\\Program Files\\Sunshine' -Filter '*.exe' -EA 0 | Where-Object {{ $_.Name -in @('sunshine.exe','apollo.exe') }} | Select-Object -First 1).FullName\n\
if (-not $apolloBin -and (Test-Path '{apollo_esc}')) {{\n\
    Start-Process -FilePath '{apollo_esc}' -ArgumentList '/S' -Wait\n\
    Start-Sleep -Seconds 3\n\
    $apolloBin = (Get-ChildItem 'C:\\Program Files\\Apollo','C:\\Program Files\\Sunshine' -Filter '*.exe' -EA 0 | Where-Object {{ $_.Name -in @('sunshine.exe','apollo.exe') }} | Select-Object -First 1).FullName\n\
}}\n\
$apCfg = 'C:\\Program Files\\Apollo\\config\\sunshine.conf'\n\
$apDir = Split-Path -Parent $apCfg\n\
if (Test-Path 'C:\\Program Files\\Apollo') {{ New-Item -ItemType Directory -Force -Path $apDir | Out-Null }}\n\
if (Test-Path $apDir) {{\n\
    $raw = if (Test-Path $apCfg) {{ Get-Content $apCfg -Raw -Encoding UTF8 }} else {{ '' }}\n\
    if ($null -eq $raw) {{ $raw = '' }}\n\
    $pairs = @{{ 'dd_configuration_option' = '{dd_opt}'; 'headless_mode' = '{headless_val}' }}\n\
    foreach ($k in $pairs.Keys) {{\n\
        $v = $pairs[$k]\n\
        if ($raw -match \"(?m)^$k\\s*=\") {{ $raw = [regex]::Replace($raw, \"(?m)^$k\\s*=.*$\", \"$k = $v\") }} else {{ $raw = $raw.TrimEnd() + \"`n$k = $v`n\" }}\n\
    }}\n\
    [System.IO.File]::WriteAllText($apCfg, $raw.Replace(\"`r`n\", \"`n\"), (New-Object System.Text.UTF8Encoding $false))\n\
}}\n\
Get-Service | Where-Object {{ $_.Name -match 'apollo|sunshine' }} | ForEach-Object {{ Restart-Service $_.Name -Force -EA 0 }}\n\
\n\
# 2. Firewall Isolation\n\
{apollo_fw_block}\
Remove-NetFirewallRule -DisplayName 'StreamSync-VLAN-TCP-{sync_port}' -EA 0\n\
New-NetFirewallRule -DisplayName 'StreamSync-VLAN-TCP-{sync_port}' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {sync_port} -RemoteAddress @('10.126.126.0/24','10.126.127.0/24') -Profile Any | Out-Null\n\
\n\
# 3. WireGuard Tunnel\n\
$wgExe = 'C:\\Program Files\\WireGuard\\wireguard.exe'\n\
if (-not (Test-Path $wgExe) -and (Test-Path '{wg_msi_esc}')) {{\n\
    Start-Process msiexec.exe -ArgumentList '/i','\"{wg_msi_esc}\"','/qn','DO_NOT_LAUNCH=1' -Wait\n\
    Start-Sleep -Seconds 2\n\
}}\n\
$wgConfDest = '{wg_conf_dest_esc}'\n\
$wgDir = Split-Path -Parent $wgConfDest\n\
if ($wgDir) {{ New-Item -ItemType Directory -Force -Path $wgDir | Out-Null }}\n\
Copy-Item '{wg_stage_esc}' $wgConfDest -Force\n\
Remove-NetFirewallRule -DisplayName 'WireGuard-UDP-{wg_port}' -EA 0\n\
New-NetFirewallRule -DisplayName 'WireGuard-UDP-{wg_port}' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {wg_port} -Profile Any | Out-Null\n\
Remove-NetFirewallRule -DisplayName 'WireGuard-VLAN-ICMP' -EA 0\n\
New-NetFirewallRule -DisplayName 'WireGuard-VLAN-ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -RemoteAddress '10.126.127.0/24' -Profile Any | Out-Null\n\
if (Test-Path $wgExe) {{\n\
    if (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0) {{\n\
        & $wgExe /uninstalltunnelservice '{wg_iface_esc}' 2>&1 | Out-Null\n\
        $global:LASTEXITCODE = 0\n\
        for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
        Start-Sleep -Seconds 1\n\
    }}\n\
    & $wgExe /installtunnelservice $wgConfDest\n\
    Start-Sleep -Seconds 2\n\
}}\n\
\n\
# 4. EasyTier Control Tunnel\n\
$etDir = '{et_dir_esc}'\n\
New-Item -ItemType Directory -Force -Path $etDir | Out-Null\n\
if (-not (Test-Path (Join-Path $etDir 'easytier-core.exe')) -and (Test-Path '{et_zip_esc}')) {{\n\
    Expand-Archive -Force '{et_zip_esc}' (Join-Path $etDir '_tmp')\n\
    Get-ChildItem (Join-Path $etDir '_tmp') -Recurse -File | Copy-Item -Destination $etDir -Force\n\
    Remove-Item -Recurse -Force (Join-Path $etDir '_tmp')\n\
}}\n\
Copy-Item '{et_stage_esc}' (Join-Path $etDir 'config.toml') -Force\n\
foreach ($r in @('EasyTier-UDP-11010','EasyTier-TCP-11010','EasyTier-Core-In','EasyTier-VLAN-ICMP')) {{ Remove-NetFirewallRule -DisplayName $r -EA 0 }}\n\
New-NetFirewallRule -DisplayName 'EasyTier-UDP-11010' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 11010 -Profile Any | Out-Null\n\
New-NetFirewallRule -DisplayName 'EasyTier-TCP-11010' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 11010 -Profile Any | Out-Null\n\
New-NetFirewallRule -DisplayName 'EasyTier-Core-In' -Direction Inbound -Action Allow -Program (Join-Path $etDir 'easytier-core.exe') -Profile Any | Out-Null\n\
New-NetFirewallRule -DisplayName 'EasyTier-VLAN-ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -RemoteAddress '10.126.126.0/24' -Profile Any | Out-Null\n\
$etCli = Join-Path $etDir 'easytier-cli.exe'\n\
$etCore = Join-Path $etDir 'easytier-core.exe'\n\
if ((-not (Test-Path $etCli)) -or (-not (Test-Path $etCore))) {{\n\
    throw \"EasyTier binaries not found in $etDir\"\n\
}}\n\
Get-Service | Where-Object {{ $_.Name -match 'easytier' }} | ForEach-Object {{ Stop-Service $_.Name -Force -EA 0 }}\n\
& $etCli service stop 2>&1 | Out-Null\n\
& $etCli service uninstall 2>&1 | Out-Null\n\
Get-Process -Name 'easytier-core' -EA 0 | Stop-Process -Force -EA 0\n\
$global:LASTEXITCODE = 0\n\
for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'easytier' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service install --core-path $etCore --service-work-dir $etDir -- -c (Join-Path $etDir 'config.toml')\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service install failed (exit $LASTEXITCODE)\" }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service start\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service start failed (exit $LASTEXITCODE)\" }}\n\
\n\
# 5. Virtual Mic (Optional)\n\
{mic_block}\n\
# 6. Retire Legacy Python StreamSync Tasks\n\
foreach ($oldTask in @('StreamSyncHost','StreamSyncClient','StreamLinkAutoStart')) {{\n\
    Stop-ScheduledTask -TaskName $oldTask -EA 0\n\
    Unregister-ScheduledTask -TaskName $oldTask -Confirm:$false -EA 0\n\
}}\n\
Get-CimInstance Win32_Process -EA 0 | Where-Object {{ ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and $_.CommandLine -like '*stream_sync.py*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -EA 0 }}\n\
$global:LASTEXITCODE = 0\n\
\n\
# 7. Install Zero-UAC Local Helper Service\n\
{helper_block}\n\
$global:LASTEXITCODE = 0\n\
Write-Host 'STREAMLINK_HOST_PROVISION_OK'\n",
        sync_port = cfg.sync_port,
        wg_port = cfg.wg_port,
    )
}

/// Generate strictly ASCII PowerShell 5.1 Client provisioning script.
pub fn build_client_provision_script(
    dl_dir: &Path,
    staging_dir: &Path,
    cfg: &AppConfig,
    streamlink_exe: &Path,
) -> String {
    let ml_exe = dl_dir.join("MoonlightSetup-6.2.0.exe");
    let wg_msi = dl_dir.join("wireguard-amd64-1.1.1.msi");
    let et_zip = dl_dir.join("easytier-windows-x86_64-v2.6.4.zip");
    let wg_stage = staging_dir.join("wg_v6.conf");
    let et_stage = staging_dir.join("et_config.toml");

    let ml_esc = ps_escape_path(&ml_exe);
    let wg_msi_esc = ps_escape_path(&wg_msi);
    let et_zip_esc = ps_escape_path(&et_zip);
    let wg_stage_esc = ps_escape_path(&wg_stage);
    let et_stage_esc = ps_escape_path(&et_stage);
    let wg_conf_dest = if cfg.wg_conf_path.trim().is_empty() {
        r"C:\Tools\WireGuard\wg_v6.conf"
    } else {
        cfg.wg_conf_path.trim()
    };
    let wg_conf_dest_esc = ps_escape_single_quoted(wg_conf_dest);
    let wg_iface = if cfg.wg_interface.trim().is_empty() {
        "wg_v6"
    } else {
        cfg.wg_interface.trim()
    };
    let wg_iface_esc = ps_escape_single_quoted(wg_iface);
    let et_dir = if cfg.et_dir.trim().is_empty() {
        r"C:\Tools\EasyTier"
    } else {
        cfg.et_dir.trim()
    };
    let et_dir_esc = ps_escape_single_quoted(et_dir);
    let client_fw = stream_firewall_script("client", &cfg.network_mode);
    let helper_paths_stage = staging_dir.join("helper_paths.json");
    let owner_sid = crate::helper_service::get_current_user_sid();
    let helper_block = crate::helper_service::build_install_helper_ps_block(
        streamlink_exe,
        &helper_paths_stage,
        owner_sid.as_deref(),
    );

    format!(
        "$ErrorActionPreference = 'Continue'\n\
# 1. Disable temporary IPv6 privacy rotation so permanent global IPv6 stays stable\n\
netsh interface ipv6 set privacy state=disabled 2>&1 | Out-Null\n\
$global:LASTEXITCODE = 0\n\
\n\
# 2. Moonlight Client\n\
$mlBin = 'C:\\Program Files\\Moonlight Game Streaming\\Moonlight.exe'\n\
if (-not (Test-Path $mlBin) -and (Test-Path '{ml_esc}')) {{\n\
    Start-Process -FilePath '{ml_esc}' -ArgumentList '/install','/quiet','/norestart' -Wait\n\
    Start-Sleep -Seconds 2\n\
}}\n\
\n\
# 3. WireGuard Tunnel\n\
$wgExe = 'C:\\Program Files\\WireGuard\\wireguard.exe'\n\
if (-not (Test-Path $wgExe) -and (Test-Path '{wg_msi_esc}')) {{\n\
    Start-Process msiexec.exe -ArgumentList '/i','\"{wg_msi_esc}\"','/qn','DO_NOT_LAUNCH=1' -Wait\n\
    Start-Sleep -Seconds 2\n\
}}\n\
$wgConfDest = '{wg_conf_dest_esc}'\n\
$wgDir = Split-Path -Parent $wgConfDest\n\
if ($wgDir) {{ New-Item -ItemType Directory -Force -Path $wgDir | Out-Null }}\n\
Copy-Item '{wg_stage_esc}' $wgConfDest -Force\n\
Remove-NetFirewallRule -DisplayName 'WireGuard-UDP-{wg_port}' -EA 0\n\
New-NetFirewallRule -DisplayName 'WireGuard-UDP-{wg_port}' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {wg_port} -Profile Any | Out-Null\n\
if (Test-Path $wgExe) {{\n\
    if (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0) {{\n\
        & $wgExe /uninstalltunnelservice '{wg_iface_esc}' 2>&1 | Out-Null\n\
        $global:LASTEXITCODE = 0\n\
        for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
        Start-Sleep -Seconds 1\n\
    }}\n\
    & $wgExe /installtunnelservice $wgConfDest\n\
    Start-Sleep -Seconds 2\n\
}}\n\
\n\
# 4. EasyTier Control Tunnel\n\
$etDir = '{et_dir_esc}'\n\
New-Item -ItemType Directory -Force -Path $etDir | Out-Null\n\
if (-not (Test-Path (Join-Path $etDir 'easytier-core.exe')) -and (Test-Path '{et_zip_esc}')) {{\n\
    Expand-Archive -Force '{et_zip_esc}' (Join-Path $etDir '_tmp')\n\
    Get-ChildItem (Join-Path $etDir '_tmp') -Recurse -File | Copy-Item -Destination $etDir -Force\n\
    Remove-Item -Recurse -Force (Join-Path $etDir '_tmp')\n\
}}\n\
Copy-Item '{et_stage_esc}' (Join-Path $etDir 'config.toml') -Force\n\
foreach ($r in @('EasyTier-UDP-11010','EasyTier-TCP-11010','EasyTier-Core-In')) {{ Remove-NetFirewallRule -DisplayName $r -EA 0 }}\n\
New-NetFirewallRule -DisplayName 'EasyTier-UDP-11010' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 11010 -Profile Any | Out-Null\n\
New-NetFirewallRule -DisplayName 'EasyTier-TCP-11010' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 11010 -Profile Any | Out-Null\n\
New-NetFirewallRule -DisplayName 'EasyTier-Core-In' -Direction Inbound -Action Allow -Program (Join-Path $etDir 'easytier-core.exe') -Profile Any | Out-Null\n\
$etCli = Join-Path $etDir 'easytier-cli.exe'\n\
$etCore = Join-Path $etDir 'easytier-core.exe'\n\
if ((-not (Test-Path $etCli)) -or (-not (Test-Path $etCore))) {{\n\
    throw \"EasyTier binaries not found in $etDir\"\n\
}}\n\
Get-Service | Where-Object {{ $_.Name -match 'easytier' }} | ForEach-Object {{ Stop-Service $_.Name -Force -EA 0 }}\n\
& $etCli service stop 2>&1 | Out-Null\n\
& $etCli service uninstall 2>&1 | Out-Null\n\
Get-Process -Name 'easytier-core' -EA 0 | Stop-Process -Force -EA 0\n\
$global:LASTEXITCODE = 0\n\
for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'easytier' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service install --core-path $etCore --service-work-dir $etDir -- -c (Join-Path $etDir 'config.toml')\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service install failed (exit $LASTEXITCODE)\" }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service start\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service start failed (exit $LASTEXITCODE)\" }}\n\
\n\
# 5. Retire Legacy Python StreamSync Tasks\n\
foreach ($oldTask in @('StreamSyncHost','StreamSyncClient','StreamLinkAutoStart')) {{\n\
    Stop-ScheduledTask -TaskName $oldTask -EA 0\n\
    Unregister-ScheduledTask -TaskName $oldTask -Confirm:$false -EA 0\n\
}}\n\
Get-CimInstance Win32_Process -EA 0 | Where-Object {{ ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and $_.CommandLine -like '*stream_sync.py*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -EA 0 }}\n\
$global:LASTEXITCODE = 0\n\
\n\
# 6. Install Zero-UAC Local Helper Service\n\
{client_fw}\n\
{helper_block}\n\
$global:LASTEXITCODE = 0\n\
Write-Host 'STREAMLINK_CLIENT_PROVISION_OK'\n",
        wg_port = cfg.wg_port,
    )
}

/// Generate strictly ASCII PowerShell 5.1 lightweight re-apply script for refreshing Host Link Code
/// (updates wg_v6.conf & EasyTier config.toml and restarts both Windows services without redownloading anything).
pub fn build_host_reapply_script(staging_dir: &Path, cfg: &AppConfig) -> String {
    let host_fw = stream_firewall_script("host", &cfg.network_mode);
    let wg_stage = staging_dir.join("wg_v6.conf");
    let et_stage = staging_dir.join("et_config.toml");

    let wg_stage_esc = ps_escape_path(&wg_stage);
    let et_stage_esc = ps_escape_path(&et_stage);
    let wg_conf_dest = if cfg.wg_conf_path.trim().is_empty() {
        r"C:\Tools\WireGuard\wg_v6.conf"
    } else {
        cfg.wg_conf_path.trim()
    };
    let wg_conf_dest_esc = ps_escape_single_quoted(wg_conf_dest);
    let wg_iface = if cfg.wg_interface.trim().is_empty() {
        "wg_v6"
    } else {
        cfg.wg_interface.trim()
    };
    let wg_iface_esc = ps_escape_single_quoted(wg_iface);
    let et_dir = if cfg.et_dir.trim().is_empty() {
        r"C:\Tools\EasyTier"
    } else {
        cfg.et_dir.trim()
    };
    let et_dir_esc = ps_escape_single_quoted(et_dir);

    format!(
        "$ErrorActionPreference = 'Continue'\n\
# 1. Re-apply WireGuard Host config and restart tunnel service\n\
$wgConfDest = '{wg_conf_dest_esc}'\n\
$wgDir = Split-Path -Parent $wgConfDest\n\
if ($wgDir) {{ New-Item -ItemType Directory -Force -Path $wgDir -ErrorAction Stop | Out-Null }}\n\
Copy-Item '{wg_stage_esc}' $wgConfDest -Force -ErrorAction Stop\n\
$wgExe = 'C:\\Program Files\\WireGuard\\wireguard.exe'\n\
if (Test-Path $wgExe) {{\n\
    if (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0) {{\n\
        & $wgExe /uninstalltunnelservice '{wg_iface_esc}' 2>&1 | Out-Null\n\
        $global:LASTEXITCODE = 0\n\
        for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'WireGuardTunnel${wg_iface_esc}' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
        Start-Sleep -Seconds 1\n\
    }}\n\
    & $wgExe /installtunnelservice $wgConfDest\n\
    if ($LASTEXITCODE -ne 0) {{ throw \"WireGuard tunnel service reinstall failed (exit $LASTEXITCODE)\" }}\n\
    Start-Sleep -Seconds 2\n\
}}\n\
\n\
# 2. Re-apply EasyTier Host config and restart service\n\
$etDir = '{et_dir_esc}'\n\
New-Item -ItemType Directory -Force -Path $etDir -ErrorAction Stop | Out-Null\n\
Copy-Item '{et_stage_esc}' (Join-Path $etDir 'config.toml') -Force -ErrorAction Stop\n\
$etCli = Join-Path $etDir 'easytier-cli.exe'\n\
$etCore = Join-Path $etDir 'easytier-core.exe'\n\
if ((-not (Test-Path $etCli)) -or (-not (Test-Path $etCore))) {{\n\
    throw \"EasyTier binaries not found in $etDir\"\n\
}}\n\
Get-Service | Where-Object {{ $_.Name -match 'easytier' }} | ForEach-Object {{ Stop-Service $_.Name -Force -EA 0 }}\n\
& $etCli service stop 2>&1 | Out-Null\n\
& $etCli service uninstall 2>&1 | Out-Null\n\
Get-Process -Name 'easytier-core' -EA 0 | Stop-Process -Force -EA 0\n\
$global:LASTEXITCODE = 0\n\
for ($w = 0; $w -lt 10; $w++) {{ if (-not (Get-Service 'easytier' -EA 0)) {{ break }}; Start-Sleep -Milliseconds 500 }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service install --core-path $etCore --service-work-dir $etDir -- -c (Join-Path $etDir 'config.toml')\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service reinstall failed (exit $LASTEXITCODE)\" }}\n\
Start-Sleep -Seconds 1\n\
& $etCli service start\n\
if ($LASTEXITCODE -ne 0) {{ throw \"EasyTier service start failed (exit $LASTEXITCODE)\" }}\n\
\n\
# 3. Retire Legacy Python StreamSync Tasks so StreamLink owns ports 51821/51822\n\
foreach ($oldTask in @('StreamSyncHost','StreamSyncClient')) {{\n\
    Stop-ScheduledTask -TaskName $oldTask -EA 0\n\
    Unregister-ScheduledTask -TaskName $oldTask -Confirm:$false -EA 0\n\
}}\n\
Get-CimInstance Win32_Process -EA 0 | Where-Object {{ ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and $_.CommandLine -like '*stream_sync.py*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -EA 0 }}\n\
$global:LASTEXITCODE = 0\n\
{host_fw}\n\
Write-Host 'STREAMLINK_HOST_REAPPLY_OK'\n"
    )
}

pub fn reapply_host_tunnels_elevated(cfg: &AppConfig) -> Result<(), String> {
    let stage_dir = streamlink_data_dir().join("staging");
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    let wg_conf = render_wg_host_conf(
        &cfg.wg_privkey,
        &cfg.peer_wg_pubkey,
        &cfg.wg_psk,
        cfg.wg_port,
        None,
    );
    std::fs::write(stage_dir.join("wg_v6.conf"), wg_conf.as_bytes())
        .map_err(|e| format!("写入暂存 wg_v6.conf 失败: {e}"))?;

    let et_conf = render_easytier_conf(
        &cfg.display_name,
        "10.126.126.1/24",
        &cfg.et_network_name,
        &cfg.et_network_secret,
        "",
        "",
        &cfg.custom_et_peers,
    );
    std::fs::write(stage_dir.join("et_config.toml"), et_conf.as_bytes())
        .map_err(|e| format!("写入暂存 et_config.toml 失败: {e}"))?;

    let ps_txt = build_host_reapply_script(&stage_dir, cfg);
    let ps1_path = stage_dir.join("reapply_host.ps1");
    let marker = stage_dir.join("reapply_host.done");
    std::fs::write(&ps1_path, ps_txt.as_bytes())
        .map_err(|e| format!("写入重应用脚本失败: {e}"))?;

    run_elevated_powershell_and_wait(&ps1_path, &marker, "REAPPLY_OK")
}

pub fn run_elevated_powershell_and_wait(ps1_path: &Path, marker_file: &Path, marker_token: &str) -> Result<(), String> {
    let _ = std::fs::remove_file(marker_file);
    let wrapper_path = ps1_path.with_extension("run.ps1");
    let ps1_esc = ps_escape_path(ps1_path);
    let marker_esc = ps_escape_path(marker_file);
    let token_esc = ps_escape_single_quoted(marker_token);
    let wrapped = format!(
        "$ErrorActionPreference = 'Continue'\n\
         $global:LASTEXITCODE = 0\n\
         try {{\n\
         \x20   & '{ps1_esc}'\n\
         \x20   if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {{\n\
         \x20       throw \"Script exited with code $LASTEXITCODE\"\n\
         \x20   }}\n\
         \x20   [System.IO.File]::WriteAllText('{marker_esc}', '{token_esc}', (New-Object System.Text.UTF8Encoding $false))\n\
         }} catch {{\n\
         \x20   $errMsg = 'ERR:' + $_.Exception.Message\n\
         \x20   [System.IO.File]::WriteAllText('{marker_esc}', $errMsg, (New-Object System.Text.UTF8Encoding $false))\n\
         \x20   Write-Error $errMsg\n\
         \x20   exit 1\n\
         }}\n"
    );
    std::fs::write(&wrapper_path, wrapped.as_bytes()).map_err(|e| e.to_string())?;

    if crate::win32_media::is_admin() {
        let out = Command::new("powershell.exe")
            .env_remove("PSModulePath")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&wrapper_path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
        let marker_content = std::fs::read_to_string(marker_file).unwrap_or_default();
        if let Some(err) = marker_content.strip_prefix("ERR:") {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!("管理员脚本执行失败: {}", err.trim())
            } else {
                format!("管理员脚本执行失败: {} ({stderr})", err.trim())
            });
        }
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(format!(
                "管理员脚本返回非零退出码 ({:?}): {}",
                out.status.code(),
                detail
            ));
        }
        if marker_content.trim() == marker_token {
            return Ok(());
        }
        return Err("管理员脚本执行完成但未检测到成功标记".to_string());
    }

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = "powershell.exe\0".encode_utf16().collect();
    let args = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"\0",
        wrapper_path.display()
    );
    let args_w: Vec<u16> = args.encode_utf16().collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            args_w.as_ptr(),
            std::ptr::null(),
            0, // SW_HIDE
        )
    } as isize;
    if rc <= 32 {
        return Err("未获得管理员权限或用户取消了授权".to_string());
    }
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(240) {
        if let Ok(content) = std::fs::read_to_string(marker_file) {
            if let Some(err) = content.strip_prefix("ERR:") {
                return Err(format!("管理员脚本执行失败: {}", err.trim()));
            }
            if content.trim() == marker_token {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    Err("部署超时（请检查是否有安装程序窗口等待确认）".to_string())
}

pub fn has_easytier_binaries_in_dir(dir: &Path) -> bool {
    dir.join("easytier-cli.exe").exists() && dir.join("easytier-core.exe").exists()
}

pub fn resolve_easytier_dir(preferred: &str) -> String {
    let trimmed = preferred.trim();
    if !trimmed.is_empty() && has_easytier_binaries_in_dir(Path::new(trimmed)) {
        return trimmed.to_string();
    }
    if let Some(cli) = crate::network_probe::find_easytier_cli() {
        if let Some(parent) = cli.parent() {
            if has_easytier_binaries_in_dir(parent) {
                return parent.to_string_lossy().to_string();
            }
        }
    }
    if trimmed.is_empty() {
        r"C:\Tools\EasyTier".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn prepare_host_config(opts: &HostSetupOptions) -> Result<AppConfig, String> {
    let (host_priv, host_pub) = generate_wg_keypair();
    let (cli_priv, cli_pub) = generate_wg_keypair();
    let psk = generate_psk();
    let sync_token = generate_hex_secret(16);
    let et_name = format!("sl-{}", generate_hex_secret(4));
    let et_secret = generate_hex_secret(10);

    let local_v6 = get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
    let local_v4 = get_outbound_local_ipv4("223.5.5.5").unwrap_or_default();
    let pub_v4 = fetch_direct_public_ip(false);
    let pub_v6 = {
        let p6 = fetch_direct_public_ip(true);
        if p6.is_empty() { local_v6 } else { p6 }
    };
    let usable_v4 = if !pub_v4.is_empty() && pub_v4 == local_v4 {
        pub_v4
    } else if local_v4
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv4() && crate::link_code::is_global_ip(ip))
        .unwrap_or(false)
    {
        local_v4.clone()
    } else {
        String::new()
    };

    let et_peers = if opts.network_mode == "direct" {
        Vec::new()
    } else if !opts.custom_et_peers.is_empty() {
        let migrated = migrate_et_peers(opts.custom_et_peers.clone());
        if migrated.is_empty() {
            DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect()
        } else {
            migrated
        }
    } else {
        DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect()
    };

    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "StreamLink-Host".to_string());
    let payload = LinkCodePayload {
        v: 1,
        host_name: host_name.clone(),
        network_mode: opts.network_mode.clone(),
        host_ipv4: usable_v4.clone(),
        host_ipv6: pub_v6.clone(),
        wg_port: 51820,
        host_wg_pub: host_pub.clone(),
        client_wg_priv: cli_priv,
        client_wg_pub: cli_pub.clone(),
        wg_psk: psk.clone(),
        et_name: et_name.clone(),
        et_secret: et_secret.clone(),
        sync_port: 51821,
        sync_token: sync_token.clone(),
        mic_port: 51822,
        mic_enabled: opts.mic_enabled,
        et_peers: et_peers.clone(),
        signaling_url: opts.signaling_url.trim().to_string(),
    };
    let code = encode_link_code(&payload)?;

    let mut cfg = AppConfig::default();
    cfg.mode = "host".to_string();
    cfg.display_name = host_name;
    cfg.network_mode = opts.network_mode.clone();
    cfg.host_display_mode = opts.host_display_mode.clone();
    cfg.link_code = code;
    cfg.wg_privkey = host_priv;
    cfg.wg_pubkey = host_pub;
    cfg.peer_wg_pubkey = cli_pub;
    cfg.wg_psk = psk;
    cfg.et_dir = resolve_easytier_dir(&cfg.et_dir);
    cfg.et_network_name = et_name;
    cfg.et_network_secret = et_secret;
    cfg.custom_et_peers = et_peers;
    cfg.sync_token = sync_token;
    cfg.host_ipv4_fallback = usable_v4;
    cfg.host_ipv6_probe = pub_v6;
    cfg.mic_enabled = opts.mic_enabled;
    cfg.auto_start = opts.auto_start;
    cfg.signaling_url = opts.signaling_url.trim().to_string();
    Ok(cfg)
}

/// Fast Host config regeneration for refreshing the Link Code (< 5 ms).
/// Uses local routing-table socket queries + cached probe/existing IPs instead of blocking external HTTP calls.
pub fn prepare_host_config_fast(
    opts: &HostSetupOptions,
    cached_probe: &crate::models::EnvProbeReport,
    existing: &AppConfig,
) -> Result<AppConfig, String> {
    let (host_priv, host_pub) = generate_wg_keypair();
    let (cli_priv, cli_pub) = generate_wg_keypair();
    let psk = generate_psk();
    let sync_token = generate_hex_secret(16);
    let et_name = format!("sl-{}", generate_hex_secret(4));
    let et_secret = generate_hex_secret(10);

    let local_v6 = get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
    let local_v4 = get_outbound_local_ipv4("223.5.5.5").unwrap_or_default();

    let pub_v6 = if !local_v6.is_empty() {
        local_v6
    } else if !cached_probe.public_ipv6.trim().is_empty() {
        cached_probe.public_ipv6.trim().to_string()
    } else {
        existing.host_ipv6_probe.trim().to_string()
    };

    let local_v4_is_global = local_v4
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv4() && crate::link_code::is_global_ip(ip))
        .unwrap_or(false);
    let usable_v4 = if local_v4_is_global {
        local_v4.clone()
    } else if !cached_probe.public_ipv4.trim().is_empty()
        && cached_probe.public_ipv4.trim() == local_v4
    {
        cached_probe.public_ipv4.trim().to_string()
    } else if !existing.host_ipv4_fallback.trim().is_empty()
        && existing.host_ipv4_fallback.trim() == local_v4
    {
        existing.host_ipv4_fallback.trim().to_string()
    } else {
        String::new()
    };

    let et_peers = if opts.network_mode == "direct" {
        Vec::new()
    } else if !opts.custom_et_peers.is_empty() {
        let migrated = migrate_et_peers(opts.custom_et_peers.clone());
        if migrated.is_empty() {
            DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect()
        } else {
            migrated
        }
    } else {
        DEFAULT_PUBLIC_ET_PEERS.iter().map(|s| s.to_string()).collect()
    };

    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "StreamLink-Host".to_string());
    let payload = LinkCodePayload {
        v: 1,
        host_name: host_name.clone(),
        network_mode: opts.network_mode.clone(),
        host_ipv4: usable_v4.clone(),
        host_ipv6: pub_v6.clone(),
        wg_port: 51820,
        host_wg_pub: host_pub.clone(),
        client_wg_priv: cli_priv,
        client_wg_pub: cli_pub.clone(),
        wg_psk: psk.clone(),
        et_name: et_name.clone(),
        et_secret: et_secret.clone(),
        sync_port: 51821,
        sync_token: sync_token.clone(),
        mic_port: 51822,
        mic_enabled: opts.mic_enabled,
        et_peers: et_peers.clone(),
        signaling_url: opts.signaling_url.trim().to_string(),
    };
    let code = encode_link_code(&payload)?;

    let mut cfg = AppConfig::default();
    cfg.mode = "host".to_string();
    cfg.display_name = host_name;
    cfg.network_mode = opts.network_mode.clone();
    cfg.host_display_mode = opts.host_display_mode.clone();
    cfg.link_code = code;
    cfg.wg_privkey = host_priv;
    cfg.wg_pubkey = host_pub;
    cfg.peer_wg_pubkey = cli_pub;
    cfg.wg_psk = psk;
    cfg.et_dir = resolve_easytier_dir(&existing.et_dir);
    cfg.et_network_name = et_name;
    cfg.et_network_secret = et_secret;
    cfg.custom_et_peers = et_peers;
    cfg.sync_token = sync_token;
    cfg.host_ipv4_fallback = usable_v4;
    cfg.host_ipv6_probe = pub_v6;
    cfg.mic_enabled = opts.mic_enabled;
    cfg.auto_start = opts.auto_start;
    cfg.signaling_url = opts.signaling_url.trim().to_string();
    Ok(cfg)
}

pub fn prepare_client_config(opts: &ClientSetupOptions) -> Result<AppConfig, String> {
    let p = decode_link_code(&opts.link_code)?;
    let mut cfg = AppConfig::default();
    cfg.mode = "client".to_string();
    cfg.display_name = p.host_name;
    cfg.network_mode = p.network_mode.clone();
    cfg.link_code = opts.link_code.trim().to_string();
    cfg.wg_privkey = p.client_wg_priv;
    cfg.wg_pubkey = p.client_wg_pub;
    cfg.peer_wg_pubkey = p.host_wg_pub;
    cfg.wg_psk = p.wg_psk;
    cfg.wg_port = p.wg_port;
    cfg.et_dir = resolve_easytier_dir(&cfg.et_dir);
    cfg.et_network_name = p.et_name;
    cfg.et_network_secret = p.et_secret;
    cfg.custom_et_peers = if p.network_mode == "direct" {
        Vec::new()
    } else {
        migrate_et_peers(p.et_peers)
    };
    cfg.sync_port = p.sync_port;
    cfg.sync_token = p.sync_token;
    cfg.mic_port = p.mic_port;
    cfg.mic_enabled = opts.mic_enabled && p.mic_enabled;
    cfg.host_ipv4_fallback = p.host_ipv4;
    cfg.host_ipv6_probe = p.host_ipv6;
    cfg.signaling_url = p.signaling_url;
    cfg.auto_start = opts.auto_start;
    Ok(cfg)
}

pub async fn run_host_setup_pipeline(
    opts: HostSetupOptions,
    emit: impl Fn(ProvisionProgress) + Send + Sync,
) -> Result<AppConfig, String> {
    let total = 4u8;
    emit(ProvisionProgress { step: 1, total, message: "正在生成加密密钥并探测公网出口...".into(), done: false, error: None });
    let cfg = tokio::task::spawn_blocking(move || prepare_host_config(&opts))
        .await
        .map_err(|e| e.to_string())??;

    let data_dir = streamlink_data_dir();
    let dl_dir = data_dir.join("downloads");
    let stage_dir = data_dir.join("staging");
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    emit(ProvisionProgress { step: 2, total, message: "正在自动下载并校验运行组件...".into(), done: false, error: None });
    for spec in HOST_DOWNLOADS {
        if spec.id == "apollo" && find_apollo_exe().is_some() { continue; }
        if spec.id == "wireguard" && Path::new(r"C:\Program Files\WireGuard\wg.exe").exists() { continue; }
        if spec.id == "easytier" && has_easytier_binaries_in_dir(Path::new(&cfg.et_dir)) { continue; }
        if spec.id == "vbcable" && !cfg.mic_enabled { continue; }
        emit(ProvisionProgress { step: 2, total, message: format!("正在获取 {}...", spec.label), done: false, error: None });
        download_with_fallback(spec, &dl_dir).await?;
    }

    emit(ProvisionProgress { step: 3, total, message: "正在写入配置并处理代理分流...".into(), done: false, error: None });
    let wg_conf = render_wg_host_conf(&cfg.wg_privkey, &cfg.peer_wg_pubkey, &cfg.wg_psk, cfg.wg_port, None);
    std::fs::write(stage_dir.join("wg_v6.conf"), wg_conf.as_bytes()).map_err(|e| e.to_string())?;
    let et_conf = render_easytier_conf(
        &cfg.display_name,
        "10.126.126.1/24",
        &cfg.et_network_name,
        &cfg.et_network_secret,
        "",
        "",
        &cfg.custom_et_peers,
    );
    std::fs::write(stage_dir.join("et_config.toml"), et_conf.as_bytes()).map_err(|e| e.to_string())?;
    let _ = crate::helper_service::stage_helper_paths_json(&stage_dir, &cfg)?;
    let _ = patch_local_clash_verge();

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("StreamLink.exe"));
    let ps_txt = build_host_provision_script(&dl_dir, &stage_dir, &cfg, &exe_path);
    let ps1_path = stage_dir.join("provision_host.ps1");
    let marker = stage_dir.join("provision_host.done");
    std::fs::write(&ps1_path, ps_txt.as_bytes()).map_err(|e| e.to_string())?;

    emit(ProvisionProgress { step: 4, total, message: "请在弹出的系统授权框点「是」完成系统服务安装...".into(), done: false, error: None });
    let m_clone = marker.clone();
    tokio::task::spawn_blocking(move || run_elevated_powershell_and_wait(&ps1_path, &m_clone, "HOST_OK"))
        .await
        .map_err(|e| e.to_string())??;

    let _ = crate::helper_service::set_user_autostart_registry(cfg.auto_start, &exe_path);
    save_config(&cfg)?;
    emit(ProvisionProgress { step: 4, total, message: "被控端全部就绪".into(), done: true, error: None });
    Ok(cfg)
}

pub async fn run_client_setup_pipeline(
    opts: ClientSetupOptions,
    emit: impl Fn(ProvisionProgress) + Send + Sync,
) -> Result<AppConfig, String> {
    let total = 4u8;
    emit(ProvisionProgress { step: 1, total, message: "正在解析并校验连接码...".into(), done: false, error: None });
    let cfg = prepare_client_config(&opts)?;

    let data_dir = streamlink_data_dir();
    let dl_dir = data_dir.join("downloads");
    let stage_dir = data_dir.join("staging");
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    emit(ProvisionProgress { step: 2, total, message: "正在下载并校验客户端组件...".into(), done: false, error: None });
    for spec in CLIENT_DOWNLOADS {
        if spec.id == "moonlight" && find_moonlight_exe().is_some() { continue; }
        if spec.id == "wireguard" && Path::new(r"C:\Program Files\WireGuard\wg.exe").exists() { continue; }
        if spec.id == "easytier" && has_easytier_binaries_in_dir(Path::new(&cfg.et_dir)) { continue; }
        emit(ProvisionProgress { step: 2, total, message: format!("正在获取 {}...", spec.label), done: false, error: None });
        download_with_fallback(spec, &dl_dir).await?;
    }

    emit(ProvisionProgress { step: 3, total, message: "正在生成双隧道配置并避让代理...".into(), done: false, error: None });
    let wg_conf = render_wg_client_conf(
        &cfg.wg_privkey,
        &cfg.peer_wg_pubkey,
        &cfg.wg_psk,
        cfg.wg_port,
        &cfg.host_ipv6_probe,
        &cfg.host_ipv4_fallback,
    );
    std::fs::write(stage_dir.join("wg_v6.conf"), wg_conf.as_bytes()).map_err(|e| e.to_string())?;
    let et_conf = render_easytier_conf(
        &std::env::var("COMPUTERNAME").unwrap_or_else(|_| "StreamLink-Client".to_string()),
        "10.126.126.2/24",
        &cfg.et_network_name,
        &cfg.et_network_secret,
        &cfg.host_ipv4_fallback,
        &cfg.host_ipv6_probe,
        &cfg.custom_et_peers,
    );
    std::fs::write(stage_dir.join("et_config.toml"), et_conf.as_bytes()).map_err(|e| e.to_string())?;
    let _ = crate::helper_service::stage_helper_paths_json(&stage_dir, &cfg)?;
    let _ = patch_local_clash_verge();

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("StreamLink.exe"));
    let ps_txt = build_client_provision_script(&dl_dir, &stage_dir, &cfg, &exe_path);
    let ps1_path = stage_dir.join("provision_client.ps1");
    let marker = stage_dir.join("provision_client.done");
    std::fs::write(&ps1_path, ps_txt.as_bytes()).map_err(|e| e.to_string())?;

    emit(ProvisionProgress { step: 4, total, message: "请在弹出的系统授权框点「是」完成隧道安装...".into(), done: false, error: None });
    let m_clone = marker.clone();
    tokio::task::spawn_blocking(move || run_elevated_powershell_and_wait(&ps1_path, &m_clone, "CLIENT_OK"))
        .await
        .map_err(|e| e.to_string())??;

    let _ = crate::helper_service::set_user_autostart_registry(cfg.auto_start, &exe_path);
    save_config(&cfg)?;
    emit(ProvisionProgress { step: 4, total, message: "主控端连接就绪".into(), done: true, error: None });
    Ok(cfg)
}

pub fn open_browser_url(url: &str) -> Result<(), String> {
    Command::new("cmd")
        .args(["/c", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("打开浏览器失败: {e}"))?;
    Ok(())
}

/// Fast zero-UAC host tunnel reapply:
/// 1) If StreamLinkHelper is running and up to date -> call via localhost IPC (~1.0-1.5s, zero UAC).
/// 2) If already elevated (is_admin) -> execute native parallel reload directly + silently refresh helper in background.
/// 3) Otherwise -> install/upgrade StreamLinkHelper once (1 UAC), then execute fast parallel reload via helper.
pub fn reapply_host_tunnels_smart(cfg: &AppConfig, exe_path: &Path) -> Result<(u64, bool, bool), String> {
    let t0 = std::time::Instant::now();
    let payload = crate::helper_service::ReapplyTunnelsPayload::from_config(cfg);

    if crate::helper_service::is_helper_ready_for(cfg) {
        let resp = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::ReapplyHostTunnels { payload },
            Duration::from_secs(20),
        )?;
        if resp.ok {
            return Ok((t0.elapsed().as_millis() as u64, true, false));
        }
        return Err(format!("后台助手重载隧道失败: {}", resp.message));
    }

    if crate::win32_media::is_admin() {
        let paths = crate::helper_service::HelperPaths::from_config(cfg);
        crate::helper_service::execute_reapply_host_tunnels_native(&paths, &payload)?;
        if cfg.network_mode == "direct" {
            let gates = crate::apollo_gate::GateManager::native();
            gates.set_host_gate(
                "native-reapply",
                crate::apollo_gate::Apollo126Policy::DirectOnly,
                1,
                0,
                0,
            )?;
        }
        let cfg_bg = cfg.clone();
        let exe_bg = exe_path.to_path_buf();
        std::thread::spawn(move || {
            let _ = crate::helper_service::install_or_upgrade_helper_elevated(&cfg_bg, &exe_bg);
        });
        return Ok((t0.elapsed().as_millis() as u64, false, true));
    }

    match crate::helper_service::install_or_upgrade_helper_elevated(cfg, exe_path) {
        Ok(()) => {
            if crate::helper_service::is_helper_ready_for(cfg) {
                let resp = crate::helper_service::call_helper(
                    crate::helper_service::HelperAction::ReapplyHostTunnels { payload },
                    Duration::from_secs(20),
                )?;
                if resp.ok {
                    return Ok((t0.elapsed().as_millis() as u64, true, true));
                }
                return Err(format!("后台助手重载隧道失败: {}", resp.message));
            }
            reapply_host_tunnels_elevated(cfg)?;
            Ok((t0.elapsed().as_millis() as u64, false, false))
        }
        Err(e) => {
            if e.contains("取消") || e.contains("未获得管理员") {
                return Err(e);
            }
            reapply_host_tunnels_elevated(cfg)?;
            Ok((t0.elapsed().as_millis() as u64, false, false))
        }
    }
}

pub fn apply_apollo_display_mode_smart(
    cfg: &AppConfig,
    mode: &str,
    exe_path: &Path,
) -> Result<(), String> {
    if crate::helper_service::is_helper_ready_for(cfg) {
        let resp = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::SetApolloDisplayMode {
                mode: mode.to_string(),
            },
            Duration::from_secs(12),
        )?;
        if resp.ok {
            return Ok(());
        }
        return Err(format!("切换屏幕模式失败: {}", resp.message));
    }

    if crate::win32_media::is_admin() {
        crate::helper_service::execute_set_apollo_display_mode_native(
            r"C:\Program Files\Apollo\config\sunshine.conf",
            mode,
        )?;
        return Ok(());
    }

    match crate::helper_service::install_or_upgrade_helper_elevated(cfg, exe_path) {
        Ok(()) => {
            if crate::helper_service::is_helper_ready_for(cfg) {
                let resp = crate::helper_service::call_helper(
                    crate::helper_service::HelperAction::SetApolloDisplayMode {
                        mode: mode.to_string(),
                    },
                    Duration::from_secs(12),
                )?;
                if resp.ok {
                    return Ok(());
                }
                return Err(format!("切换屏幕模式失败: {}", resp.message));
            }
            apply_apollo_display_mode_elevated(mode)
        }
        Err(e) => {
            if e.contains("取消") || e.contains("未获得管理员") {
                return Err(e);
            }
            apply_apollo_display_mode_elevated(mode)
        }
    }
}

pub fn apply_auto_start_smart(enabled: bool, exe_path: &Path) -> Result<(), String> {
    crate::helper_service::set_user_autostart_registry(enabled, exe_path)?;
    // Clean up any legacy elevated StreamLinkAutoStart task silently when possible
    if crate::win32_media::is_admin() {
        let _ = crate::helper_service::execute_clear_legacy_autostart_native();
    } else {
        let _ = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::ClearLegacyAutostart,
            Duration::from_secs(3),
        );
    }
    Ok(())
}

pub fn apply_apollo_display_mode_elevated(mode: &str) -> Result<(), String> {
    let dd_opt = if mode == "keep_physical" {
        "ensure_primary"
    } else {
        "ensure_only_display"
    };
    let headless = if mode == "keep_physical" {
        "disabled"
    } else {
        "enabled"
    };
    let stage_dir = streamlink_data_dir().join("staging");
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;
    let ps1 = stage_dir.join("set_apollo_display.ps1");
    let marker = stage_dir.join("set_apollo_display.done");
    let body = format!(
        "$apCfg = 'C:\\Program Files\\Apollo\\config\\sunshine.conf'\n\
$apDir = Split-Path -Parent $apCfg\n\
if (Test-Path 'C:\\Program Files\\Apollo') {{ New-Item -ItemType Directory -Force -Path $apDir | Out-Null }}\n\
if (Test-Path $apDir) {{\n\
    $raw = if (Test-Path $apCfg) {{ Get-Content $apCfg -Raw -Encoding UTF8 }} else {{ '' }}\n\
    if ($null -eq $raw) {{ $raw = '' }}\n\
    $pairs = @{{ 'dd_configuration_option' = '{dd_opt}'; 'headless_mode' = '{headless}' }}\n\
    foreach ($k in $pairs.Keys) {{\n\
        $v = $pairs[$k]\n\
        if ($raw -match \"(?m)^$k\\s*=\") {{ $raw = [regex]::Replace($raw, \"(?m)^$k\\s*=.*$\", \"$k = $v\") }} else {{ $raw = $raw.TrimEnd() + \"`n$k = $v`n\" }}\n\
    }}\n\
    [System.IO.File]::WriteAllText($apCfg, $raw.Replace(\"`r`n\", \"`n\"), (New-Object System.Text.UTF8Encoding $false))\n\
}}\n\
Get-Service | Where-Object {{ $_.Name -match 'apollo|sunshine' }} | ForEach-Object {{ Restart-Service $_.Name -Force -EA 0 }}\n"
    );
    std::fs::write(&ps1, body.as_bytes()).map_err(|e| e.to_string())?;
    run_elevated_powershell_and_wait(&ps1, &marker, "DISP_OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_finalize_download_replaces_stale_destination() {
        let dir = std::env::temp_dir().join(format!(
            "streamlink-download-finalize-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let tmp = dir.join("payload.part");
        let out = dir.join("payload.bin");
        tokio::fs::write(&out, b"stale").await.unwrap();
        tokio::fs::write(&tmp, b"fresh payload").await.unwrap();

        finalize_download(&tmp, &out, 8).await.unwrap();

        assert_eq!(tokio::fs::read(&out).await.unwrap(), b"fresh payload");
        assert!(!tmp.exists());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_finalize_download_rejects_short_payload() {
        let dir = std::env::temp_dir().join(format!(
            "streamlink-download-short-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let tmp = dir.join("payload.part");
        let out = dir.join("payload.bin");
        tokio::fs::write(&tmp, b"short").await.unwrap();

        let err = finalize_download(&tmp, &out, 8).await.unwrap_err();

        assert!(err.contains("too small"));
        assert!(!out.exists());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn test_firewall_rules_owned_and_scoped() {
        let host = stream_firewall_script("host", "all_scenario");
        assert!(!host.contains("-match 'Apollo|Sunshine'"));
        assert!(host.contains("StreamLink-Apollo-Allow-127"));
        assert!(
            host.contains("-IcmpType 8 -LocalAddress '10.126.127.1' -RemoteAddress '10.126.127.2'")
        );
        assert!(!host.contains("throw 'Apollo executable missing'"));
        assert!(host.contains("StreamLink-Apollo-Allow-126"));
        assert!(!host.contains("-DisplayName $legacy -Direction"));
        assert!(host.contains("Get-NetFirewallRule -DisplayName $legacy -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' }"));
        assert!(host.contains("/255\\.255\\.255\\.0$"));
        assert!(host.contains("$program -eq $apolloBin"));
        assert!(host.contains("$_.Group -eq 'StreamLink'"));
        let direct = stream_firewall_script("host", "direct");
        assert!(direct.contains("-Name 'StreamLink-Apollo-Block-126'"));
        let client = stream_firewall_script("client", "all_scenario");
        assert!(client.contains("-Name 'StreamLink-WG-ICMPv4'"));
        assert!(client.contains("-Name 'StreamLink-ET-ICMPv4'"));
        assert!(client
            .contains("-IcmpType 8 -LocalAddress '10.126.127.2' -RemoteAddress '10.126.127.1'"));
    }

    #[test]
    fn test_clash_patcher_idempotent_and_upgrade_safe() {
        let dir = std::env::temp_dir().join(format!("sl_clash_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let changed1 = patch_clash_verge_in_dir(&dir).unwrap();
        assert_eq!(changed1, vec!["Merge.yaml", "Script.js"]);
        let m = std::fs::read_to_string(dir.join("Merge.yaml")).unwrap();
        let s = std::fs::read_to_string(dir.join("Script.js")).unwrap();
        assert!(m.contains("198.18.0.0/16"));
        assert!(s.contains("10.126.127.0/24"));
        for domain in DEFAULT_ET_DIRECT_DOMAINS {
            assert!(
                s.contains(&format!("DOMAIN-SUFFIX,{domain},DIRECT")),
                "missing Clash DIRECT rule for {domain}"
            );
        }
        let changed2 = patch_clash_verge_in_dir(&dir).unwrap();
        assert!(changed2.is_empty(), "must be idempotent");

        // Verify upgrading an already-wrapped Script.js does not collide with _prevStreamLinkMain
        let legacy = "function _prevStreamLinkMain(c){return c;}\nfunction main(c){return _prevStreamLinkMain(c);}\n";
        std::fs::write(dir.join("Script.js"), legacy).unwrap();
        let changed3 = patch_clash_verge_in_dir(&dir).unwrap();
        assert_eq!(changed3, vec!["Script.js"]);
        let upgraded = std::fs::read_to_string(dir.join("Script.js")).unwrap();
        assert!(upgraded.contains("function _prevStreamLinkMain2("));
        assert!(upgraded.contains("DOMAIN-SUFFIX,weiai.org.cn,DIRECT"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generated_powershell_scripts_pure_ascii_escaped_and_valid() {
        assert_eq!(
            ps_escape_single_quoted(r"C:\Users\O'Brien\AppData"),
            r"C:\Users\O''Brien\AppData"
        );

        let cfg = AppConfig::default();
        let dl = PathBuf::from(r"C:\Users\O'Brien Jr\Temp\dl");
        let st = PathBuf::from(r"C:\Users\O'Brien Jr\Temp\st");
        let exe = PathBuf::from(r"C:\Program Files\O'Brien StreamLink\StreamLink.exe");

        let host_ps = build_host_provision_script(&dl, &st, &cfg, &exe);
        assert!(host_ps.is_ascii(), "Host PS1 must stay pure ASCII for PS 5.1");
        assert!(host_ps.contains("VBAudioCableWDM_Latency"));
        assert!(host_ps.contains("O''Brien Jr"));
        assert!(host_ps.contains("Restart-Service"));
        assert!(host_ps.contains(r#"'/i','""#));

        let cli_ps = build_client_provision_script(&dl, &st, &cfg, &exe);
        assert!(cli_ps.is_ascii(), "Client PS1 must stay pure ASCII for PS 5.1");
        assert!(cli_ps.contains("privacy state=disabled"));
        assert!(cli_ps.contains("O''Brien Jr"));
        assert!(cli_ps.contains(r#"'/i','""#));

        let reapply_ps = build_host_reapply_script(&st, &cfg);
        assert!(reapply_ps.is_ascii(), "Reapply PS1 must stay pure ASCII for PS 5.1");
        assert!(reapply_ps.contains("O''Brien Jr"));
        assert!(reapply_ps.contains("STREAMLINK_HOST_REAPPLY_OK"));
        assert!(!reapply_ps.contains("Apollo-0.4.6.exe"), "reapply must not touch installers");

        let helper_ps = crate::helper_service::build_install_helper_ps_block(
            &exe,
            &st.join("helper_paths.json"),
            Some("S-1-5-21-100-200-300-1001"),
        );
        assert!(helper_ps.is_ascii(), "Helper PS1 must stay pure ASCII for PS 5.1");
        assert!(helper_ps.contains("O''Brien"));
        assert!(!helper_ps.contains("&&"), "PS 5.1 forbids &&");
        assert!(!helper_ps.contains("||"), "PS 5.1 forbids ||");

        let strip_cs = |s: &str| -> String {
            if let (Some(a), Some(b)) = (s.find("$cs = @'"), s.find("'@")) {
                format!("{}{}", &s[..a], &s[b + 2..])
            } else {
                s.to_string()
            }
        };
        assert!(!strip_cs(&host_ps).contains("&&"), "PS 5.1 forbids &&");
        assert!(!strip_cs(&cli_ps).contains("&&"), "PS 5.1 forbids &&");
        assert!(!reapply_ps.contains("&&"), "PS 5.1 forbids &&");
        assert!(!strip_cs(&host_ps).contains("||"), "PS 5.1 forbids ||");
        assert!(!strip_cs(&cli_ps).contains("||"), "PS 5.1 forbids ||");
        assert!(!reapply_ps.contains("||"), "PS 5.1 forbids ||");

        let dir = std::env::temp_dir().join(format!("sl_ps_ast_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, txt) in [
            ("host.ps1", &host_ps),
            ("client.ps1", &cli_ps),
            ("reapply.ps1", &reapply_ps),
            ("install_helper.ps1", &helper_ps),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, txt.as_bytes()).unwrap();
            let check = format!(
                "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$e); if($e.Count -gt 0){{ $e | ForEach-Object {{ Write-Error $_ }}; exit 1 }}",
                ps_escape_path(&p)
            );
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", &check])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .expect("run powershell ast parser");
            assert!(
                out.status.success(),
                "{name} PS AST parse failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prepare_host_config_fast_is_non_blocking_and_valid() {
        let mut probe = crate::models::EnvProbeReport::default();
        probe.public_ipv6 = "2400:3200::1".to_string();
        let existing = AppConfig::default();
        let opts = HostSetupOptions {
            network_mode: "all_scenario".to_string(),
            mic_enabled: true,
            host_display_mode: "only_virtual".to_string(),
            auto_start: true,
            signaling_url: String::new(),
            custom_et_peers: Vec::new(),
        };
        let t0 = std::time::Instant::now();
        let cfg = prepare_host_config_fast(&opts, &probe, &existing).expect("fast host config");
        assert!(t0.elapsed() < Duration::from_secs(1), "fast host config must not block on HTTP");
        assert!(cfg.link_code.starts_with("SL1-"));
        let decoded = decode_link_code(&cfg.link_code).expect("decode fast link code");
        assert_eq!(decoded.et_name, cfg.et_network_name);
        assert_eq!(decoded.sync_token, cfg.sync_token);
    }

    #[test]
    fn test_run_elevated_powershell_admin_direct_and_error_propagation() {
        if !crate::win32_media::is_admin() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("sl_admin_ps_o'brien_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ok_ps1 = dir.join("ok.ps1");
        let ok_marker = dir.join("ok.done");
        std::fs::write(&ok_ps1, b"Write-Host 'ADMIN_DIRECT_OK'\n").unwrap();
        run_elevated_powershell_and_wait(&ok_ps1, &ok_marker, "OK_TOKEN")
            .expect("admin direct powershell execution should succeed");

        let fail_ps1 = dir.join("fail.ps1");
        let fail_marker = dir.join("fail.done");
        std::fs::write(&fail_ps1, b"throw 'intentional_ps_failure'\n").unwrap();
        let err = run_elevated_powershell_and_wait(&fail_ps1, &fail_marker, "FAIL_TOKEN")
            .expect_err("failing powershell script must return Err");
        assert!(
            err.contains("intentional_ps_failure"),
            "error should propagate script exception, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub fn stream_firewall_script(role: &str, mode: &str) -> String {
    let mut script = String::from(
        r#"
& {
$ErrorActionPreference = 'Stop'
function Remove-Owned([string]$name) {
    Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'StreamLink' } | Remove-NetFirewallRule
}
"#,
    );
    if matches!(role, "host" | "client") {
        let (local, remote) = if role == "host" { (1, 2) } else { (2, 1) };
        for (tunnel, vlan) in [("WG", 127), ("ET", 126)] {
            let name = format!("StreamLink-{tunnel}-ICMPv4");
            script.push_str(&format!("Remove-Owned '{name}'\nNew-NetFirewallRule -Name '{name}' -DisplayName '{name}' -Group 'StreamLink' -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -LocalAddress '10.126.{vlan}.{local}' -RemoteAddress '10.126.{vlan}.{remote}' -Profile Any | Out-Null\n"));
        }
    }
    if role == "host" {
        script.push_str(r#"
$apolloBin = @('C:\Program Files\Apollo\sunshine.exe','C:\Program Files\Apollo\apollo.exe','C:\Program Files\Sunshine\sunshine.exe') | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if ($apolloBin) {
foreach ($legacy in @('Apollo-Block-126','Apollo-StreamLink-VLAN')) {
    Get-NetFirewallRule -DisplayName $legacy -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' } | ForEach-Object {
        $rule = $_
        $program = ($rule | Get-NetFirewallApplicationFilter).Program
        $scope = (@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) | ForEach-Object { ([string]$_) -replace '/255\.255\.255\.0$','/24' } | Sort-Object) -join ','
        $block = $legacy -eq 'Apollo-Block-126' -and $rule.Action -eq 'Block' -and $scope -eq '10.126.126.0/24'
        $allow = $legacy -eq 'Apollo-StreamLink-VLAN' -and $rule.Action -eq 'Allow' -and $scope -eq '10.126.126.0/24,10.126.127.0/24'
        if ($program -eq $apolloBin -and ($block -or $allow)) { $rule | Remove-NetFirewallRule }
    }
}
Remove-Owned 'StreamLink-Apollo-Allow-127'
Remove-Owned 'StreamLink-Apollo-Allow-126'
Remove-Owned 'StreamLink-Apollo-Block-126'
"#);
        for (vlan, action) in [
            (127, "Allow"),
            (126, if mode == "direct" { "Block" } else { "Allow" }),
        ] {
            let name = format!("StreamLink-Apollo-{action}-{vlan}");
            script.push_str(&format!("New-NetFirewallRule -Name '{name}' -DisplayName '{name}' -Group 'StreamLink' -Direction Inbound -Action {action} -Program $apolloBin -LocalAddress '10.126.{vlan}.1' -RemoteAddress '10.126.{vlan}.0/24' -Profile Any | Out-Null\n"));
        }
    }
    if role == "host" {
        script.push_str("}\n");
    }
    script.push_str("}\n");
    script
}
