use crate::models::LinkCodePayload;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};

pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return false;
    }
    // "This network" 0.0.0.0/8 (RFC 1122)
    if o[0] == 0 {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return false;
    }
    // IETF Protocol Assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // Benchmarking 198.18.0.0/15 (Clash Fake-IP range)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Reserved >= 240.0.0.0
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    // Link-local fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Unique local fc00::/7 (includes Clash fdfe::)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Documentation 2001:db8::/32
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    // Global unicast 2000::/3
    (seg[0] & 0xe000) == 0x2000
}

pub fn generate_wg_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (STANDARD.encode(secret.to_bytes()), STANDARD.encode(public.as_bytes()))
}

pub fn generate_psk() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    STANDARD.encode(raw)
}

pub fn generate_hex_secret(bytes_len: usize) -> String {
    let mut raw = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

pub fn encode_link_code(payload: &LinkCodePayload) -> Result<String, String> {
    let json = serde_json::to_vec(payload).map_err(|e| format!("JSON encode error: {e}"))?;
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&json).map_err(|e| format!("Zlib write error: {e}"))?;
    let compressed = enc.finish().map_err(|e| format!("Zlib finish error: {e}"))?;
    let b64 = URL_SAFE_NO_PAD.encode(&compressed);
    let mut hasher = Sha256::new();
    hasher.update(b64.as_bytes());
    let chk = &hex::encode(hasher.finalize())[..8];
    Ok(format!("SL1-{b64}-{chk}"))
}

pub fn decode_link_code(raw: &str) -> Result<LinkCodePayload, String> {
    let trimmed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let rest = trimmed
        .strip_prefix("SL1-")
        .ok_or_else(|| "连接码格式无效（应以 SL1- 开头）".to_string())?;
    let (b64, chk) = rest
        .rsplit_once('-')
        .ok_or_else(|| "连接码缺少校验位".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(b64.as_bytes());
    let expected = &hex::encode(hasher.finalize())[..8];
    if !chk.eq_ignore_ascii_case(expected) {
        return Err("连接码校验失败，请检查是否复制完整".to_string());
    }
    let compressed = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|e| format!("连接码解码失败: {e}"))?;
    let mut dec = ZlibDecoder::new(&compressed[..]);
    let mut json_bytes = Vec::new();
    dec.read_to_end(&mut json_bytes)
        .map_err(|e| format!("连接码解压失败: {e}"))?;
    let payload: LinkCodePayload =
        serde_json::from_slice(&json_bytes).map_err(|e| format!("连接码内容损坏: {e}"))?;
    if !matches!(payload.network_mode.as_str(), "all_scenario" | "direct") {
        return Err("Invalid network_mode".into());
    }
    if payload.v != 1 {
        return Err(format!("不支持的连接码版本: {}", payload.v));
    }
    Ok(payload)
}

pub fn format_endpoint(ip: &str, port: u16) -> Result<String, String> {
    let parsed: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address: {ip}"))?;
    if !is_global_ip(parsed) {
        return Err(format!("Non-global IP rejected: {ip}"));
    }
    Ok(match parsed {
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        IpAddr::V4(v4) => format!("{v4}:{port}"),
    })
}

pub fn is_ipv4_endpoint(ep: &str) -> bool {
    ep.trim().parse::<std::net::SocketAddrV4>().is_ok()
}

pub fn escape_toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn render_wg_host_conf(
    host_priv: &str,
    client_pub: &str,
    psk: &str,
    wg_port: u16,
    initial_client_ep: Option<&str>,
) -> String {
    let mut lines = vec![
        "[Interface]".to_string(),
        format!("PrivateKey = {}", host_priv.trim()),
        "Address = 10.126.127.1/24".to_string(),
        format!("ListenPort = {wg_port}"),
        "MTU = 1380".to_string(),
        String::new(),
        "[Peer]".to_string(),
        format!("PublicKey = {}", client_pub.trim()),
        format!("PresharedKey = {}", psk.trim()),
        "AllowedIPs = 10.126.127.2/32".to_string(),
    ];
    if let Some(ep) = initial_client_ep {
        if !ep.trim().is_empty() {
            lines.push(format!("Endpoint = {}", ep.trim()));
        }
    }
    lines.push("PersistentKeepalive = 20".to_string());
    lines.join("\n") + "\n"
}

pub fn render_wg_client_conf(
    client_priv: &str,
    host_pub: &str,
    psk: &str,
    wg_port: u16,
    host_ipv6: &str,
    host_ipv4: &str,
) -> String {
    let mut ep = String::new();
    if let Ok(ip6) = host_ipv6.trim().parse::<IpAddr>() {
        if ip6.is_ipv6() && is_global_ip(ip6) {
            ep = format!("[{ip6}]:{wg_port}");
        }
    }
    if ep.is_empty() {
        if let Ok(ip4) = host_ipv4.trim().parse::<IpAddr>() {
            if ip4.is_ipv4() && is_global_ip(ip4) {
                ep = format!("{ip4}:{wg_port}");
            }
        }
    }

    let mut lines = vec![
        "[Interface]".to_string(),
        format!("PrivateKey = {}", client_priv.trim()),
        "Address = 10.126.127.2/24".to_string(),
        format!("ListenPort = {wg_port}"),
        "MTU = 1380".to_string(),
        String::new(),
        "[Peer]".to_string(),
        format!("PublicKey = {}", host_pub.trim()),
        format!("PresharedKey = {}", psk.trim()),
        "AllowedIPs = 10.126.127.1/32".to_string(),
    ];
    if !ep.is_empty() {
        lines.push(format!("Endpoint = {ep}"));
    }
    lines.push("PersistentKeepalive = 20".to_string());
    lines.join("\n") + "\n"
}

pub fn render_easytier_conf(
    hostname: &str,
    vip_cidr: &str,
    network_name: &str,
    network_secret: &str,
    direct_host_ipv4: &str,
    direct_host_ipv6: &str,
    public_peers: &[String],
) -> String {
    let mut peers: Vec<String> = Vec::new();
    let v4 = direct_host_ipv4.trim();
    if !v4.is_empty() {
        if let Ok(ip) = v4.parse::<IpAddr>() {
            if is_global_ip(ip) && ip.is_ipv4() {
                peers.push(format!("udp://{ip}:11010"));
                peers.push(format!("tcp://{ip}:11010"));
            }
        }
    }
    let v6 = direct_host_ipv6.trim();
    if !v6.is_empty() {
        if let Ok(ip) = v6.parse::<IpAddr>() {
            if is_global_ip(ip) && ip.is_ipv6() {
                peers.push(format!("udp://[{ip}]:11010"));
                peers.push(format!("tcp://[{ip}]:11010"));
            }
        }
    }
    for p in public_peers {
        let u = p.trim();
        if !u.is_empty() && !peers.iter().any(|x| x == u) {
            peers.push(u.to_string());
        }
    }

    let esc_hostname = escape_toml_basic_string(hostname);
    let esc_vip = escape_toml_basic_string(vip_cidr);
    let esc_net_name = escape_toml_basic_string(network_name);
    let esc_net_secret = escape_toml_basic_string(network_secret);

    // Never emit udp://[::]:11010 — EasyTier Windows auto-dual-stacks 0.0.0.0:11010 (Pitfall 7)
    let mut out = format!(
        "hostname = \"{esc_hostname}\"\n\
         ipv4 = \"{esc_vip}\"\n\
         listeners = [\n\
         \x20   \"udp://0.0.0.0:11010\",\n\
         \x20   \"tcp://0.0.0.0:11010\",\n\
         ]\n\n\
         [network_identity]\n\
         network_name = \"{esc_net_name}\"\n\
         network_secret = \"{esc_net_secret}\"\n"
    );
    for u in peers {
        let esc_u = escape_toml_basic_string(&u);
        out.push_str(&format!("\n[[peer]]\nuri = \"{esc_u}\"\n"));
    }
    out.push_str(
        "\n[flags]\n\
         dev_name = \"easytier0\"\n\
         multi_thread = true\n\
         latency_first = true\n",
    );
    out
}

/// Update `Endpoint = ...` in an existing WireGuard `.conf` atomically (LF, UTF-8 no BOM).
/// Inserts `Endpoint = ...` under `[Peer]` if missing so Host peers also retain the last Endpoint.
pub fn persist_wg_conf_endpoint(conf_path: &str, new_ip: &str, wg_port: u16) -> Result<bool, String> {
    if conf_path.trim().is_empty() {
        return Ok(false);
    }
    let path = Path::new(conf_path);
    if !path.exists() {
        return Ok(false);
    }
    let endpoint = format_endpoint(new_ip, wg_port)?;
    let raw = std::fs::read_to_string(path).map_err(|e| format!("Read wg conf failed: {e}"))?;
    let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let mut found = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in normalized.lines() {
        let is_endpoint = line
            .trim_start()
            .split_once('=')
            .map(|(k, _)| k.trim().eq_ignore_ascii_case("Endpoint"))
            .unwrap_or(false);
        if is_endpoint {
            out_lines.push(format!("Endpoint = {endpoint}"));
            found = true;
        } else {
            out_lines.push(line.to_string());
        }
    }
    if !found {
        let mut inserted = Vec::new();
        let mut in_peer = false;
        let mut did_insert = false;
        for line in &out_lines {
            let t = line.trim();
            if t.eq_ignore_ascii_case("[Peer]") {
                in_peer = true;
            }
            let is_keepalive = t
                .split_once('=')
                .map(|(k, _)| k.trim().eq_ignore_ascii_case("PersistentKeepalive"))
                .unwrap_or(false);
            if in_peer && !did_insert && is_keepalive {
                inserted.push(format!("Endpoint = {endpoint}"));
                did_insert = true;
            }
            inserted.push(line.clone());
        }
        if !did_insert && in_peer {
            inserted.push(format!("Endpoint = {endpoint}"));
        }
        out_lines = inserted;
    }
    let new_txt = out_lines.join("\n") + "\n";
    if new_txt != raw {
        let tmp_path = path.with_extension(format!("conf.{}.tmp", std::process::id()));
        if std::fs::write(&tmp_path, new_txt.as_bytes()).is_ok() {
            if std::fs::rename(&tmp_path, path).is_ok() {
                return Ok(true);
            }
            let _ = std::fs::remove_file(&tmp_path);
        }
        std::fs::write(path, new_txt.as_bytes()).map_err(|e| format!("Write wg conf failed: {e}"))?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DEFAULT_PUBLIC_ET_PEERS;

    fn sample_payload() -> LinkCodePayload {
        LinkCodePayload {
            v: 1,
            host_name: "WORKSTATION-GPU".to_string(),
            network_mode: "all_scenario".to_string(),
            host_ipv4: "198.51.100.20".to_string(),
            host_ipv6: "2400:3200::1".to_string(),
            wg_port: 51820,
            host_wg_pub: "HOSTPUBKEY==".to_string(),
            client_wg_priv: "CLIPRIVKEY==".to_string(),
            client_wg_pub: "CLIPUBKEY==".to_string(),
            wg_psk: "PSKVALUE==".to_string(),
            et_name: "sl-test-net".to_string(),
            et_secret: "secret123".to_string(),
            sync_port: 51821,
            sync_token: "synctok123".to_string(),
            mic_port: 51822,
            mic_enabled: true,
            et_peers: vec![DEFAULT_PUBLIC_ET_PEERS[0].to_string()],
            signaling_url: String::new(),
        }
    }

    #[test]
    fn test_invalid_network_mode() {
        let mut payload = sample_payload();
        payload.network_mode = "unsupported".into();
        assert!(decode_link_code(&encode_link_code(&payload).unwrap()).is_err());
    }

    #[test]
    fn test_link_code_roundtrip_and_tamper() {
        let p = sample_payload();
        let code = encode_link_code(&p).expect("encode");
        assert!(code.starts_with("SL1-"));
        let decoded = decode_link_code(&format!("  {code}\n")).expect("decode");
        assert_eq!(decoded.host_name, "WORKSTATION-GPU");
        assert_eq!(decoded.wg_psk, "PSKVALUE==");
        assert_eq!(decoded.et_peers.len(), 1);

        let mut tampered = code.clone();
        let last = if tampered.ends_with('a') { 'b' } else { 'a' };
        tampered.pop();
        tampered.push(last);
        assert!(decode_link_code(&tampered).is_err(), "tampered checksum must fail");
    }

    #[test]
    fn test_wg_keypair_and_conf_rendering() {
        let (priv_b64, pub_b64) = generate_wg_keypair();
        assert_eq!(STANDARD.decode(&priv_b64).unwrap().len(), 32);
        assert_eq!(STANDARD.decode(&pub_b64).unwrap().len(), 32);

        let c_conf = render_wg_client_conf(&priv_b64, &pub_b64, "PSK==", 51820, "2400:3200::1", "1.1.1.1");
        assert!(c_conf.contains("MTU = 1380"));
        assert!(c_conf.contains("Endpoint = [2400:3200::1]:51820"));
        assert!(c_conf.contains("PersistentKeepalive = 20"));

        let peer0 = DEFAULT_PUBLIC_ET_PEERS[0].to_string();
        let et = render_easytier_conf(
            "home-pc",
            "10.126.126.2/24",
            "net",
            "sec",
            "1.1.1.1",
            "2400:3200::1",
            std::slice::from_ref(&peer0),
        );
        assert!(et.contains("udp://0.0.0.0:11010"));
        assert!(!et.contains("[::]"), "must never bind [::]:11010 on Windows");
        assert!(et.contains(&peer0));
        assert!(et.contains("dev_name = \"easytier0\""));
    }

    #[test]
    fn test_render_easytier_conf_escapes_toml_strings() {
        let et = render_easytier_conf(
            "My \"GPU\"\\PC\nLine2\t\x07",
            "10.126.126.1/24",
            "net\"name\\1",
            "sec\"ret\r\n",
            "",
            "",
            &[
                "tcp://node.example:11010".to_string(),
                "tcp://node.example:11010".to_string(),
                "tcp://bad\"quote\\peer:11010".to_string(),
            ],
        );
        assert!(et.contains(r#"hostname = "My \"GPU\"\\PC\nLine2\t\u0007""#));
        assert!(et.contains(r#"network_name = "net\"name\\1""#));
        assert!(et.contains(r#"network_secret = "sec\"ret\r\n""#));
        assert!(et.contains(r#"uri = "tcp://bad\"quote\\peer:11010""#));
        assert_eq!(et.matches("tcp://node.example:11010").count(), 1);
    }

    #[test]
    fn test_persist_wg_conf_endpoint() {
        let dir = std::env::temp_dir().join(format!("sl_wg_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wg_v6.conf");
        let stale = render_wg_client_conf("A==", "B==", "C==", 51820, "", "1.1.1.1");
        std::fs::write(&path, &stale).unwrap();
        assert!(stale.contains("Endpoint = 1.1.1.1:51820"));

        let changed = persist_wg_conf_endpoint(path.to_str().unwrap(), "2400:3200::1", 51820).unwrap();
        assert!(changed);
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("Endpoint = [2400:3200::1]:51820"));
        assert!(!updated.contains("1.1.1.1"));

        // Second call with identical endpoint must be a no-op
        let changed_again = persist_wg_conf_endpoint(path.to_str().unwrap(), "2400:3200::1", 51820).unwrap();
        assert!(!changed_again);

        assert!(persist_wg_conf_endpoint(path.to_str().unwrap(), "192.168.1.5", 51820).is_err());

        // Host conf without Endpoint line (with CRLF + UTF-8 BOM) should insert Endpoint under [Peer]
        let host_path = dir.join("wg_host.conf");
        let host_conf = render_wg_host_conf("A==", "B==", "C==", 51820, None).replace('\n', "\r\n");
        std::fs::write(&host_path, format!("\u{feff}{host_conf}")).unwrap();
        let inserted = persist_wg_conf_endpoint(host_path.to_str().unwrap(), "2400:3200::1", 51820).unwrap();
        assert!(inserted);
        let host_after = std::fs::read_to_string(&host_path).unwrap();
        assert!(!host_after.starts_with('\u{feff}'));
        assert!(!host_after.contains("\r\n"));
        assert!(host_after.contains("Endpoint = [2400:3200::1]:51820\nPersistentKeepalive = 20"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_is_global_ip_and_ipv4_endpoint() {
        assert!(!is_global_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_global_ip("fe80::1".parse().unwrap()));
        assert!(!is_global_ip("fdfe:dcba:9876::1".parse().unwrap()));
        assert!(!is_global_ip("::1".parse().unwrap()));
        assert!(!is_global_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_global_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_global_ip("0.1.2.3".parse().unwrap()));
        assert!(!is_global_ip("192.0.0.1".parse().unwrap()));
        assert!(!is_global_ip("240.0.0.1".parse().unwrap()));
        assert!(is_global_ip("2400:3200::1".parse().unwrap()));
        assert!(is_global_ip("223.5.5.5".parse().unwrap()));

        assert!(is_ipv4_endpoint("223.5.5.5:51820"));
        assert!(!is_ipv4_endpoint("[2400:3200::1]:51820"));
        assert!(!is_ipv4_endpoint("2400:3200::1"));
        assert!(!is_ipv4_endpoint("(none)"));
        assert!(!is_ipv4_endpoint(""));
    }
}
