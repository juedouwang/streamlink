use crate::apollo_gate::{
    reduce_gate, GateEffect, GateEvent, GateReducerState, GateStatus, StreamTarget,
};
use crate::apollo_monitor::{ApolloFlowSnapshot, ApolloLogTracker, ApolloSessionState as Session};
use crate::helper_service::{self, HelperAction};
use serde_json::{json, Value};

use crate::link_code::{is_ipv4_endpoint, persist_wg_conf_endpoint};
use crate::models::{AppConfig, RuntimeTelemetry};
use crate::network_probe::{
    get_outbound_global_ipv6, get_outbound_local_ipv4, get_runtime_wg_endpoint, ping_rtt_ms,
    service_is_running, tcp_reachable,
};
use crate::signaling;
use crate::win32_media::{
    build_mic_packet, get_clipboard_sequence, parse_mic_packet, pcm16_rms, read_clipboard,
    run_wave_in_capture, run_wave_out_playback, write_clipboard, MIC_FRAME_BYTES,
};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}



pub fn encode_wire_frame(meta: &serde_json::Value, payload: &[u8]) -> Result<Vec<u8>, String> {
    let hdr = serde_json::to_vec(meta).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(8 + hdr.len() + payload.len());
    buf.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(payload);
    Ok(buf)
}

pub fn send_frame_json(stream: &mut TcpStream, meta: &serde_json::Value, payload: &[u8]) -> Result<(), String> {
    let frame = encode_wire_frame(meta, payload)?;
    stream.write_all(&frame).map_err(|e| format!("send error: {e}"))
}

pub fn recv_frame_json(stream: &mut TcpStream) -> Result<(serde_json::Value, Vec<u8>), String> {
    let mut prefix = [0u8; 8];
    stream.read_exact(&mut prefix).map_err(|e| format!("EOF/recv: {e}"))?;
    let hdr_len = u32::from_be_bytes(prefix[0..4].try_into().unwrap()) as usize;
    let pay_len = u32::from_be_bytes(prefix[4..8].try_into().unwrap()) as usize;
    if hdr_len > 1024 * 1024 || pay_len > crate::win32_media::MAX_CLIP_BYTES {
        return Err(format!("Frame too large: hdr={hdr_len}, pay={pay_len}"));
    }
    let mut hdr_buf = vec![0u8; hdr_len];
    stream.read_exact(&mut hdr_buf).map_err(|e| format!("recv hdr: {e}"))?;
    let mut pay_buf = vec![0u8; pay_len];
    if pay_len > 0 {
        stream.read_exact(&mut pay_buf).map_err(|e| format!("recv pay: {e}"))?;
    }
    let meta: serde_json::Value = serde_json::from_slice(&hdr_buf).map_err(|e| format!("json hdr: {e}"))?;
    Ok((meta, pay_buf))
}

pub fn pack_clipboard(kind: &str, items: &HashMap<String, Vec<u8>>, digest: &str) -> Result<(serde_json::Value, Vec<u8>), String> {
    let mut parts = serde_json::Map::new();
    let mut payload = Vec::new();
    let mut keys: Vec<&String> = items.keys().collect();
    keys.sort();
    for k in keys {
        let raw = &items[k];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).map_err(|e| e.to_string())?;
        let comp = enc.finish().map_err(|e| e.to_string())?;
        let off = payload.len();
        let len = comp.len();
        payload.extend_from_slice(&comp);
        parts.insert(k.clone(), serde_json::json!([off, len]));
    }
    let meta = serde_json::json!({
        "type": "clip",
        "kind": kind,
        "sha256": digest,
        "parts": parts,
    });
    Ok((meta, payload))
}

pub fn unpack_clipboard(meta: &serde_json::Value, payload: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let Some(parts) = meta.get("parts").and_then(|v| v.as_object()) else {
        return out;
    };
    for (k, v) in parts {
        let Some(arr) = v.as_array() else {
            continue;
        };
        if arr.len() != 2 {
            continue;
        }
        let off = arr[0].as_u64().unwrap_or(0) as usize;
        let len = arr[1].as_u64().unwrap_or(0) as usize;
        if off.saturating_add(len) > payload.len() {
            continue;
        }
        let mut dec = ZlibDecoder::new(&payload[off..off + len]);
        let mut raw = Vec::new();
        if dec.read_to_end(&mut raw).is_ok() {
            out.insert(k.clone(), raw);
        }
    }
    out
}

pub fn control_wg_service(iface: &str, action: &str) -> bool {
    if !crate::win32_media::is_admin() {
        if let Ok(resp) = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::ControlWgService {
                service_action: action.to_string(),
            },
            Duration::from_secs(6),
        ) {
            if resp.ok {
                return true;
            }
        }
    }
    let svc = format!("WireGuardTunnel${iface}");
    Command::new("net")
        .args([action, &svc])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn hot_update_wireguard_endpoint(
    wg_exe: &str,
    iface: &str,
    peer_pubkey: &str,
    new_ip: &str,
    wg_port: u16,
    conf_path: &str,
) -> bool {
    if !crate::win32_media::is_admin() {
        if let Ok(resp) = crate::helper_service::call_helper(
            crate::helper_service::HelperAction::UpdateWgEndpoint {
                peer_pubkey: peer_pubkey.to_string(),
                new_ip: new_ip.to_string(),
                wg_port,
            },
            Duration::from_secs(4),
        ) {
            if resp.ok {
                return true;
            }
        }
    }
    let Ok(ep) = crate::link_code::format_endpoint(new_ip, wg_port) else {
        return false;
    };
    let ok = Command::new(wg_exe)
        .args(["set", iface, "peer", peer_pubkey, "endpoint", &ep])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok {
        // Trigger immediate handshake pulse asynchronously
        let vip = if iface == "wg_v6" && conf_path.contains("wg_v6") {
            if std::fs::read_to_string(conf_path).unwrap_or_default().contains("10.126.127.1") {
                "10.126.127.2"
            } else {
                "10.126.127.1"
            }
        } else {
            "10.126.127.1"
        };
        let _ = Command::new("ping")
            .args(["-n", "1", "-w", "500", vip])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        let _ = persist_wg_conf_endpoint(conf_path, new_ip, wg_port);
    }
    ok
}

#[derive(Default)]
struct PathControl {
    gate: GateReducerState,
    last_ack: u64,
    last_status: Option<Instant>,
    pending: Option<(String, std::sync::mpsc::Sender<Value>)>,
}

fn clock_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn wire_name(v: impl serde::Serialize) -> String {
    json!(v).as_str().unwrap_or_default().to_owned()
}

pub fn helper_data<T: serde::de::DeserializeOwned>(action: HelperAction) -> Result<T, String> {
    let reply = helper_service::call_helper(action, Duration::from_millis(1200))?;
    if !reply.ok {
        return Err(reply.message);
    }
    if reply.version != helper_service::HELPER_VERSION {
        return Err("Helper version mismatch".into());
    }
    serde_json::from_value(reply.data.ok_or("Missing Helper readback")?).map_err(|e| e.to_string())
}

impl SyncController {
    #[cfg(test)]
    fn gate_request(&self, action: HelperAction) -> Result<GateStatus, String> {
        match action {
            HelperAction::SetApollo126Gate {
                owner_id,
                policy,
                epoch,
                lease_ms,
            } => self
                .fake_gate
                .set_host_gate(&owner_id, policy, epoch, lease_ms, clock_ms()),
            HelperAction::GetApollo126Gate => Ok(self.fake_gate.get_host_gate(clock_ms())),
            _ => Err("unexpected gate action".into()),
        }
    }

    #[cfg(not(test))]
    fn gate_request(&self, action: HelperAction) -> Result<GateStatus, String> {
        helper_data(action)
    }

    fn can_upgrade(&self) -> bool {
        let p = self.path.lock().unwrap();
        let t = self.telemetry.read().unwrap();
        t.apollo_session == "idle"
            && (t.mode != "client"
                || p.last_status
                    .is_some_and(|s| s.elapsed() < Duration::from_secs(8)))
    }

    fn connect_path(&self, id: u64, capable: bool) {
        let mut p = self.path.lock().unwrap();
        p.pending = None;
        p.last_ack = 0;
        p.last_status = None;
        let mut t = self.telemetry.write().unwrap();
        t.peer_gate_capable = capable;
        t.client_127_ok = None;
        t.client_health_age_ms = None;
        t.client_127_rtt_ms = None;
        if t.mode == "client" {
            t.apollo_session = "unknown".into();
            t.apollo_gate_verified = false;
            p.gate.epoch = 0;
        } else {
            drop(t);
            self.drive_gate(&mut p.gate, GateEvent::Connected(id));
        }
    }

    fn drive_gate(&self, gate: &mut GateReducerState, event: GateEvent) -> bool {
        let now = clock_ms();
        let (next, effects) = reduce_gate(gate, event, now);
        *gate = next;
        let mut accepted = true;
        for effect in effects {
            match effect {
                GateEffect::Apply {
                    policy,
                    epoch,
                    lease_ms,
                } => {
                    let result = self.gate_request(HelperAction::SetApollo126Gate {
                        owner_id: self.owner.clone(),
                        policy,
                        epoch,
                        lease_ms,
                    });
                    let verified = result
                        .as_ref()
                        .is_ok_and(|s| s.verified && s.epoch == epoch && s.desired == policy);
                    *gate = reduce_gate(gate, GateEvent::Ack { epoch, verified }, now).0;
                    let mut t = self.telemetry.write().unwrap();
                    t.apollo_gate_126 = if verified {
                        wire_name(result.as_ref().unwrap().effective)
                    } else {
                        "degraded".into()
                    };
                    t.path_error = result.err().unwrap_or_else(|| {
                        if verified {
                            String::new()
                        } else {
                            "gate readback mismatch".into()
                        }
                    });
                    t.last_gate_reason = if gate.direct {
                        "direct"
                    } else if gate.manual_override_126_until_ms.is_some() {
                        "manual override"
                    } else if gate.last_report_ms.is_none() {
                        "no fresh client report"
                    } else if gate.good_samples >= 3 {
                        "127 healthy"
                    } else {
                        "fallback"
                    }
                    .into();
                }
                GateEffect::ReservationRejected => accepted = false,
                GateEffect::ReservationExpired => {}
            }
        }
        let mut t = self.telemetry.write().unwrap();
        t.apollo_gate_verified = gate.verified;
        t.apollo_pending_target = wire_name(gate.pending_target);
        t.manual_override_126_remaining_ms = gate
            .manual_override_126_until_ms
            .map(|v| v.saturating_sub(now));
        t.client_health_age_ms = gate.last_report_ms.map(|v| now.saturating_sub(v));
        if gate.last_report_ms.is_none() {
            t.client_127_ok = None;
            t.client_127_rtt_ms = None;
        }
        t.apollo_session = if gate.launch_reservation.is_some() && gate.session == Session::Idle {
            "starting".into()
        } else {
            wire_name(gate.session)
        };
        accepted && gate.verified
    }

    fn send_path_status(&self, gate: &GateReducerState) {
        let t = self.snapshot_telemetry();
        if !t.peer_gate_capable || gate.disconnected {
            return;
        }
        self.send_safe_for(gate.generation, &json!({
            "type":"path_status","ack_seq":gate.last_seq.unwrap_or(0),"gate_epoch":gate.epoch,
            "gate_126":t.apollo_gate_126,"gate_verified":t.apollo_gate_verified,
            "session":t.apollo_session,"stream_path":t.apollo_stream_path,
            "pending_target":t.apollo_pending_target,"video_127_bps":t.apollo_video_127_bps,
            "video_126_bps":t.apollo_video_126_bps,"manual_override_126_remaining_ms":t.manual_override_126_remaining_ms,
            "path_error":t.path_error,"last_gate_reason":t.last_gate_reason
        }), &[]);
    }

    fn path_message(&self, id: u64, m: &Value) {
        let mut p = self.path.lock().unwrap();
        if self.conn_seq.load(Ordering::SeqCst) != id {
            return;
        }
        let tel = self.snapshot_telemetry();
        if !tel.sync_connected || !tel.peer_gate_capable {
            return;
        }
        let kind = m["type"].as_str().unwrap_or("");
        if tel.mode == "client" {
            let Some(epoch) = m["gate_epoch"].as_u64() else {
                return;
            };
            if epoch < p.gate.epoch {
                return;
            }
            if kind == "stream_ready" {
                if p.pending
                    .as_ref()
                    .is_some_and(|(req, _)| m["request_id"] == *req)
                {
                    let _ = p.pending.take().unwrap().1.send(m.clone());
                }
            } else if kind == "path_status" {
                let Some(ack) = m["ack_seq"].as_u64() else {
                    return;
                };
                if ack < p.last_ack || ack > self.sample_seq.load(Ordering::SeqCst) {
                    return;
                }
                p.last_ack = ack;
                p.last_status = Some(Instant::now());
                p.gate.epoch = epoch;
                let mut t = self.telemetry.write().unwrap();
                t.apollo_gate_verified = m["gate_verified"] == true;
                t.apollo_gate_126 = m["gate_126"].as_str().unwrap_or("degraded").into();
                t.apollo_session = m["session"].as_str().unwrap_or("unknown").into();
                t.apollo_streaming = t.apollo_session == "active";
                t.apollo_stream_path = m["stream_path"].as_str().unwrap_or("unknown").into();
                t.apollo_pending_target = m["pending_target"].as_str().unwrap_or("").into();
                t.apollo_video_127_bps = m["video_127_bps"].as_u64();
                t.apollo_video_126_bps = m["video_126_bps"].as_u64();
                t.manual_override_126_remaining_ms = m["manual_override_126_remaining_ms"].as_u64();
                t.path_error = m["path_error"].as_str().unwrap_or("").into();
                t.last_gate_reason = m["last_gate_reason"].as_str().unwrap_or("").into();
            }
            return;
        }
        let gate = &mut p.gate;
        if gate.generation != id || gate.disconnected {
            return;
        }
        match kind {
            "path_health" => {
                let (Some(seq), Some(v127_ok), Some(apollo_127_ok)) = (
                    m["seq"].as_u64(),
                    m["v127_ok"].as_bool(),
                    m["apollo_127_ok"].as_bool(),
                ) else {
                    return;
                };
                if gate.last_seq.is_some_and(|s| s >= seq) {
                    return;
                }
                {
                    let mut t = self.telemetry.write().unwrap();
                    t.client_127_ok = Some(v127_ok && apollo_127_ok);
                    t.client_127_rtt_ms = m["rtt_127_ms"].as_u64().and_then(|v| v.try_into().ok());
                }
                self.drive_gate(
                    gate,
                    GateEvent::Sample {
                        generation: id,
                        seq,
                        v127_ok,
                        apollo_127_ok,
                    },
                );
            }
            "manual_override_126" if !gate.direct => {
                let Some(ms) = m["duration_ms"].as_u64() else {
                    return;
                };
                self.drive_gate(
                    gate,
                    GateEvent::ManualOverride((ms > 0).then(|| clock_ms() + ms.min(900000))),
                );
            }
            "prepare_stream" => {
                let Some(req) = m["request_id"]
                    .as_str()
                    .filter(|v| !v.is_empty() && v.len() <= 128)
                else {
                    return;
                };
                let Ok(target) = serde_json::from_value::<StreamTarget>(m["target"].clone()) else {
                    return;
                };
                let verified = m["gate_epoch"] == gate.epoch
                    && self.drive_gate(
                        gate,
                        GateEvent::Reserve {
                            request_id: req.into(),
                            target,
                        },
                    )
                    && gate
                        .launch_reservation
                        .as_ref()
                        .is_some_and(|r| r.request_id == req && r.target == target)
                    && self
                        .gate_request(HelperAction::GetApollo126Gate)
                        .is_ok_and(|s| {
                            s.verified && s.epoch == gate.epoch && s.desired == gate.desired
                        });
                if !verified {
                    self.drive_gate(gate, GateEvent::Release(req.into()));
                }
                self.send_safe_for(id,&json!({"type":"stream_ready","request_id":req,"target":target,"gate_epoch":gate.epoch,"verified":verified,
                    "error":if verified { "" } else { "Host gate not ready or session busy" }}),&[]);
            }
            "release_stream" => {
                if let Some(req) = m["request_id"].as_str() {
                    self.drive_gate(gate, GateEvent::Release(req.into()));
                }
            }
            _ => return,
        }
        self.send_path_status(gate);
    }

    pub fn manual_override(&self, ms: u64) -> Result<(), String> {
        let ms = ms.min(900000);
        let cfg = self.cfg.lock().unwrap().clone();
        if cfg.network_mode != "all_scenario" {
            return Err("Direct mode requires 127".into());
        }
        if cfg.mode == "host" {
            let mut p = self.path.lock().unwrap();
            let ok = self.drive_gate(
                &mut p.gate,
                GateEvent::ManualOverride((ms > 0).then(|| clock_ms() + ms)),
            );
            self.send_path_status(&p.gate);
            if ok {
                return Ok(());
            }
        } else if self.snapshot_telemetry().peer_gate_capable
            && self.send_safe_for(
                self.conn_seq.load(Ordering::SeqCst),
                &json!({"type":"manual_override_126","duration_ms":ms}),
                &[],
            )
        {
            return Ok(());
        }
        Err("Host gate unavailable".into())
    }

    pub fn prepare_stream(&self, target: StreamTarget, req: &str) -> Result<u64, String> {
        let id = self.conn_seq.load(Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(14);
        while Instant::now() < deadline {
            if !self.connection_valid(id) {
                return Err("Host lacks path gate support or disconnected".into());
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let epoch = {
                let mut p = self.path.lock().unwrap();
                let t = self.snapshot_telemetry();
                if matches!(t.apollo_session.as_str(), "active" | "ending") {
                    return Err(format!("Apollo active on {}", t.apollo_stream_path));
                }
                if !t.apollo_gate_verified
                    || (target == StreamTarget::Et126) != (t.apollo_gate_126 == "allowed")
                {
                    drop(p);
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                p.pending = Some((req.into(), tx));
                p.gate.epoch
            };
            if !self.send_safe_for(id,&json!({"type":"prepare_stream","request_id":req,"target":target,"gate_epoch":epoch}),&[]) { break; }
            let Ok(reply) = rx.recv_timeout(Duration::from_secs(3)) else {
                self.release_stream(id, req);
                return Err("Host gate timeout".into());
            };
            if reply["verified"] == true
                && reply["target"] == json!(target)
                && reply["gate_epoch"].as_u64().is_some_and(|v| v >= epoch)
                && self.connection_valid(id)
            {
                self.telemetry.write().unwrap().apollo_session = "starting".into();
                return Ok(id);
            }
            std::thread::sleep(Duration::from_millis(450));
        }
        Err("Host did not verify stream admission".into())
    }

    pub fn connection_valid(&self, id: u64) -> bool {
        let t = self.snapshot_telemetry();
        t.peer_gate_capable && t.sync_connected && self.conn_seq.load(Ordering::SeqCst) == id
    }

    pub fn release_stream(&self, id: u64, req: &str) {
        self.send_safe_for(id, &json!({"type":"release_stream","request_id":req}), &[]);
    }
}

pub struct SyncController {
    #[cfg(test)]
    fake_gate: crate::apollo_gate::GateManager,
    owner: String,
    path: Mutex<PathControl>,
    sample_seq: AtomicU64,
    measured_ms: AtomicU64,
    cfg: Mutex<AppConfig>,
    telemetry: Arc<RwLock<RuntimeTelemetry>>,
    current_stop: Mutex<Arc<AtomicBool>>,
    clipboard_enabled: Arc<AtomicBool>,
    mic_enabled: Arc<AtomicBool>,
    mic_gate_active: Arc<AtomicBool>,
    mic_rms: Arc<AtomicU32>,
    manual_upgrade_req: Arc<AtomicBool>,
    conn_seq: Arc<AtomicU64>,
    active_writer: Arc<Mutex<Option<(u64, TcpStream)>>>,
    active_host: Arc<RwLock<String>>,
    last_hash: Arc<Mutex<String>>,
    last_seq: Arc<AtomicU32>,
    last_peer_ep: Arc<Mutex<String>>,
    last_host_v6: Arc<Mutex<String>>,
    generation: Arc<AtomicU64>,
}

impl SyncController {
    pub fn new(initial: AppConfig) -> Arc<Self> {
        let mut tel = RuntimeTelemetry::default();
        tel.mode = initial.mode.clone();
        tel.apollo_session = "unknown".into();
        tel.apollo_stream_path = "unknown".into();
        tel.apollo_gate_126 = "degraded".into();
        tel.carrier_state = "idle".to_string();
        let clip_en = initial.clipboard_enabled;
        let mic_en = initial.mic_enabled;
        let host_v6 = initial.host_ipv6_probe.clone();
        let seq = get_clipboard_sequence();
        Arc::new(Self {
            #[cfg(test)]
            fake_gate: crate::apollo_gate::GateManager::new(Arc::new(
                crate::apollo_gate::FakeGateBackend::default(),
            )),
            owner: crate::link_code::generate_hex_secret(16),
            path: Mutex::new(PathControl::default()),
            sample_seq: AtomicU64::new(0),
            measured_ms: AtomicU64::new(0),
            cfg: Mutex::new(initial),
            telemetry: Arc::new(RwLock::new(tel)),
            current_stop: Mutex::new(Arc::new(AtomicBool::new(false))),
            clipboard_enabled: Arc::new(AtomicBool::new(clip_en)),
            mic_enabled: Arc::new(AtomicBool::new(mic_en)),
            mic_gate_active: Arc::new(AtomicBool::new(false)),
            mic_rms: Arc::new(AtomicU32::new(0)),
            manual_upgrade_req: Arc::new(AtomicBool::new(false)),
            conn_seq: Arc::new(AtomicU64::new(0)),
            active_writer: Arc::new(Mutex::new(None)),
            active_host: Arc::new(RwLock::new(String::new())),
            last_hash: Arc::new(Mutex::new(String::new())),
            last_seq: Arc::new(AtomicU32::new(seq)),
            last_peer_ep: Arc::new(Mutex::new(String::new())),
            last_host_v6: Arc::new(Mutex::new(host_v6)),
            generation: Arc::new(AtomicU64::new(0)),
        })
    }

    fn is_gen_stopped(&self, gen: u64, stop: &AtomicBool) -> bool {
        stop.load(Ordering::Relaxed) || self.generation.load(Ordering::Relaxed) != gen
    }

    fn close_active_writer(&self) {
        let mut guard = self.active_writer.lock().unwrap();
        if let Some((_, ref sock)) = *guard {
            let _ = sock.shutdown(Shutdown::Both);
        }
        *guard = None;
    }

    pub fn stop_all(&self) {
        let old_stop = {
            let mut guard = self.current_stop.lock().unwrap();
            std::mem::replace(&mut *guard, Arc::new(AtomicBool::new(true)))
        };
        old_stop.store(true, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.close_active_writer();
        *self.active_host.write().unwrap() = String::new();
        self.mic_gate_active.store(false, Ordering::Relaxed);
        self.mic_rms.store(0, Ordering::Relaxed);
        if let Ok(mut t) = self.telemetry.write() {
            t.sync_connected = false;
            t.active_control_host.clear();
        }
    }

    pub fn push_log(&self, line: &str) {
        let ts = now_epoch_ms() / 1000;
        let entry = format!("[{ts}] {line}");
        if let Ok(mut t) = self.telemetry.write() {
            t.last_event = line.to_string();
            t.recent_logs.push(entry);
            if t.recent_logs.len() > 80 {
                let drop_n = t.recent_logs.len() - 80;
                t.recent_logs.drain(0..drop_n);
            }
        }
    }

    pub fn snapshot_telemetry(&self) -> RuntimeTelemetry {
        let mut tel = self.telemetry.read().map(|t| t.clone()).unwrap_or_default();
        if tel.mode == "client" && tel.client_127_ok.is_some() {
            tel.client_health_age_ms =
                Some(clock_ms().saturating_sub(self.measured_ms.load(Ordering::Relaxed)));
        }
        tel.mic_rms = self.mic_rms.load(Ordering::Relaxed);
        tel.mic_gate_active = self.mic_gate_active.load(Ordering::Relaxed);
        tel
    }

    pub fn set_toggles(&self, clip: bool, mic: bool) {
        self.clipboard_enabled.store(clip, Ordering::Relaxed);
        self.mic_enabled.store(mic, Ordering::Relaxed);
        if let Ok(mut c) = self.cfg.lock() {
            c.clipboard_enabled = clip;
            c.mic_enabled = mic;
            let _ = crate::models::save_config(&c);
        }
    }

    pub fn request_manual_v6_upgrade(&self) {
        self.manual_upgrade_req.store(true, Ordering::Relaxed);
        self.push_log("已收到手动切回 IPv6 请求");
    }

    pub fn restart(self: &Arc<Self>, new_cfg: AppConfig) {
        let new_stop = Arc::new(AtomicBool::new(false));
        let old_stop = {
            let mut guard = self.current_stop.lock().unwrap();
            std::mem::replace(&mut *guard, Arc::clone(&new_stop))
        };
        old_stop.store(true, Ordering::SeqCst);
        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.close_active_writer();
        *self.active_host.write().unwrap() = String::new();
        self.clipboard_enabled.store(new_cfg.clipboard_enabled, Ordering::Relaxed);
        self.mic_enabled.store(new_cfg.mic_enabled, Ordering::Relaxed);
        self.mic_gate_active.store(false, Ordering::Relaxed);
        self.mic_rms.store(0, Ordering::Relaxed);
        *self.last_host_v6.lock().unwrap() = new_cfg.host_ipv6_probe.clone();
        {
            let mut c = self.cfg.lock().unwrap();
            *c = new_cfg.clone();
        }
        if let Ok(mut t) = self.telemetry.write() {
            t.mode = new_cfg.mode.clone();
            t.apollo_session = "unknown".into();
            t.apollo_gate_verified = false;
            t.peer_gate_capable = false;
            t.sync_connected = false;
            t.external_sync_detected = false;
            t.active_control_host.clear();
        }
        if new_cfg.mode == "host" || new_cfg.mode == "client" {
            self.start_loops(gen, new_stop);
        }
    }

    pub fn start(self: &Arc<Self>) {
        let new_stop = Arc::new(AtomicBool::new(false));
        let old_stop = {
            let mut guard = self.current_stop.lock().unwrap();
            std::mem::replace(&mut *guard, Arc::clone(&new_stop))
        };
        old_stop.store(true, Ordering::SeqCst);
        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.start_loops(gen, new_stop);
    }

    fn send_safe(&self, meta: &serde_json::Value, payload: &[u8]) -> bool {
        let failed_id = {
            let mut guard = self.active_writer.lock().unwrap();
            let Some((id, ref mut sock)) = *guard else {
                return false;
            };
            if send_frame_json(sock, meta, payload).is_ok() {
                return true;
            }
            let _ = sock.shutdown(Shutdown::Both);
            *guard = None;
            id
        };
        if self.conn_seq.load(Ordering::SeqCst) == failed_id {
            if let Ok(mut t) = self.telemetry.write() {
                if self.conn_seq.load(Ordering::SeqCst) == failed_id {
                    t.sync_connected = false;
                }
            }
        }
        false
    }

    fn send_safe_for(&self, conn_id: u64, meta: &serde_json::Value, payload: &[u8]) -> bool {
        let result = {
            let mut guard = self.active_writer.lock().unwrap();
            let Some((id, ref mut sock)) = *guard else {
                return false;
            };
            if id != conn_id {
                return false;
            }
            if send_frame_json(sock, meta, payload).is_ok() {
                return true;
            }
            let _ = sock.shutdown(Shutdown::Both);
            *guard = None;
            false
        };
        if !result && self.conn_seq.load(Ordering::SeqCst) == conn_id {
            if let Ok(mut t) = self.telemetry.write() {
                if self.conn_seq.load(Ordering::SeqCst) == conn_id {
                    t.sync_connected = false;
                }
            }
        }
        result
    }

    fn resolve_client_mic_target_ip(&self) -> String {
        if let Ok(t) = self.telemetry.read() {
            if t.rtt_127_ms.is_some() {
                return "10.126.127.1".to_string();
            }
        }
        if let Ok(ah) = self.active_host.read() {
            let trimmed = ah.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Ok(t) = self.telemetry.read() {
            if t.rtt_126_ms.is_some() {
                return "10.126.126.1".to_string();
            }
        }
        "10.126.127.1".to_string()
    }

    fn start_loops(self: &Arc<Self>, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        if cfg.mode != "host" && cfg.mode != "client" {
            return;
        }
        self.push_log(&format!("启动引擎模式: {}", cfg.mode));

        if cfg.mode == "host" {
            let mut p = self.path.lock().unwrap();
            let epoch = p.gate.epoch;
            p.gate = GateReducerState {
                epoch,
                ..Default::default()
            };
            self.drive_gate(&mut p.gate, GateEvent::Direct(cfg.network_mode == "direct"));
        }

        // Telemetry & optional signaling loop (runs even in external passive monitor mode)
        let me_mon = Arc::clone(self);
        let stop_mon = Arc::clone(&stop);
        std::thread::spawn(move || me_mon.telemetry_and_signaling_loop(gen, stop_mon));

        if cfg.mode == "host" {
            let me = Arc::clone(self);
            let watcher = self.clone();
            let flag = stop.clone();
            std::thread::spawn(move || watcher.run_host_apollo_watcher(gen, flag));
            std::thread::spawn(move || me.run_host_loop(gen, stop));
        } else {
            let me = Arc::clone(self);
            let worker = self.clone();
            let flag = stop.clone();
            std::thread::spawn(move || worker.health_worker(gen, flag));
            std::thread::spawn(move || me.run_client_loop(gen, stop));
        }
    }

    fn telemetry_and_signaling_loop(&self, gen: u64, stop: Arc<AtomicBool>) {
        let mut tick = 0u64;
        while !self.is_gen_stopped(gen, &stop) {
            let cfg = self.cfg.lock().unwrap().clone();
            let wg_running = service_is_running(&format!("WireGuardTunnel${}", cfg.wg_interface));
            let vip_127 = if cfg.mode == "host" { "10.126.127.2" } else { "10.126.127.1" };
            let vip_126 = if cfg.mode == "host" { "10.126.126.2" } else { "10.126.126.1" };

            let r127 = if !wg_running {
                None
            } else if cfg.mode == "host" && tick % 2 == 0 {
                ping_rtt_ms(vip_127, 1, 350)
            } else {
                self.telemetry.read().ok().and_then(|t| t.rtt_127_ms)
            };
            let r126 = if tick % 2 == 1 {
                ping_rtt_ms(vip_126, 1, 350)
            } else {
                self.telemetry.read().ok().and_then(|t| t.rtt_126_ms)
            };
            let ep = if wg_running {
                get_runtime_wg_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            if self.is_gen_stopped(gen, &stop) {
                return;
            }
            if let Ok(mut t) = self.telemetry.write() {
                if cfg.mode == "host" || !wg_running {
                    t.rtt_127_ms = r127;
                }
                if !wg_running && cfg.mode == "client" {
                    t.client_127_ok = Some(false);
                    t.client_127_rtt_ms = None;
                }
                t.rtt_126_ms = r126;
                t.wg_endpoint = ep.clone();
                t.carrier_state = if r127.is_some() {
                    if !ep.is_empty() && is_ipv4_endpoint(&ep) {
                        "ipv4_fallback".to_string()
                    } else if !ep.is_empty() {
                        "ipv6_direct".to_string()
                    } else {
                        "public_relay".to_string()
                    }
                } else if r126.is_some() {
                    "public_relay".to_string()
                } else if t.external_sync_detected {
                    "external".to_string()
                } else {
                    "idle".to_string()
                };
            }

            // Optional zero-cost Cloudflare Worker signaling every 12s when configured
            if !cfg.signaling_url.trim().is_empty() && !cfg.sync_token.is_empty() && tick % 4 == 0 {
                let my_v6 = get_outbound_global_ipv6("2400:3200::1").unwrap_or_default();
                let sig_url = cfg.signaling_url.clone();
                let tok = cfg.sync_token.clone();
                let role = cfg.mode.clone();
                let port = cfg.wg_port;
                let wg_exe = cfg.wg_exe.clone();
                let iface = cfg.wg_interface.clone();
                let peer_pk = cfg.peer_wg_pubkey.clone();
                let conf_path = cfg.wg_conf_path.clone();
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
                if let Ok(rt) = rt {
                    if let Ok(room) = rt.block_on(signaling::publish_and_fetch_room(&sig_url, &tok, &role, &my_v6, "", port)) {
                        let peer = if role == "host" { room.client } else { room.host };
                        if let Some(p) = peer {
                            if !p.ipv6.is_empty() {
                                if role == "client" {
                                    *self.last_host_v6.lock().unwrap() = p.ipv6.clone();
                                }
                                let cur_ep = get_runtime_wg_endpoint(&wg_exe, &iface, &peer_pk)
                                    .unwrap_or_default();
                                if self.can_upgrade()
                                    && is_ipv4_endpoint(&cur_ep)
                                    && !my_v6.is_empty()
                                {
                                    let _ = hot_update_wireguard_endpoint(
                                        &wg_exe, &iface, &peer_pk, &p.ipv6, port, &conf_path,
                                    );
                                }
                            }
                        }
                    }
                }
            }

            tick += 1;
            for _ in 0..30 {
                if self.is_gen_stopped(gen, &stop) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn clipboard_watcher_loop(&self, gen: u64, stop: Arc<AtomicBool>) {
        if let Some((_, _, h)) = read_clipboard() {
            *self.last_hash.lock().unwrap() = h;
        }
        while !self.is_gen_stopped(gen, &stop) {
            std::thread::sleep(Duration::from_millis(200));
            if self.is_gen_stopped(gen, &stop) || !self.clipboard_enabled.load(Ordering::Relaxed) {
                continue;
            }
            let seq = get_clipboard_sequence();
            if seq == self.last_seq.load(Ordering::Relaxed) {
                continue;
            }
            self.last_seq.store(seq, Ordering::Relaxed);
            let Some((kind, items, digest)) = read_clipboard() else {
                continue;
            };
            {
                let mut lh = self.last_hash.lock().unwrap();
                if *lh == digest {
                    continue;
                }
                *lh = digest.clone();
            }
            if let Ok((meta, pay)) = pack_clipboard(&kind, &items, &digest) {
                if self.send_safe(&meta, &pay) {
                    self.push_log(&format!("同步剪贴板 [{kind}] ({} B)", pay.len()));
                }
            }
        }
    }

    fn handle_incoming_loop(
        &self,
        gen: u64,
        conn_id: u64,
        stop: Arc<AtomicBool>,
        mut reader: TcpStream,
        peer_addr: String,
    ) {
        loop {
            if self.is_gen_stopped(gen, &stop) {
                break;
            }
            let (meta, payload) = match recv_frame_json(&mut reader) {
                Ok(v) => v,
                Err(e) => {
                    if !self.is_gen_stopped(gen, &stop) {
                        self.push_log(&format!("连接断开 {peer_addr}: {e}"));
                    }
                    break;
                }
            };
            if self.conn_seq.load(Ordering::SeqCst) != conn_id {
                break;
            }
            let mtype = meta.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match mtype {
                "clip" => {
                    if !self.clipboard_enabled.load(Ordering::Relaxed) {
                        continue;
                    }
                    let kind = meta.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let digest = meta.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                    {
                        let lh = self.last_hash.lock().unwrap();
                        if *lh == digest {
                            continue;
                        }
                    }
                    let items = unpack_clipboard(&meta, &payload);
                    if write_clipboard(kind, &items) {
                        *self.last_hash.lock().unwrap() = digest.to_string();
                        self.last_seq.store(get_clipboard_sequence(), Ordering::Relaxed);
                        self.push_log(&format!("收到剪贴板 [{kind}] from {peer_addr}"));
                    }
                }
                "path_status"
                | "path_health"
                | "stream_ready"
                | "prepare_stream"
                | "manual_override_126"
                | "release_stream" => self.path_message(conn_id, &meta),
                "v6_sync" => {
                    let manual = meta["manual"] == true;
                    if !manual && !self.can_upgrade() {
                        self.send_safe_for(conn_id,&json!({"type":"pong","mic_active":self.mic_gate_active.load(Ordering::Relaxed)}),&[]);
                        continue;
                    }
                    let cfg = self.cfg.lock().unwrap().clone();
                    let peer_v6 = meta.get("ipv6").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let force = meta.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                    let delay_ms = meta.get("delay_ms").and_then(|v| v.as_u64()).unwrap_or(0).min(2000);
                    let my_v6 = get_outbound_global_ipv6(if peer_v6.is_empty() { "2400:3200::1" } else { &peer_v6 });
                    let mic_active = self.mic_gate_active.load(Ordering::Relaxed);

                    if delay_ms > 0 && !peer_v6.is_empty() {
                        if let Some(ref mv6) = my_v6 {
                            let _ = self.send_safe_for(
                                conn_id,
                                &serde_json::json!({"type":"v6_ack","ipv6":mv6,"force":force,"delayed":true,"mic_active":mic_active}),
                                &[],
                            );
                        } else {
                            let _ = self.send_safe_for(
                                conn_id,
                                &serde_json::json!({"type":"pong","delayed":true,"mic_active":mic_active}),
                                &[],
                            );
                        }
                        let stop_cl = Arc::clone(&stop);
                        let gen_cl = Arc::clone(&self.generation);
                        let ep_cl = Arc::clone(&self.last_peer_ep);
                        let telemetry = self.telemetry.clone();
                        let seq = self.conn_seq.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(delay_ms));
                            if stop_cl.load(Ordering::Relaxed)
                                || gen_cl.load(Ordering::Relaxed) != gen
                                || seq.load(Ordering::SeqCst) != conn_id
                                || (!manual && telemetry.read().unwrap().apollo_session != "idle")
                            {
                                return;
                            }
                            if hot_update_wireguard_endpoint(
                                &cfg.wg_exe,
                                &cfg.wg_interface,
                                &cfg.peer_wg_pubkey,
                                &peer_v6,
                                cfg.wg_port,
                                &cfg.wg_conf_path,
                            ) {
                                *ep_cl.lock().unwrap() = peer_v6;
                            }
                        });
                    } else {
                        let cur_ep = self.last_peer_ep.lock().unwrap().clone();
                        if (manual || self.can_upgrade())
                            && !peer_v6.is_empty()
                            && (force || peer_v6 != cur_ep)
                        {
                            if hot_update_wireguard_endpoint(
                                &cfg.wg_exe,
                                &cfg.wg_interface,
                                &cfg.peer_wg_pubkey,
                                &peer_v6,
                                cfg.wg_port,
                                &cfg.wg_conf_path,
                            ) {
                                *self.last_peer_ep.lock().unwrap() = peer_v6;
                            }
                        }
                        if let Some(mv6) = my_v6 {
                            let _ = self.send_safe_for(
                                conn_id,
                                &serde_json::json!({"type":"v6_ack","ipv6":mv6,"force":force,"mic_active":mic_active}),
                                &[],
                            );
                        } else {
                            let _ = self.send_safe_for(
                                conn_id,
                                &serde_json::json!({"type":"pong","mic_active":mic_active}),
                                &[],
                            );
                        }
                    }
                }
                "v6_ack" => {
                    if let Some(ma) = meta.get("mic_active").and_then(|v| v.as_bool()) {
                        self.apply_mic_gate(ma);
                    }
                    if let Some(hv6) = meta.get("ipv6").and_then(|v| v.as_str()) {
                        if !hv6.is_empty() {
                            *self.last_host_v6.lock().unwrap() = hv6.to_string();
                        }
                    }
                }
                "mic_gate" => {
                    let active = meta.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                    self.apply_mic_gate(active);
                }
                "pong" => {
                    if let Some(ma) = meta.get("mic_active").and_then(|v| v.as_bool()) {
                        self.apply_mic_gate(ma);
                    }
                }
                "ping" => {
                    let ma = self.mic_gate_active.load(Ordering::Relaxed);
                    let _ = self.send_safe_for(
                        conn_id,
                        &serde_json::json!({"type":"pong","mic_active":ma}),
                        &[],
                    );
                }
                _ => {}
            }
        }
        // Only clear active_writer & sync_connected if this socket is still the active connection.
        let mut cleared_writer = false;
        {
            let mut guard = self.active_writer.lock().unwrap();
            if matches!(*guard, Some((id, _)) if id == conn_id) {
                *guard = None;
                cleared_writer = true;
            }
        }
        if cleared_writer || self.conn_seq.load(Ordering::SeqCst) == conn_id {
            let mut p = self.path.lock().unwrap();
            if self.conn_seq.load(Ordering::SeqCst) != conn_id {
                return;
            }
            p.pending = None;
            if p.gate.generation == conn_id {
                self.drive_gate(&mut p.gate, GateEvent::Disconnected(conn_id));
            }
            if let Ok(mut t) = self.telemetry.write() {
                if self.conn_seq.load(Ordering::SeqCst) == conn_id {
                    t.sync_connected = false;
                    t.peer_gate_capable = false;
                    if t.mode == "client" {
                        t.apollo_session = "unknown".into();
                        t.apollo_gate_verified = false;
                        t.apollo_stream_path = "unknown".into();
                    }
                }
            }
        }
    }

    fn apply_mic_gate(&self, active: bool) {
        let cfg = self.cfg.lock().unwrap().clone();
        let effective = if !self.mic_enabled.load(Ordering::Relaxed) {
            false
        } else if cfg.mic_gate_mode == "always" {
            true
        } else {
            active
        };
        let prev = self.mic_gate_active.swap(effective, Ordering::Relaxed);
        if prev != effective {
            self.push_log(if effective {
                "隐私麦克风闸门 -> 开启（串流进行中）"
            } else {
                "隐私麦克风闸门 -> 关闭（串流已结束）"
            });
        }
    }

    fn run_host_loop(self: Arc<Self>, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let mut listener_opt = None;
        let mut saw_addr_in_use = false;
        for _ in 0..8 {
            if self.is_gen_stopped(gen, &stop) {
                return;
            }
            match TcpListener::bind(("0.0.0.0", cfg.sync_port)) {
                Ok(l) => {
                    listener_opt = Some(l);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    saw_addr_in_use = true;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    self.push_log(&format!("Host 监听 {} 失败: {e}", cfg.sync_port));
                    return;
                }
            }
        }
        let listener = match listener_opt {
            Some(l) => l,
            None => {
                if saw_addr_in_use && !self.is_gen_stopped(gen, &stop) {
                    // Existing StreamSyncHost is already running on sync_port — switch cleanly to passive monitor mode!
                    if let Ok(mut t) = self.telemetry.write() {
                        t.external_sync_detected = true;
                        t.sync_connected = true;
                        t.carrier_state = "external".to_string();
                    }
                    self.push_log("检测到外部同步后台已在运行，自动切换为安全协同监控模式");
                }
                return;
            }
        };
        let _ = listener.set_nonblocking(true);
        self.push_log(&format!("Host 服务监听 0.0.0.0:{}", cfg.sync_port));

        // Start clipboard watcher
        let me_clip = Arc::clone(&self);
        let stop_clip = Arc::clone(&stop);
        std::thread::spawn(move || me_clip.clipboard_watcher_loop(gen, stop_clip));

        // Start Host MicReceiver UDP + VB-CABLE playback + Apollo privacy gate watcher
        if cfg.mic_enabled {
            let me_mic = Arc::clone(&self);
            let stop_mic = Arc::clone(&stop);
            std::thread::spawn(move || me_mic.run_host_mic_receiver(gen, stop_mic));
        }

        let allowed = ["10.126.126.", "10.126.127.", "127.0.0."];
        while !self.is_gen_stopped(gen, &stop) {
            match listener.accept() {
                Ok((mut conn, addr)) => {
                    let ip = addr.ip().to_string();
                    if !allowed.iter().any(|p| ip.starts_with(p)) {
                        continue;
                    }
                    // On Windows (Winsock2), accepted sockets inherit the listener's non-blocking mode.
                    // Restore blocking mode before configuring timeouts, reading frames, or cloning.
                    if conn.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(8)));
                    let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = conn.set_nodelay(true);
                    let Ok((meta, _)) = recv_frame_json(&mut conn) else {
                        continue;
                    };
                    let tok = meta.get("token").and_then(|v| v.as_str()).unwrap_or("");
                    if meta.get("type").and_then(|v| v.as_str()) != Some("auth")
                        || !tokens_equal_ct(tok, &cfg.sync_token)
                    {
                        continue;
                    }
                    let ma = self.mic_gate_active.load(Ordering::Relaxed);
                    if send_frame_json(
                        &mut conn,
                        &serde_json::json!({"type":"auth_ok","path_gate_v":1,"mic_active":ma,"delayed_v6":true}),
                        &[],
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
                    let Ok(writer) = conn.try_clone() else {
                        continue;
                    };
                    let conn_id = self.conn_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    {
                        let mut guard = self.active_writer.lock().unwrap();
                        if let Some((_, ref prev)) = *guard {
                            let _ = prev.shutdown(Shutdown::Both);
                        }
                        *guard = Some((conn_id, writer));
                    }
                    self.connect_path(conn_id, meta["path_gate_v"] == 1);
                    if let Ok(mut t) = self.telemetry.write() {
                        t.sync_connected = true;
                        t.active_control_host = addr.to_string();
                    }
                    self.push_log(&format!("客户端已连接 {addr}"));
                    let me_inc = Arc::clone(&self);
                    let stop_inc = Arc::clone(&stop);
                    std::thread::spawn(move || {
                        me_inc.handle_incoming_loop(gen, conn_id, stop_inc, conn, addr.to_string())
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }

    pub fn recheck(&self) {
        let cfg = self.cfg.lock().unwrap().clone();
        if cfg.mode == "client" {
            self.measure_health(&cfg);
        } else if cfg.mode == "host" {
            let mut p = self.path.lock().unwrap();
            p.gate.last_apply_ms = None;
            self.drive_gate(&mut p.gate, GateEvent::Direct(cfg.network_mode == "direct"));
            self.send_path_status(&p.gate);
        }
    }

    fn measure_health(&self, cfg: &AppConfig) {
        let id = self.conn_seq.load(Ordering::SeqCst);
        let generation = self.generation.load(Ordering::SeqCst);
        let service = format!("WireGuardTunnel${}", cfg.wg_interface);
        let (ok, rtt) = if service_is_running(&service) {
            std::thread::scope(|s| {
                let ping = s.spawn(|| ping_rtt_ms("10.126.127.1", 1, 350));
                let ok = crate::network_probe::probe_apollo_serverinfo("10.126.127.1", 47989, 1200)
                    .is_ok();
                (ok, ping.join().unwrap_or(None))
            })
        } else {
            (false, None)
        };
        let wg = service_is_running(&service);
        let rtt = if wg { rtt } else { None };
        let p = self.path.lock().unwrap();
        if self.conn_seq.load(Ordering::SeqCst) != id
            || self.generation.load(Ordering::SeqCst) != generation
        {
            return;
        }
        {
            let mut t = self.telemetry.write().unwrap();
            t.rtt_127_ms = rtt;
            t.client_127_rtt_ms = rtt;
            t.client_127_ok = Some(wg && ok);
            self.measured_ms.store(clock_ms(), Ordering::Relaxed);
            t.client_health_age_ms = Some(0);
            if p.last_status
                .is_none_or(|s| s.elapsed() > Duration::from_secs(8))
            {
                t.apollo_gate_verified = false;
                t.apollo_session = "unknown".into();
                t.apollo_stream_path = "unknown".into();
            }
            if !t.peer_gate_capable || t.mode != "client" {
                return;
            }
        }
        let seq = self.sample_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.send_safe_for(id,&json!({"type":"path_health","seq":seq,"v127_ok":wg && ok,"rtt_127_ms":rtt,
            "apollo_127_ok":ok,"moonlight_running":!crate::moonlight::find_moonlight_pids().is_empty()}),&[]);
    }

    fn health_worker(&self, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        while !self.is_gen_stopped(gen, &stop) {
            let start = Instant::now();
            self.measure_health(&cfg);
            std::thread::sleep(Duration::from_secs(2).saturating_sub(start.elapsed()));
        }
    }

    fn run_host_apollo_watcher(&self, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let mut tracker = ApolloLogTracker::new(&cfg.apollo_log_path);
        while !self.is_gen_stopped(gen, &stop) {
            #[cfg(test)]
            let local = tracker.poll_process(Some((1, 0)), clock_ms());
            #[cfg(not(test))]
            let local = tracker.poll(clock_ms());
            #[cfg(test)]
            let flow: Option<ApolloFlowSnapshot> = None;
            #[cfg(not(test))]
            let flow = helper_data::<ApolloFlowSnapshot>(HelperAction::GetApolloFlowStats).ok();
            let session = if local == Session::Active {
                local
            } else {
                flow.as_ref().map_or(local, |v| v.session)
            };
            {
                let mut p = self.path.lock().unwrap();
                if self.is_gen_stopped(gen, &stop) {
                    return;
                }
                {
                    let mut t = self.telemetry.write().unwrap();
                    t.apollo_streaming = session == Session::Active;
                    t.apollo_stream_path = flow
                        .as_ref()
                        .map(|f| wire_name(f.stream_path))
                        .unwrap_or_else(|| "unknown".into());
                    t.apollo_video_127_bps = flow.as_ref().and_then(|f| f.video_127_bps);
                    t.apollo_video_126_bps = flow.as_ref().and_then(|f| f.video_126_bps);
                }
                if p.gate.verified
                    && !self
                        .gate_request(HelperAction::GetApollo126Gate)
                        .is_ok_and(|s| {
                            s.verified && s.epoch == p.gate.epoch && s.desired == p.gate.desired
                        })
                {
                    p.gate.verified = false;
                    p.gate.last_apply_ms = None;
                }
                self.drive_gate(&mut p.gate, GateEvent::Session(session));
                self.send_path_status(&p.gate);
            }
            let active = self.mic_enabled.load(Ordering::Relaxed)
                && (cfg.mic_gate_mode == "always" || session == Session::Active);
            let prev = self.mic_gate_active.swap(active, Ordering::Relaxed);
            if prev != active {
                let _ = self.send_safe(&serde_json::json!({"type":"mic_gate","active":active}), &[]);
                self.push_log(if active {
                    "检测到 Moonlight 已推流 -> 开启虚拟麦克风"
                } else {
                    "Moonlight 已断开 -> 关闭虚拟麦克风"
                });
            }
            for _ in 0..10 {
                if self.is_gen_stopped(gen, &stop) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn run_host_mic_receiver(&self, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let mut sock_opt = None;
        for _ in 0..10 {
            if self.is_gen_stopped(gen, &stop) {
                return;
            }
            match UdpSocket::bind(("0.0.0.0", cfg.mic_port)) {
                Ok(s) => {
                    sock_opt = Some(s);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => return,
            }
        }
        let Some(sock) = sock_opt else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

        let queue = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::with_capacity(4)));
        let cond = Arc::new(Condvar::new());
        let last_rx_ms = Arc::new(AtomicU64::new(0));
        let stop_play = Arc::clone(&stop);

        let q_play = Arc::clone(&queue);
        let c_play = Arc::clone(&cond);
        let rx_play = Arc::clone(&last_rx_ms);
        let out_match = cfg.mic_output_device.clone();
        std::thread::spawn(move || {
            run_wave_out_playback(&out_match, &q_play, &c_play, &rx_play, &stop_play, now_epoch_ms);
        });

        let allowed = ["10.126.126.", "10.126.127.", "127.0.0."];
        let tok_bytes = cfg.sync_token.as_bytes().to_vec();
        let mut buf = [0u8; 2048];
        while !self.is_gen_stopped(gen, &stop) {
            let Ok((n, src)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if !self.mic_enabled.load(Ordering::Relaxed) {
                continue;
            }
            let rip = src.ip().to_string();
            if !allowed.iter().any(|p| rip.starts_with(p)) {
                continue;
            }
            let Some((_seq, pcm)) = parse_mic_packet(&buf[..n], &tok_bytes) else {
                continue;
            };
            self.mic_rms.store(pcm16_rms(&pcm), Ordering::Relaxed);
            last_rx_ms.store(now_epoch_ms(), Ordering::Relaxed);
            let mut g = queue.lock().unwrap();
            if g.len() >= 3 {
                g.pop_front();
            }
            g.push_back(pcm);
            cond.notify_one();
        }
        cond.notify_all();
    }

    fn run_client_mic_sender(&self, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
            return;
        };
        let mut seq: u32 = 0;
        let tok = cfg.sync_token.as_bytes().to_vec();

        while !self.is_gen_stopped(gen, &stop) {
            if !self.mic_gate_active.load(Ordering::Relaxed) || !self.mic_enabled.load(Ordering::Relaxed) {
                self.mic_rms.store(0, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let mut cached_target = format!("{}:{}", self.resolve_client_mic_target_ip(), cfg.mic_port);
            let mut last_resolve = Instant::now();
            run_wave_in_capture(
                &cfg.mic_input_device,
                cfg.mic_vad_enabled,
                &self.mic_gate_active,
                &stop,
                &self.mic_rms,
                |frame| {
                    if !self.mic_enabled.load(Ordering::Relaxed) {
                        return;
                    }
                    if last_resolve.elapsed() >= Duration::from_secs(1) {
                        cached_target = format!("{}:{}", self.resolve_client_mic_target_ip(), cfg.mic_port);
                        last_resolve = Instant::now();
                    }
                    if frame.len() == MIC_FRAME_BYTES {
                        seq = seq.wrapping_add(1);
                        let pkt = build_mic_packet(&tok, seq, frame);
                        let _ = sock.send_to(&pkt, &cached_target);
                    }
                },
            );
        }
    }

    fn run_client_loop(self: Arc<Self>, gen: u64, stop: Arc<AtomicBool>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let me_clip = Arc::clone(&self);
        let stop_clip = Arc::clone(&stop);
        std::thread::spawn(move || me_clip.clipboard_watcher_loop(gen, stop_clip));

        if cfg.mic_enabled {
            let me_mic = Arc::clone(&self);
            let stop_mic = Arc::clone(&stop);
            std::thread::spawn(move || me_mic.run_client_mic_sender(gen, stop_mic));
        }

        let me_hb = Arc::clone(&self);
        let stop_hb = Arc::clone(&stop);
        std::thread::spawn(move || me_hb.run_client_heartbeat(gen, stop_hb));

        let mut last_disconnect: Option<Instant> = None;
        while !self.is_gen_stopped(gen, &stop) {
            let cfg_now = self.cfg.lock().unwrap().clone();
            let mut connected = false;
            for host in &cfg_now.host_targets {
                if self.is_gen_stopped(gen, &stop) {
                    return;
                }
                let Ok(addr) = format!("{host}:{}", cfg_now.sync_port).parse() else {
                    continue;
                };
                let Ok(mut sock) = TcpStream::connect_timeout(&addr, Duration::from_millis(2500)) else {
                    continue;
                };
                if sock.set_nonblocking(false).is_err() {
                    continue;
                }
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_nodelay(true);
                if send_frame_json(
                    &mut sock,
                    &serde_json::json!({"type":"auth","path_gate_v":1,"token":cfg_now.sync_token}),
                    &[],
                )
                .is_err()
                {
                    continue;
                }
                let Ok((reply, _)) = recv_frame_json(&mut sock) else {
                    continue;
                };
                if reply.get("type").and_then(|v| v.as_str()) != Some("auth_ok") {
                    continue;
                }
                let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(writer) = sock.try_clone() else {
                    continue;
                };
                let conn_id = self.conn_seq.fetch_add(1, Ordering::SeqCst) + 1;
                *self.active_host.write().unwrap() = host.clone();
                {
                    let mut guard = self.active_writer.lock().unwrap();
                    if let Some((_, ref prev)) = *guard {
                        let _ = prev.shutdown(Shutdown::Both);
                    }
                    *guard = Some((conn_id, writer));
                }
                self.connect_path(conn_id, reply["path_gate_v"] == 1);
                if let Ok(mut t) = self.telemetry.write() {
                    t.sync_connected = true;
                    t.active_control_host = host.clone();
                }
                if let Some(ma) = reply.get("mic_active").and_then(|v| v.as_bool()) {
                    self.apply_mic_gate(ma);
                }
                self.push_log(&format!("已连接到主机控制通道 {host}:{}", cfg_now.sync_port));
                connected = true;
                self.handle_incoming_loop(gen, conn_id, Arc::clone(&stop), sock, host.clone());
                if self.conn_seq.load(Ordering::SeqCst) == conn_id {
                    *self.active_host.write().unwrap() = String::new();
                }
                last_disconnect = Some(Instant::now());
                break;
            }
            if !connected {
                if cfg_now.mic_enabled
                    && cfg_now.mic_gate_mode != "always"
                    && last_disconnect
                        .map(|t| t.elapsed() >= Duration::from_secs(15))
                        .unwrap_or(false)
                {
                    self.apply_mic_gate(false);
                }
                for _ in 0..10 {
                    if self.is_gen_stopped(gen, &stop) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            } else {
                for _ in 0..4 {
                    if self.is_gen_stopped(gen, &stop) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    fn run_client_heartbeat(&self, gen: u64, stop: Arc<AtomicBool>) {
        let mut last_v6: Option<String> = get_outbound_global_ipv6("2400:3200::1");
        let mut last_v4: Option<String> = get_outbound_local_ipv4("223.5.5.5");
        let mut v6_missing_since: Option<Instant> = if last_v6.is_none() { Some(Instant::now()) } else { None };
        let mut v6_miss_count: u32 = 0;
        let mut last_hb = Instant::now() - Duration::from_secs(5);
        let mut v6_blocked_ip = String::new();
        let mut drain_attempts: HashMap<String, u32> = HashMap::new();
        let mut last_drain = Instant::now() - Duration::from_secs(30);

        while !self.is_gen_stopped(gen, &stop) {
            for _ in 0..10 {
                if self.is_gen_stopped(gen, &stop) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let cfg = self.cfg.lock().unwrap().clone();
            let probe = {
                let lh = self.last_host_v6.lock().unwrap();
                if lh.is_empty() { "2400:3200::1".to_string() } else { lh.clone() }
            };
            let cur_v6 = get_outbound_global_ipv6(&probe);
            let v4_fb_probe = if cfg.host_ipv4_fallback.is_empty() { "223.5.5.5" } else { &cfg.host_ipv4_fallback };
            let cur_v4 = get_outbound_local_ipv4(v4_fb_probe);
            let manual = self.manual_upgrade_req.swap(false, Ordering::Relaxed);
            if !manual && !self.can_upgrade() {
                self.send_safe(&json!({"type":"ping"}), &[]);
                continue;
            }
            if manual {
                v6_blocked_ip.clear();
                drain_attempts.clear();
            }

            if cur_v6.is_none() && v6_missing_since.is_none() {
                v6_missing_since = Some(Instant::now());
            }

            let changed = cur_v6 != last_v6 || cur_v4 != last_v4;
            if changed {
                self.push_log(&format!("本地网络变化: v6 {:?} -> {:?}", last_v6, cur_v6));
                last_v6 = cur_v6.clone();
                last_v4 = cur_v4.clone();
                if *self.active_host.read().unwrap() == "10.126.127.1" && tcp_reachable("10.126.126.1", cfg.sync_port, 600) {
                    self.close_active_writer();
                }
            }

            let v6_missing_ready = cur_v6.is_none()
                && !cfg.host_ipv4_fallback.is_empty()
                && v6_missing_since
                    .map(|t| t.elapsed() >= Duration::from_secs(3))
                    .unwrap_or(false)
                && *self.last_peer_ep.lock().unwrap() != cfg.host_ipv4_fallback;

            if changed || manual || v6_missing_ready || last_hb.elapsed() >= Duration::from_secs(3) {
                last_hb = Instant::now();
                if let Some(ref v6) = cur_v6 {
                    v6_missing_since = None;
                    v6_miss_count = 0;
                    if !v6_blocked_ip.is_empty() && v6_blocked_ip != *v6 {
                        v6_blocked_ip.clear();
                    }
                    let rt_ep = get_runtime_wg_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey).unwrap_or_default();
                    let host_v6 = self.last_host_v6.lock().unwrap().clone();
                    if is_ipv4_endpoint(&rt_ep)
                        && !host_v6.is_empty()
                        && v6 != &v6_blocked_ip
                        && drain_attempts.get(v6).copied().unwrap_or(0) < 2
                        && (manual || last_drain.elapsed() >= Duration::from_secs(15))
                    {
                        let act_host = self.active_host.read().unwrap().clone();
                        if act_host == "10.126.127.1" {
                            if tcp_reachable("10.126.126.1", cfg.sync_port, 800) {
                                self.close_active_writer();
                                continue;
                            }
                            let _ = self.send_safe(&serde_json::json!({"type":"ping"}), &[]);
                        } else if act_host == "10.126.126.1" {
                            let att = drain_attempts.get(v6).copied().unwrap_or(0) + 1;
                            drain_attempts.insert(v6.clone(), att);
                            last_drain = Instant::now();
                            self.push_log(&format!("检测到卡在 IPv4 ({rt_ep})，执行无回弹 IPv6 切换 ({att}/2)"));

                            if !manual && !self.can_upgrade() {
                                continue;
                            }
                            control_wg_service(&cfg.wg_interface, "stop");
                            let _ = persist_wg_conf_endpoint(&cfg.wg_conf_path, &host_v6, cfg.wg_port);
                            std::thread::sleep(Duration::from_millis(350));
                            let _ = self.send_safe(&serde_json::json!({"type":"v6_sync","manual":manual,"ipv6":v6,"force":true}), &[]);
                            std::thread::sleep(Duration::from_millis(600));
                            control_wg_service(&cfg.wg_interface, "start");
                            std::thread::sleep(Duration::from_millis(500));
                            let _ = hot_update_wireguard_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey, &host_v6, cfg.wg_port, &cfg.wg_conf_path);
                            std::thread::sleep(Duration::from_millis(500));

                            let ping_ok = ping_rtt_ms("10.126.127.1", 2, 600).is_some();
                            let new_ep = get_runtime_wg_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey).unwrap_or_default();
                            if ping_ok && !is_ipv4_endpoint(&new_ep) {
                                drain_attempts.remove(v6);
                                v6_blocked_ip.clear();
                                self.push_log(&format!("IPv6 直连切换成功 -> {new_ep}"));
                            } else if !cfg.host_ipv4_fallback.is_empty() {
                                if att >= 2 {
                                    v6_blocked_ip = v6.clone();
                                }
                                let _ = hot_update_wireguard_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey, &cfg.host_ipv4_fallback, cfg.wg_port, &cfg.wg_conf_path);
                            }
                            continue;
                        }
                    } else if !is_ipv4_endpoint(&rt_ep) {
                        drain_attempts.remove(v6);
                    }
                    let _ = self.send_safe(&serde_json::json!({"type":"v6_sync","manual":manual,"ipv6":v6,"force":changed}), &[]);
                } else {
                    v6_miss_count = v6_miss_count.saturating_add(1);
                    let debounced = v6_missing_since
                        .map(|t| t.elapsed() >= Duration::from_secs(3))
                        .unwrap_or(false)
                        || (changed && v6_miss_count >= 2);
                    if debounced && !cfg.host_ipv4_fallback.is_empty() && *self.last_peer_ep.lock().unwrap() != cfg.host_ipv4_fallback {
                        if hot_update_wireguard_endpoint(&cfg.wg_exe, &cfg.wg_interface, &cfg.peer_wg_pubkey, &cfg.host_ipv4_fallback, cfg.wg_port, &cfg.wg_conf_path) {
                            *self.last_peer_ep.lock().unwrap() = cfg.host_ipv4_fallback.clone();
                        }
                    }
                    let _ = self.send_safe(&serde_json::json!({"type":"ping"}), &[]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32_media::hash_text_digest;

    #[test]
    fn stream_handshake_checks_generation_epoch_and_request() {
        let host = SyncController::new(AppConfig {
            mode: "host".into(),
            ..Default::default()
        });
        let client = SyncController::new(AppConfig {
            mode: "client".into(),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client_reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut host_reader = listener.accept().unwrap().0;
        for (controller, socket) in [(&host, &host_reader), (&client, &client_reader)] {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            *controller.active_writer.lock().unwrap() = Some((2, socket.try_clone().unwrap()));
            controller.conn_seq.store(2, Ordering::SeqCst);
            controller.connect_path(2, true);
            controller.telemetry.write().unwrap().sync_connected = true;
        }
        host.drive_gate(
            &mut host.path.lock().unwrap().gate,
            GateEvent::Session(Session::Idle),
        );
        for seq in 1..=3 {
            client.sample_seq.store(seq, Ordering::SeqCst);
            host.path_message(
                2,
                &json!({"type":"path_health","seq":seq,"v127_ok":true,"apollo_127_ok":true}),
            );
            let (status, _) = recv_frame_json(&mut client_reader).unwrap();
            client.path_message(2, &status);
        }
        assert_eq!(
            client.snapshot_telemetry().apollo_gate_126,
            "blocked_new_126"
        );
        let worker = client.clone();
        let launch = std::thread::spawn(move || worker.prepare_stream(StreamTarget::Wg127, "req"));
        let (request, _) = recv_frame_json(&mut host_reader).unwrap();
        assert_eq!(request["type"], "prepare_stream");
        host.path_message(2, &request);
        let (ready, _) = recv_frame_json(&mut client_reader).unwrap();
        assert_eq!(ready["verified"], true);
        client.path_message(1, &ready);
        let mut stale = ready.clone();
        stale["gate_epoch"] = json!(0);
        client.path_message(2, &stale);
        let mut unrelated = ready.clone();
        unrelated["request_id"] = json!("different");
        client.path_message(2, &unrelated);
        assert!(client.path.lock().unwrap().pending.is_some());
        client.path_message(2, &ready);
        assert_eq!(launch.join().unwrap().unwrap(), 2);
        assert_eq!(host.snapshot_telemetry().apollo_session, "starting");
        assert!(!host.can_upgrade());
        host.path_message(2, &json!({"type":"release_stream","request_id":"req"}));
        assert!(host.can_upgrade());
    }

    #[test]
    fn test_wire_frame_and_clipboard_pack_roundtrip() {
        let text = "StreamLink 剪贴板 Rust <-> Python 协议兼容测试";
        let utf8 = text.as_bytes().to_vec();
        let digest = hash_text_digest(&utf8);
        let mut items = HashMap::new();
        items.insert("utf8".to_string(), utf8.clone());
        let (meta, payload) = pack_clipboard("text", &items, &digest).unwrap();
        let wire = encode_wire_frame(&meta, &payload).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let jh = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&wire).unwrap();
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (rx_meta, rx_pay) = recv_frame_json(&mut cli).unwrap();
        jh.join().unwrap();

        assert_eq!(rx_meta["type"], "clip");
        assert_eq!(rx_meta["sha256"], digest);
        let out = unpack_clipboard(&rx_meta, &rx_pay);
        assert_eq!(out["utf8"], utf8);
    }

    #[test]
    fn test_send_safe_for_reports_success_after_writing_frame() {
        let controller = SyncController::new(AppConfig::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut reader = TcpStream::connect(addr).unwrap();
        let (writer, _) = listener.accept().unwrap();
        let conn_id = 7;
        controller.conn_seq.store(conn_id, Ordering::SeqCst);
        *controller.active_writer.lock().unwrap() =
            Some((conn_id, writer.try_clone().unwrap()));

        assert!(controller.send_safe_for(conn_id, &json!({"type": "ping"}), &[]));
        let (meta, payload) = recv_frame_json(&mut reader).unwrap();
        assert_eq!(meta["type"], "ping");
        assert!(payload.is_empty());
    }

    #[test]
    fn test_cross_language_python_streamsync_interop() {
        let candidates = [
            std::env::var("USERPROFILE")
                .map(|u| format!(r"{u}\Tools\StreamSync\stream_sync.py"))
                .unwrap_or_default(),
            r"C:\Tools\StreamSync\stream_sync.py".to_string(),
        ];
        let Some(py_script) = candidates
            .into_iter()
            .find(|p| !p.is_empty() && std::path::Path::new(p).exists())
        else {
            return;
        };
        let py_exe = std::env::var("PYTHON").unwrap_or_else(|_| "python".to_string());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let tok = "interop_tok_32".to_string();
        let tok_srv = tok.clone();

        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let (auth, _) = recv_frame_json(&mut conn).unwrap();
            assert_eq!(auth["type"], "auth");
            assert_eq!(auth["token"], tok_srv);
            send_frame_json(
                &mut conn,
                &serde_json::json!({"type": "auth_ok", "mic_active": true, "delayed_v6": true}),
                &[],
            )
            .unwrap();

            let (clip_meta, clip_pay) = recv_frame_json(&mut conn).unwrap();
            let items = unpack_clipboard(&clip_meta, &clip_pay);
            let txt = String::from_utf8(items["utf8"].clone()).unwrap();
            assert_eq!(txt, "Py->Rust 互通 123!");

            let reply_txt = "Rust->Py 互通 OK!".as_bytes().to_vec();
            let reply_digest = hash_text_digest(&reply_txt);
            let mut r_items = HashMap::new();
            r_items.insert("utf8".to_string(), reply_txt);
            let (rmeta, rpay) = pack_clipboard("text", &r_items, &reply_digest).unwrap();
            send_frame_json(&mut conn, &rmeta, &rpay).unwrap();
        });

        let pcm = vec![0x2Au8; MIC_FRAME_BYTES];
        let rust_mic_hex = hex::encode(build_mic_packet(tok.as_bytes(), 99, &pcm));
        let py_code = format!(
            "import importlib.util, socket, hashlib; \
spec=importlib.util.spec_from_file_location('ss', r'{py_script}'); \
ss=importlib.util.module_from_spec(spec); spec.loader.exec_module(ss); \
s=socket.socket(); s.settimeout(5); s.connect(('127.0.0.1', {port})); \
ss.send_frame(s, {{'type':'auth','token':'{tok}'}}); \
ok,_=ss.recv_frame(s); assert ok['type']=='auth_ok' and ok['delayed_v6'] is True; \
raw='Py->Rust 互通 123!'.encode('utf-8'); \
d=hashlib.sha256(b'text:'+raw).hexdigest(); \
m,p=ss.pack_clipboard('text',{{'utf8':raw}},d); ss.send_frame(s,m,p); \
rm,rp=ss.recv_frame(s); rout=ss.unpack_clipboard(rm,rp); \
assert rout['utf8'].decode('utf-8')=='Rust->Py 互通 OK!'; \
seq,mp=ss.parse_mic_packet(bytes.fromhex('{rust_mic_hex}'), b'{tok}'); \
assert seq==99 and mp==bytes([0x2A])*{MIC_FRAME_BYTES}; \
print('INTEROP_PASS')"
        );
        let out = Command::new(&py_exe)
            .args(["-c", &py_code])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("spawn python interop");
        srv.join().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && stdout.contains("INTEROP_PASS"), "stdout={stdout} stderr={stderr}");
        let _ = parse_mic_packet(&hex::decode(&rust_mic_hex).unwrap(), tok.as_bytes()).unwrap();
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        pred()
    }

    #[test]
    fn test_loopback_host_client_e2e() {
        let sync_port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
            l.local_addr().unwrap().port()
        };
        let mic_port = {
            let u = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
            u.local_addr().unwrap().port()
        };
        let apollo_log = std::env::temp_dir().join(format!(
            "sl_loopback_apollo_{}_{}.log",
            std::process::id(),
            sync_port
        ));
        std::fs::write(&apollo_log, b"").expect("create apollo log");

        let tok = "e2e_sync_token_2026_abcd".to_string();

        let mut host_cfg = AppConfig::default();
        host_cfg.mode = "host".to_string();
        host_cfg.sync_port = sync_port;
        host_cfg.mic_port = mic_port;
        host_cfg.sync_token = tok.clone();
        host_cfg.mic_enabled = true;
        host_cfg.mic_gate_mode = "apollo".to_string();
        host_cfg.mic_output_device = "__nonexistent_e2e_wave_out__".to_string();
        host_cfg.apollo_log_path = apollo_log.to_string_lossy().to_string();
        host_cfg.wg_exe = String::new();
        host_cfg.wg_interface = "wg_test_isolated".into();
        host_cfg.wg_conf_path = String::new();
        host_cfg.signaling_url = String::new();

        // Probe OS clipboard writability BEFORE starting watchers so the probe write cannot race them.
        let clip_writable = {
            let mut probe = HashMap::new();
            probe.insert("utf8".to_string(), b"sl_e2e_probe".to_vec());
            write_clipboard("text", &probe)
        };

        let host_ctrl = SyncController::new(host_cfg.clone());
        host_ctrl.start();
        assert!(
            wait_until(Duration::from_secs(3), || tcp_reachable("127.0.0.1", sync_port, 150)),
            "host TCP listener did not come up"
        );

        // 1. Bad-token rejection over TCP
        {
            let mut bad = TcpStream::connect(("127.0.0.1", sync_port)).expect("connect bad");
            let _ = bad.set_read_timeout(Some(Duration::from_secs(2)));
            send_frame_json(&mut bad, &serde_json::json!({"type":"auth","token":"wrong_tok"}), &[]).unwrap();
            assert!(recv_frame_json(&mut bad).is_err(), "bad token must be rejected");
            assert!(!host_ctrl.snapshot_telemetry().sync_connected);
        }

        // 2. Valid auth -> auth_ok, ping -> pong, v6_sync -> pong/v6_ack, bidirectional clip frames
        let mut raw_cli = TcpStream::connect(("127.0.0.1", sync_port)).expect("connect raw_cli");
        let _ = raw_cli.set_read_timeout(Some(Duration::from_secs(3)));
        send_frame_json(&mut raw_cli, &serde_json::json!({"type":"auth","token":tok}), &[]).unwrap();
        let (auth_reply, _) = recv_frame_json(&mut raw_cli).expect("auth_ok reply");
        assert_eq!(auth_reply["type"], "auth_ok");
        assert_eq!(auth_reply["delayed_v6"], true);
        assert_eq!(auth_reply["mic_active"], false);

        send_frame_json(&mut raw_cli, &serde_json::json!({"type":"ping"}), &[]).unwrap();
        let (pong_reply, _) = recv_frame_json(&mut raw_cli).expect("pong reply");
        assert_eq!(pong_reply["type"], "pong");
        assert_eq!(pong_reply["mic_active"], false);

        // Brief idle gap ensures Host accepted socket stays in blocking mode (Winsock2 regression check)
        std::thread::sleep(Duration::from_millis(30));
        send_frame_json(
            &mut raw_cli,
            &serde_json::json!({"type":"v6_sync","ipv6":"","force":false}),
            &[],
        )
        .unwrap();
        let (v6_reply, _) = recv_frame_json(&mut raw_cli).expect("v6_sync reply");
        let v6_rtype = v6_reply.get("type").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            v6_rtype == "v6_ack" || v6_rtype == "pong",
            "unexpected v6_sync reply: {v6_reply}"
        );
        if v6_rtype == "v6_ack" {
            assert!(!v6_reply["ipv6"].as_str().unwrap_or("").is_empty());
        }
        assert_eq!(v6_reply["mic_active"], false);

        // Host -> Client clip frame over live socket
        let h2c_utf8 = b"StreamLink Host->Client E2E clip".to_vec();
        let h2c_digest = hash_text_digest(&h2c_utf8);
        let mut h2c_items = HashMap::new();
        h2c_items.insert("utf8".to_string(), h2c_utf8.clone());
        let (h2c_meta, h2c_pay) = pack_clipboard("text", &h2c_items, &h2c_digest).unwrap();
        assert!(host_ctrl.send_safe(&h2c_meta, &h2c_pay));
        let (rx_clip_meta, rx_clip_pay) = recv_frame_json(&mut raw_cli).expect("host->client clip");
        assert_eq!(rx_clip_meta["type"], "clip");
        assert_eq!(rx_clip_meta["sha256"], h2c_digest);
        assert_eq!(unpack_clipboard(&rx_clip_meta, &rx_clip_pay)["utf8"], h2c_utf8);

        // Client -> Host clip frame + ping barrier
        let c2h_utf8 = b"StreamLink Client->Host E2E clip".to_vec();
        let c2h_digest = hash_text_digest(&c2h_utf8);
        let mut c2h_items = HashMap::new();
        c2h_items.insert("utf8".to_string(), c2h_utf8);
        let (c2h_meta, c2h_pay) = pack_clipboard("text", &c2h_items, &c2h_digest).unwrap();
        send_frame_json(&mut raw_cli, &c2h_meta, &c2h_pay).unwrap();
        send_frame_json(&mut raw_cli, &serde_json::json!({"type":"ping"}), &[]).unwrap();
        let (pong2, _) = recv_frame_json(&mut raw_cli).expect("post-clip pong");
        assert_eq!(pong2["type"], "pong");

        // 3. Spin up real Client SyncController while raw_cli is still open:
        //    verifies old-socket disconnect does NOT clobber newer client's active_writer/sync_connected!
        let mut client_cfg = AppConfig::default();
        client_cfg.mode = "client".to_string();
        client_cfg.host_targets = vec!["127.0.0.1".to_string()];
        client_cfg.sync_port = sync_port;
        client_cfg.mic_port = mic_port;
        client_cfg.sync_token = tok.clone();
        client_cfg.mic_enabled = true;
        client_cfg.mic_gate_mode = "apollo".to_string();
        client_cfg.wg_exe = String::new();
        client_cfg.wg_interface = "wg_test_isolated".into();
        client_cfg.wg_conf_path = String::new();
        client_cfg.signaling_url = String::new();

        let client_ctrl = SyncController::new(client_cfg);
        client_ctrl.start();
        assert!(
            wait_until(Duration::from_secs(4), || {
                client_ctrl.snapshot_telemetry().sync_connected
                    && host_ctrl.snapshot_telemetry().sync_connected
            }),
            "client and host controllers did not connect"
        );
        drop(raw_cli);
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            host_ctrl.snapshot_telemetry().sync_connected,
            "old disconnected socket must not clear newer client's sync_connected"
        );
        assert!(
            host_ctrl.active_writer.lock().unwrap().is_some(),
            "old disconnected socket must not clear newer client's active_writer"
        );

        // 4. Bidirectional clip delivery between real Client and Host SyncControllers
        let c2h_utf8_2 = b"Controller Client->Host clip".to_vec();
        let c2h_digest_2 = hash_text_digest(&c2h_utf8_2);
        let mut c2h_items_2 = HashMap::new();
        c2h_items_2.insert("utf8".to_string(), c2h_utf8_2);
        let (c2h_meta_2, c2h_pay_2) = pack_clipboard("text", &c2h_items_2, &c2h_digest_2).unwrap();
        assert!(client_ctrl.send_safe(&c2h_meta_2, &c2h_pay_2));
        if clip_writable {
            assert!(
                wait_until(Duration::from_secs(2), || {
                    *host_ctrl.last_hash.lock().unwrap() == c2h_digest_2
                }),
                "host did not apply client->host clipboard frame"
            );
        }

        let h2c_utf8_2 = b"Controller Host->Client clip".to_vec();
        let h2c_digest_2 = hash_text_digest(&h2c_utf8_2);
        let mut h2c_items_2 = HashMap::new();
        h2c_items_2.insert("utf8".to_string(), h2c_utf8_2);
        let (h2c_meta_2, h2c_pay_2) = pack_clipboard("text", &h2c_items_2, &h2c_digest_2).unwrap();
        assert!(host_ctrl.send_safe(&h2c_meta_2, &h2c_pay_2));
        if clip_writable {
            assert!(
                wait_until(Duration::from_secs(2), || {
                    *client_ctrl.last_hash.lock().unwrap() == h2c_digest_2
                }),
                "client did not apply host->client clipboard frame"
            );
        }

        // 5. Real mic_gate propagation via Apollo log watcher (Host -> Client)
        std::fs::write(&apollo_log, b"[2026] CLIENT CONNECTED\n").unwrap();
        assert!(
            wait_until(Duration::from_secs(4), || {
                host_ctrl.snapshot_telemetry().mic_gate_active
                    && client_ctrl.snapshot_telemetry().mic_gate_active
            }),
            "mic_gate=true did not propagate from host to client"
        );
        std::fs::write(&apollo_log, b"[2026] CLIENT CONNECTED\n[2026] CLIENT DISCONNECTED\n").unwrap();
        assert!(
            wait_until(Duration::from_secs(4), || {
                !host_ctrl.snapshot_telemetry().mic_gate_active
                    && !client_ctrl.snapshot_telemetry().mic_gate_active
            }),
            "mic_gate=false did not propagate from host to client"
        );

        // 6. UDP SM16 mic packet delivery + bad-token rejection
        std::thread::sleep(Duration::from_millis(120));
        host_ctrl.mic_rms.store(0, Ordering::Relaxed);
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind test udp");
        let speech: Vec<u8> = [3000i16; MIC_FRAME_BYTES / 2]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let bad_pkt = build_mic_packet(b"invalid_mic_token", 1, &speech);
        udp.send_to(&bad_pkt, ("127.0.0.1", mic_port)).unwrap();
        std::thread::sleep(Duration::from_millis(180));
        assert_eq!(
            host_ctrl.snapshot_telemetry().mic_rms,
            0,
            "UDP SM16 packet with bad token must be rejected"
        );

        let good_pkt = build_mic_packet(tok.as_bytes(), 2, &speech);
        assert!(
            wait_until(Duration::from_secs(2), || {
                let _ = udp.send_to(&good_pkt, ("127.0.0.1", mic_port));
                host_ctrl.snapshot_telemetry().mic_rms >= 2500
            }),
            "valid UDP SM16 packet was not received by host mic receiver"
        );

        // 7. Dynamic client mic target routing (live connected check + deterministic stopped-controller transitions)
        assert_eq!(client_ctrl.resolve_client_mic_target_ip(), "127.0.0.1");
        let static_cli = SyncController::new(AppConfig::default());
        assert_eq!(static_cli.resolve_client_mic_target_ip(), "10.126.127.1");
        static_cli.telemetry.write().unwrap().rtt_126_ms = Some(25);
        assert_eq!(static_cli.resolve_client_mic_target_ip(), "10.126.126.1");
        *static_cli.active_host.write().unwrap() = "10.126.126.1".to_string();
        static_cli.telemetry.write().unwrap().rtt_126_ms = None;
        assert_eq!(static_cli.resolve_client_mic_target_ip(), "10.126.126.1");
        static_cli.telemetry.write().unwrap().rtt_127_ms = Some(9);
        assert_eq!(static_cli.resolve_client_mic_target_ip(), "10.126.127.1");

        // 8. Per-generation stop flag stays permanently true after restart() and host reclaims port
        client_ctrl.stop_all();
        let gen1_stop = Arc::clone(&host_ctrl.current_stop.lock().unwrap());
        assert!(!gen1_stop.load(Ordering::Relaxed));
        host_ctrl.restart(host_cfg);
        assert!(
            gen1_stop.load(Ordering::Relaxed),
            "previous generation stop flag must remain permanently true after restart"
        );
        let gen2_stop = Arc::clone(&host_ctrl.current_stop.lock().unwrap());
        assert!(!gen2_stop.load(Ordering::Relaxed));
        assert!(!Arc::ptr_eq(&gen1_stop, &gen2_stop));
        assert!(
            wait_until(Duration::from_secs(3), || tcp_reachable("127.0.0.1", sync_port, 150)),
            "restarted host did not reclaim sync port"
        );
        assert!(
            !host_ctrl.snapshot_telemetry().external_sync_detected,
            "restarted host must not falsely enter external sync mode"
        );

        host_ctrl.stop_all();
        std::thread::sleep(Duration::from_millis(150));
        let _ = std::fs::remove_file(&apollo_log);
    }
}
