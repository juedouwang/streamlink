//! Admission policy. All deadlines use the caller's monotonic clock.
#![allow(dead_code)] // IPC and sync consumers land in separate worktrees.
use crate::apollo_monitor::ApolloSessionState as Session;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
};
pub const PROMOTION_SAMPLES: u8 = 3;
pub const DEMOTION_SAMPLES: u8 = 5;
pub const MIN_FLIP_INTERVAL_MS: u64 = 10000;
pub const CLIENT_REPORT_STALE_MS: u64 = 8000;
pub const AUTOMATIC_LEASE_MS: u64 = 15000;
pub const LAUNCH_RESERVATION_MS: u64 = 30000;
pub const POST_DISCONNECT_QUIET_MS: u64 = 5000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Apollo126Policy {
    #[default]
    AllowFallback,
    Prefer127,
    DirectOnly,
}
use Apollo126Policy::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamTarget {
    Wg127,
    Et126,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateEffectiveState {
    Allowed,
    #[serde(rename = "blocked_new_126")]
    BlockedNew126,
    #[serde(rename = "direct_blocked_126")]
    DirectBlocked126,
    Degraded,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateStatus {
    pub desired: Apollo126Policy,
    pub effective: GateEffectiveState,
    pub epoch: u64,
    pub lease_remaining_ms: u64,
    pub verified: bool,
    pub backend: String,
    pub error: Option<String>,
    pub last_reason: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientLaunchGuardStatus {
    pub active: bool,
    pub target: Option<StreamTarget>,
    pub launch_id: u64,
    pub lease_remaining_ms: u64,
    pub verified: bool,
    pub backend: String,
    pub error: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchReservation {
    pub request_id: String,
    pub target: StreamTarget,
    pub expires_ms: u64,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateReducerState {
    pub direct: bool,
    pub desired: Apollo126Policy,
    pub session: Session,
    pub pending_target: Option<StreamTarget>,
    pub manual_override_126_until_ms: Option<u64>,
    pub launch_reservation: Option<LaunchReservation>,
    pub epoch: u64,
    pub verified: bool,
    pub good_samples: u8,
    pub failed_samples: u8,
    pub generation: u64,
    pub last_seq: Option<u64>,
    pub last_report_ms: Option<u64>,
    pub last_flip_ms: Option<u64>,
    pub disconnected: bool,
    pub last_apply_ms: Option<u64>,
    pub ending_since: Option<u64>,
}
#[derive(Debug, Clone)]
pub enum GateEvent {
    Tick,
    Direct(bool),
    Session(Session),
    ManualOverride(Option<u64>),
    // generation is assigned locally and increases on either client or socket replacement.
    Connected(u64),
    Disconnected(u64),
    Sample {
        generation: u64,
        seq: u64,
        v127_ok: bool,
        apollo_127_ok: bool,
    },
    Reserve {
        request_id: String,
        target: StreamTarget,
    },
    Release(String),
    Ack {
        epoch: u64,
        verified: bool,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateEffect {
    Apply {
        policy: Apollo126Policy,
        epoch: u64,
        lease_ms: u32,
    },
    ReservationRejected,
    ReservationExpired,
}
pub fn reduce_gate(
    state: &GateReducerState,
    event: GateEvent,
    now: u64,
) -> (GateReducerState, Vec<GateEffect>) {
    let mut s = state.clone();
    let mut fx = vec![];
    if s.launch_reservation
        .as_ref()
        .is_some_and(|r| now >= r.expires_ms)
    {
        s.launch_reservation = None;
        fx.push(GateEffect::ReservationExpired)
    }
    if s.last_report_ms
        .is_some_and(|t| now.saturating_sub(t) >= CLIENT_REPORT_STALE_MS)
    {
        s.last_report_ms = None;
        s.good_samples = 0;
        s.failed_samples = 0;
    }
    match event {
        GateEvent::Direct(d) => {
            s.direct = d;
            if d {
                s.manual_override_126_until_ms = None;
                if s.launch_reservation
                    .as_ref()
                    .is_some_and(|r| r.target == StreamTarget::Et126)
                {
                    s.launch_reservation = None;
                    fx.push(GateEffect::ReservationRejected)
                }
            }
        }
        GateEvent::ManualOverride(t) if !s.direct => s.manual_override_126_until_ms = t,
        GateEvent::Session(v) => {
            if v == Session::Ending || (v == Session::Idle && s.session == Session::Active) {
                s.ending_since.get_or_insert(now);
            } else if v != Session::Idle {
                s.ending_since = None
            }
            s.session = v;
            if matches!(v, Session::Active | Session::Ending) {
                s.launch_reservation = None
            }
        }
        GateEvent::Connected(g) if g > s.generation => {
            s.generation = g;
            s.last_seq = None;
            s.last_report_ms = None;
            s.disconnected = false;
            s.good_samples = 0;
            s.failed_samples = 0;
            s.launch_reservation = None
        }
        GateEvent::Disconnected(g) if g == s.generation => {
            s.disconnected = true;
            s.last_report_ms = None;
            s.good_samples = 0;
            s.failed_samples = 0;
        }
        GateEvent::Sample {
            generation,
            seq,
            v127_ok,
            apollo_127_ok,
        } if generation == s.generation
            && !s.disconnected
            && s.last_seq.is_none_or(|v| seq > v) =>
        {
            s.last_seq = Some(seq);
            s.last_report_ms = Some(now);
            if v127_ok && apollo_127_ok {
                s.good_samples = s.good_samples.saturating_add(1);
                s.failed_samples = 0
            } else {
                s.failed_samples = s.failed_samples.saturating_add(1);
                s.good_samples = 0
            }
        }
        GateEvent::Reserve { request_id, target } => {
            let renewal = s
                .launch_reservation
                .as_ref()
                .is_some_and(|r| r.request_id == request_id && r.target == target);
            let manual = s.manual_override_126_until_ms.is_some_and(|t| now < t);
            let evidence = match target {
                StreamTarget::Et126 => {
                    manual || (s.last_report_ms.is_some() && s.failed_samples >= DEMOTION_SAMPLES)
                }
                StreamTarget::Wg127 => {
                    s.last_report_ms.is_some() && s.good_samples >= PROMOTION_SAMPLES
                }
            };
            if request_id.is_empty()
                || (s.direct && target == StreamTarget::Et126)
                || (!renewal
                    && (!evidence
                        || s.launch_reservation.is_some()
                        || s.ending_since
                            .is_some_and(|t| now.saturating_sub(t) < POST_DISCONNECT_QUIET_MS)
                        || s.session != Session::Idle
                        || !s.verified
                        || (target == StreamTarget::Et126) != (s.desired == AllowFallback)))
            {
                fx.push(GateEffect::ReservationRejected)
            } else {
                s.launch_reservation = Some(LaunchReservation {
                    request_id,
                    target,
                    expires_ms: now.saturating_add(LAUNCH_RESERVATION_MS),
                })
            }
        }
        GateEvent::Release(id)
            if s.launch_reservation
                .as_ref()
                .is_some_and(|r| r.request_id == id) =>
        {
            s.launch_reservation = None
        }
        GateEvent::Ack { epoch, verified } if epoch == s.epoch && s.last_apply_ms.is_some() => {
            s.verified = verified
        }
        _ => {}
    }
    if s.manual_override_126_until_ms.is_some_and(|t| now >= t) {
        s.manual_override_126_until_ms = None
    }
    let ordinary = s
        .last_flip_ms
        .is_none_or(|t| now.saturating_sub(t) >= MIN_FLIP_INTERVAL_MS);
    let quiet = s
        .ending_since
        .is_none_or(|t| now.saturating_sub(t) >= POST_DISCONNECT_QUIET_MS);
    s.pending_target = None;
    let policy = if s.direct {
        DirectOnly
    } else if let Some(r) = &s.launch_reservation {
        if r.target == StreamTarget::Et126 {
            if s.good_samples >= PROMOTION_SAMPLES {
                s.pending_target = Some(StreamTarget::Wg127)
            }
            AllowFallback
        } else {
            Prefer127
        }
    } else if s.manual_override_126_until_ms.is_some() || s.last_report_ms.is_none() {
        AllowFallback
    } else if s.desired == Prefer127 {
        if ordinary && s.failed_samples >= DEMOTION_SAMPLES {
            AllowFallback
        } else {
            Prefer127
        }
    } else if s.good_samples >= PROMOTION_SAMPLES {
        if ordinary && quiet && s.session == Session::Idle {
            Prefer127
        } else {
            s.pending_target = Some(StreamTarget::Wg127);
            AllowFallback
        }
    } else {
        AllowFallback
    };
    let changed = policy != s.desired;
    let renew = s
        .last_apply_ms
        .is_none_or(|t| now.saturating_sub(t) >= 3000);
    if changed || s.last_apply_ms.is_none() || (renew && (policy == Prefer127 || !s.verified)) {
        if changed {
            s.last_flip_ms = Some(now);
        }
        s.desired = policy;
        s.verified = false;
        s.epoch = s.epoch.saturating_add(1);
        s.last_apply_ms = Some(now);
        fx.push(GateEffect::Apply {
            policy,
            epoch: s.epoch,
            lease_ms: if policy == Prefer127 {
                AUTOMATIC_LEASE_MS as u32
            } else {
                0
            },
        })
    }
    (s, fx)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ApolloPorts {
    pub http: u16,
    pub https: u16,
    pub rtsp: u16,
    pub video: u16,
}
pub fn resolve_apollo_ports(path: &Path) -> Result<ApolloPorts, String> {
    let conf = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    parse_ports(&conf)
}
fn parse_ports(conf: &str) -> Result<ApolloPorts, String> {
    for line in conf.trim_start_matches('\u{feff}').lines() {
        if let Some((key, val)) = line.split('#').next().unwrap_or_default().split_once('=') {
            if key.trim().eq_ignore_ascii_case("port") && val.trim().parse::<u16>() != Ok(47989) {
                return Err("unsupported custom Apollo port (expected 47989)".into());
            }
        }
    }
    Ok(ApolloPorts {
        http: 47989,
        https: 47989 - 5,
        rtsp: 47989 + 21,
        video: 47989 + 9,
    })
}
pub trait GateBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn apply_host(&self, p: Apollo126Policy) -> Result<(), String>;
    fn verify_host(&self, p: Apollo126Policy) -> Result<(), String>;
    fn apply_client_launch_guard(&self, target: StreamTarget) -> Result<(), String>;
    fn clear_client_launch_guard(&self) -> Result<(), String>;
    fn clear_automatic(&self) -> Result<(), String>;
}
#[derive(Default)]
pub struct FakeGateBackend {
    pub host: Mutex<Apollo126Policy>,
    pub guard: Mutex<Option<StreamTarget>>,
    pub error: Mutex<Option<String>>,
    pub mismatch: Mutex<bool>,
}
impl FakeGateBackend {
    fn check(&self) -> Result<(), String> {
        if let Some(e) = self.error.lock().unwrap().clone() {
            Err(e)
        } else if *self.mismatch.lock().unwrap() {
            Err("readback mismatch".into())
        } else {
            Ok(())
        }
    }
}
impl GateBackend for FakeGateBackend {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn apply_host(&self, p: Apollo126Policy) -> Result<(), String> {
        *self.host.lock().unwrap() = p;
        self.check()
    }
    fn verify_host(&self, p: Apollo126Policy) -> Result<(), String> {
        self.check()?;
        if *self.host.lock().unwrap() == p {
            Ok(())
        } else {
            Err("readback mismatch".into())
        }
    }
    fn apply_client_launch_guard(&self, t: StreamTarget) -> Result<(), String> {
        *self.guard.lock().unwrap() = Some(t);
        self.check()
    }
    fn clear_client_launch_guard(&self) -> Result<(), String> {
        *self.guard.lock().unwrap() = None;
        self.check()
    }
    fn clear_automatic(&self) -> Result<(), String> {
        let mut h = self.host.lock().unwrap();
        if *h == Prefer127 {
            *h = AllowFallback
        }
        self.check()
    }
}
pub struct GateManager {
    inner: Mutex<GateManagerInner>,
}
struct GateManagerInner {
    backend: Arc<dyn GateBackend>,
    owner: String,
    retired: HashSet<String>,
    status: GateStatus,
    guard: ClientLaunchGuardStatus,
    host_until: Option<u64>,
    guard_until: Option<u64>,
}
impl GateManagerInner {
    fn report(&mut self, r: Result<(), String>) -> Result<GateStatus, String> {
        self.status.error = r.clone().err();
        self.status.verified = r.is_ok();
        self.status.effective = if r.is_err() {
            GateEffectiveState::Degraded
        } else {
            match self.status.desired {
                AllowFallback => GateEffectiveState::Allowed,
                DirectOnly => GateEffectiveState::DirectBlocked126,
                Prefer127 => GateEffectiveState::BlockedNew126,
            }
        };
        r.map(|_| self.status.clone())
    }
    fn clear_guard(&mut self) -> Result<ClientLaunchGuardStatus, String> {
        let r = self.backend.clear_client_launch_guard();
        self.guard.verified = r.is_ok();
        self.guard.error = r.clone().err();
        r?;
        self.guard_until = None;
        self.guard.active = false;
        self.guard.target = None;
        self.guard.lease_remaining_ms = 0;
        Ok(self.guard.clone())
    }
    fn tick(&mut self, now: u64) {
        if let Some(t) = self.host_until {
            self.status.lease_remaining_ms = t.saturating_sub(now);
            if now >= t {
                let r = self.backend.clear_automatic();
                if r.is_ok() {
                    self.host_until = None
                }
                self.status.desired = AllowFallback;
                self.status.last_reason = "lease expired".into();
                let _ = self.report(r.and_then(|_| self.backend.verify_host(AllowFallback)));
            }
        }
        if let Some(t) = self.guard_until {
            self.guard.lease_remaining_ms = t.saturating_sub(now);
            if now >= t {
                let _ = self.clear_guard();
            }
        }
    }
}
impl GateManager {
    pub fn native() -> Self {
        Self::new(Arc::new(WfpGateBackend::new()))
    }
    pub fn new(backend: Arc<dyn GateBackend>) -> Self {
        let name = backend.name().to_owned();
        Self {
            inner: Mutex::new(GateManagerInner {
                backend,
                owner: String::new(),
                retired: HashSet::new(),
                host_until: None,
                guard_until: None,
                status: GateStatus {
                    desired: AllowFallback,
                    effective: GateEffectiveState::Degraded,
                    epoch: 0,
                    lease_remaining_ms: 0,
                    verified: false,
                    backend: name.clone(),
                    error: None,
                    last_reason: "unverified".into(),
                },
                guard: ClientLaunchGuardStatus {
                    active: false,
                    target: None,
                    launch_id: 0,
                    lease_remaining_ms: 0,
                    verified: false,
                    backend: name,
                    error: None,
                },
            }),
        }
    }
    pub fn set_host_gate(
        &self,
        owner: &str,
        policy: Apollo126Policy,
        epoch: u64,
        lease_ms: u32,
        now: u64,
    ) -> Result<GateStatus, String> {
        let mut x = self.inner.lock().unwrap();
        x.tick(now);
        if owner.is_empty()
            || x.retired.contains(owner)
            || (x.owner == owner && epoch <= x.status.epoch)
        {
            return Err("stale owner or epoch".into());
        }
        if policy == Prefer127 && lease_ms == 0 {
            return Err("empty lease".into());
        }
        if owner != x.owner {
            let old = std::mem::replace(&mut x.owner, owner.into());
            x.retired.insert(old);
        }
        x.status.epoch = epoch;
        x.status.desired = policy;
        x.status.last_reason = "controller request".into();
        let lease = if policy == Prefer127 {
            u64::from(lease_ms).min(AUTOMATIC_LEASE_MS)
        } else {
            0
        };
        x.status.lease_remaining_ms = lease;
        if lease > 0 {
            x.host_until = Some(now.saturating_add(lease))
        }
        let r = x
            .backend
            .apply_host(policy)
            .and_then(|_| x.backend.verify_host(policy));
        if r.is_ok() && lease == 0 {
            x.host_until = None
        }
        x.report(r)
    }
    pub fn tick_leases(&self, now: u64) {
        self.inner.lock().unwrap().tick(now)
    }
    pub fn get_host_gate(&self, now: u64) -> GateStatus {
        let mut x = self.inner.lock().unwrap();
        x.tick(now);
        let r = x.backend.verify_host(x.status.desired);
        let _ = x.report(r);
        x.status.clone()
    }
    pub fn set_client_launch_guard(
        &self,
        target: StreamTarget,
        id: u64,
        lease_ms: u32,
        now: u64,
    ) -> Result<ClientLaunchGuardStatus, String> {
        let mut x = self.inner.lock().unwrap();
        x.tick(now);
        if lease_ms == 0
            || id == 0
            || (x.guard.active && (id != x.guard.launch_id || Some(target) != x.guard.target))
            || (!x.guard.active && id <= x.guard.launch_id)
        {
            return Err("conflicting or stale launch".into());
        }
        let lease = u64::from(lease_ms).min(LAUNCH_RESERVATION_MS);
        x.guard_until = Some(now.saturating_add(lease));
        let r = x.backend.apply_client_launch_guard(target);
        x.guard = ClientLaunchGuardStatus {
            active: true,
            target: Some(target),
            launch_id: id,
            verified: r.is_ok(),
            error: r.clone().err(),
            lease_remaining_ms: lease,
            backend: x.backend.name().into(),
        };
        r.map(|_| x.guard.clone())
    }
    pub fn clear_client_launch_guard(&self, id: u64) -> Result<ClientLaunchGuardStatus, String> {
        let mut x = self.inner.lock().unwrap();
        if id != x.guard.launch_id {
            return Err("stale launch".into());
        }
        x.clear_guard()
    }
    pub fn shutdown_cleanup(&self) -> Result<(), String> {
        let mut x = self.inner.lock().unwrap();
        let guard = x.clear_guard();
        let host = x.backend.clear_automatic();
        if x.status.desired == Prefer127 {
            x.status.desired = AllowFallback;
            x.status.lease_remaining_ms = 0;
            if host.is_ok() {
                x.host_until = None
            }
            let _ = x.report(host.clone());
        }
        host?;
        guard?;
        Ok(())
    }
}

pub use native::{run_wfp_e2e_self_test, WfpGateBackend};
mod native {
    use super::*;
    use std::{
        mem::zeroed,
        os::windows::ffi::OsStrExt,
        path::Path,
        ptr::{null, null_mut},
    };
    use windows_sys::{
        core::GUID,
        Win32::{
            Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE},
            NetworkManagement::{IpHelper::*, WindowsFilteringPlatform::*},
            System::Rpc::RPC_C_AUTHN_WINNT,
        },
    };
    use FWP_CONDITION_VALUE0_0 as Value;
    const BASE: u128 = 0xb2f799a7_90d5_480f_89bc_1f04cf580000;
    const PROVIDER: GUID = GUID::from_u128(BASE);
    const PERSISTENT: GUID = GUID::from_u128(BASE + 2);
    fn next_dynamic_sublayer() -> GUID {
        loop {
            let raw = rand::random::<u128>();
            let g = GUID::from_u128(raw);
            if raw != 0 && !equal(g, PROVIDER) && !equal(g, PERSISTENT) {
                return g;
            }
        }
    }
    // Compare only semantic filter attributes; Windows BFE sets runtime flags like
    // FWPM_FILTER_FLAG_INDEXED (0x40) on ALE filters after add.
    const SEMANTIC_FILTER_FLAGS: u32 = FWPM_FILTER_FLAG_PERSISTENT
        | FWPM_FILTER_FLAG_BOOTTIME
        | FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT
        | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
        | FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED
        | FWPM_FILTER_FLAG_DISABLED;
    fn equal(a: GUID, b: GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }
    fn check(code: u32) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("WFP error 0x{code:08x}"))
        }
    }
    fn label() -> Vec<u16> {
        "StreamLink admission\0".encode_utf16().collect()
    }
    struct Memory<T>(*mut T);
    impl<T> Drop for Memory<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FwpmFreeMemory0(&mut self.0.cast()) }
            }
        }
    }
    struct Engine {
        handle: HANDLE,
        sublayer: GUID,
    }
    // WFP engine handles are process-wide. Sessions are accessed under the backend mutex.
    unsafe impl Send for Engine {}
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                FwpmEngineClose0(self.handle);
            }
        }
    }
    impl Engine {
        unsafe fn open(dynamic: bool) -> Result<Self, String> {
            let mut s: FWPM_SESSION0 = zeroed();
            s.txnWaitTimeoutInMSec = 3000;
            if dynamic {
                s.flags = FWPM_SESSION_FLAG_DYNAMIC
            }
            let mut h = null_mut();
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &s,
                &mut h,
            ))?;
            let sublayer = if dynamic {
                next_dynamic_sublayer()
            } else {
                PERSISTENT
            };
            let engine = Self {
                handle: h,
                sublayer,
            };
            let mut name = label();
            let mut provider = PROVIDER;
            if !dynamic {
                let mut p: FWPM_PROVIDER0 = zeroed();
                p.providerKey = provider;
                p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
                p.displayData.name = name.as_mut_ptr();
                let rc = FwpmProviderAdd0(h, &p, null_mut());
                if rc != FWP_E_ALREADY_EXISTS as u32 {
                    check(rc)?
                }
            }
            let mut layer: FWPM_SUBLAYER0 = zeroed();
            layer.displayData.name = name.as_mut_ptr();
            layer.weight = 0x7ffe;
            layer.providerKey = &mut provider;
            layer.subLayerKey = sublayer;
            if !dynamic {
                layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            }
            let rc = FwpmSubLayerAdd0(h, &layer, null_mut());
            if dynamic || rc != FWP_E_ALREADY_EXISTS as u32 {
                check(rc)?
            }
            Ok(engine)
        }
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Group {
        Auto,
        Direct,
        Client,
    }
    impl Group {
        fn keys_at(self, offset: u128) -> impl Iterator<Item = (GUID, u16)> {
            let (base, n) = match self {
                Self::Auto => (10, 2),
                Self::Direct => (20, 3),
                Self::Client => (30, 3),
            };
            [47989, 47984, 48010]
                .into_iter()
                .take(n)
                .enumerate()
                .map(move |(i, p)| (GUID::from_u128(BASE + base + offset + i as u128), p))
        }
        fn keys(self) -> impl Iterator<Item = (GUID, u16)> {
            self.keys_at(0)
        }
    }
    fn verify_listeners(pid: u32) -> Result<(), String> {
        unsafe {
            let mut size = 0;
            let read =
                |ptr, size| GetExtendedTcpTable(ptr, size, 0, 2, TCP_TABLE_OWNER_PID_LISTENER, 0);
            let rc = read(null_mut(), &mut size);
            if rc != 122 {
                check(rc)?
            }
            let mut data = vec![0u32; (size as usize).div_ceil(4).max(1)];
            check(read(data.as_mut_ptr().cast(), &mut size))?;
            let mut found = [false; 2];
            for row in data[1..].chunks_exact(6).take(data[0] as usize) {
                let local = u32::from_be(row[1]);
                if local != 0 && local != 0x0a7e7e01 {
                    continue;
                }
                if let Some(i) = [47989, 47984]
                    .iter()
                    .position(|p| *p == u16::from_be(row[2] as u16))
                {
                    if row[5] != pid {
                        return Err("Apollo listener PID mismatch".into());
                    }
                    found[i] = true;
                }
            }
            if found != [true, true] {
                return Err("Apollo HTTP/HTTPS listeners unavailable".into());
            }
            Ok(())
        }
    }
    unsafe fn app_id_for_path(path: &Path) -> Result<Memory<FWP_BYTE_BLOB>, String> {
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut blob = Memory(null_mut());
        check(FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob.0))?;
        Ok(blob)
    }
    unsafe fn app_id(group: Group) -> Result<Memory<FWP_BYTE_BLOB>, String> {
        let path = if group == Group::Client {
            crate::network_probe::find_moonlight_exe()
        } else {
            crate::network_probe::find_apollo_exe()
        }
        .filter(|p| p.is_file())
        .ok_or("supported executable unavailable")?;
        if group != Group::Client {
            resolve_apollo_ports(&path.with_file_name("config").join("sunshine.conf"))?;
            if group == Group::Auto {
                verify_listeners(
                    crate::apollo_monitor::apollo_process()
                        .ok_or("unverified Apollo process")?
                        .0,
                )?
            }
        }
        app_id_for_path(&path)
    }
    fn cond(key: GUID, ty: FWP_DATA_TYPE, v: Value) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: v,
            },
        }
    }
    unsafe fn ipv4_interval(c: &FWPM_FILTER_CONDITION0) -> Option<(u32, u32)> {
        let a = c.conditionValue.Anonymous;
        match (c.matchType, c.conditionValue.r#type) {
            (FWP_MATCH_EQUAL, FWP_UINT32) => Some((a.uint32, a.uint32)),
            (FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK) if !a.v4AddrMask.is_null() => {
                let m = *a.v4AddrMask;
                if m.mask == 0 || (!m.mask).wrapping_add(1).is_power_of_two() {
                    let base = m.addr & m.mask;
                    Some((base, base | !m.mask))
                } else {
                    None
                }
            }
            (FWP_MATCH_RANGE, FWP_RANGE_TYPE) if !a.rangeValue.is_null() => {
                let r = *a.rangeValue;
                if r.valueLow.r#type == FWP_UINT32 && r.valueHigh.r#type == FWP_UINT32 {
                    let (lo, hi) = (r.valueLow.Anonymous.uint32, r.valueHigh.Anonymous.uint32);
                    (lo <= hi).then_some((lo, hi))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    unsafe fn u16_interval(c: &FWPM_FILTER_CONDITION0) -> Option<(u16, u16)> {
        let a = c.conditionValue.Anonymous;
        match (c.matchType, c.conditionValue.r#type) {
            (FWP_MATCH_EQUAL, FWP_UINT16) => Some((a.uint16, a.uint16)),
            (FWP_MATCH_RANGE, FWP_RANGE_TYPE) if !a.rangeValue.is_null() => {
                let r = *a.rangeValue;
                if r.valueLow.r#type == FWP_UINT16 && r.valueHigh.r#type == FWP_UINT16 {
                    let (lo, hi) = (r.valueLow.Anonymous.uint16, r.valueHigh.Anonymous.uint16);
                    (lo <= hi).then_some((lo, hi))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    unsafe fn u8_interval(c: &FWPM_FILTER_CONDITION0) -> Option<(u8, u8)> {
        let a = c.conditionValue.Anonymous;
        match (c.matchType, c.conditionValue.r#type) {
            (FWP_MATCH_EQUAL, FWP_UINT8) => Some((a.uint8, a.uint8)),
            (FWP_MATCH_RANGE, FWP_RANGE_TYPE) if !a.rangeValue.is_null() => {
                let r = *a.rangeValue;
                if r.valueLow.r#type == FWP_UINT8 && r.valueHigh.r#type == FWP_UINT8 {
                    let (lo, hi) = (r.valueLow.Anonymous.uint8, r.valueHigh.Anonymous.uint8);
                    (lo <= hi).then_some((lo, hi))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    pub(super) unsafe fn same_condition(
        a: &FWPM_FILTER_CONDITION0,
        b: &FWPM_FILTER_CONDITION0,
    ) -> bool {
        if !equal(a.fieldKey, b.fieldKey) {
            return false;
        }
        if equal(a.fieldKey, FWPM_CONDITION_IP_LOCAL_ADDRESS)
            || equal(a.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS)
        {
            if let (Some(ia), Some(ib)) = (ipv4_interval(a), ipv4_interval(b)) {
                return ia == ib;
            }
        }
        if equal(a.fieldKey, FWPM_CONDITION_IP_LOCAL_PORT)
            || equal(a.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT)
        {
            if let (Some(ia), Some(ib)) = (u16_interval(a), u16_interval(b)) {
                return ia == ib;
            }
        }
        if equal(a.fieldKey, FWPM_CONDITION_IP_PROTOCOL) {
            if let (Some(ia), Some(ib)) = (u8_interval(a), u8_interval(b)) {
                return ia == ib;
            }
        }
        if a.matchType != b.matchType || a.conditionValue.r#type != b.conditionValue.r#type {
            return false;
        }
        let (x, y) = (a.conditionValue.Anonymous, b.conditionValue.Anonymous);
        match a.conditionValue.r#type {
            FWP_UINT8 => x.uint8 == y.uint8,
            FWP_UINT16 => x.uint16 == y.uint16,
            FWP_UINT32 => x.uint32 == y.uint32,
            FWP_V4_ADDR_MASK => {
                if x.v4AddrMask.is_null() || y.v4AddrMask.is_null() {
                    return false;
                }
                let (x, y) = (*x.v4AddrMask, *y.v4AddrMask);
                x.addr == y.addr && x.mask == y.mask
            }
            FWP_BYTE_BLOB_TYPE => {
                if x.byteBlob.is_null() || y.byteBlob.is_null() {
                    return false;
                }
                let (x, y) = (*x.byteBlob, *y.byteBlob);
                if x.size != y.size || x.size == 0 || x.data.is_null() || y.data.is_null() {
                    return false;
                }
                let xs = std::slice::from_raw_parts(x.data, x.size as usize);
                let ys = std::slice::from_raw_parts(y.data, y.size as usize);
                if xs == ys {
                    return true;
                }
                if equal(a.fieldKey, FWPM_CONDITION_ALE_APP_ID)
                    && xs.len() >= 2
                    && xs.len() % 2 == 0
                {
                    let to_str = |bytes: &[u8]| {
                        let w: Vec<u16> = bytes
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        String::from_utf16(&w).ok()
                    };
                    if let (Some(s1), Some(s2)) = (to_str(xs), to_str(ys)) {
                        return s1.to_lowercase() == s2.to_lowercase();
                    }
                }
                false
            }
            _ => false,
        }
    }
    pub(super) unsafe fn matches_filter(
        a: &FWPM_FILTER0,
        b: &FWPM_FILTER0,
    ) -> Result<(), String> {
        if a.providerKey.is_null() || !equal(*a.providerKey, PROVIDER) {
            return Err("WFP readback mismatch: providerKey".into());
        }
        if !equal(a.layerKey, b.layerKey) {
            return Err("WFP readback mismatch: layerKey".into());
        }
        if !equal(a.subLayerKey, b.subLayerKey) {
            return Err("WFP readback mismatch: subLayerKey".into());
        }
        if (a.flags & SEMANTIC_FILTER_FLAGS) != (b.flags & SEMANTIC_FILTER_FLAGS) {
            return Err(format!(
                "WFP readback mismatch: flags got=0x{:x} want=0x{:x}",
                a.flags, b.flags
            ));
        }
        if a.action.r#type != FWP_ACTION_BLOCK {
            return Err(format!(
                "WFP readback mismatch: action got=0x{:x}",
                a.action.r#type
            ));
        }
        if a.numFilterConditions != b.numFilterConditions {
            return Err(format!(
                "WFP readback mismatch: numFilterConditions got={} want={}",
                a.numFilterConditions, b.numFilterConditions
            ));
        }
        if a.numFilterConditions > 0 && (a.filterCondition.is_null() || b.filterCondition.is_null())
        {
            return Err("WFP readback mismatch: null filterCondition".into());
        }
        let got_list =
            std::slice::from_raw_parts(a.filterCondition, a.numFilterConditions as usize);
        let want_list =
            std::slice::from_raw_parts(b.filterCondition, b.numFilterConditions as usize);
        for (i, want) in want_list.iter().enumerate() {
            if !got_list.iter().any(|got| same_condition(got, want)) {
                return Err(format!(
                    "WFP readback mismatch: cond[{i}] field=0x{:08x} want_match={} want_type={}",
                    want.fieldKey.data1, want.matchType, want.conditionValue.r#type
                ));
            }
        }
        for (i, got) in got_list.iter().enumerate() {
            if !want_list.iter().any(|want| same_condition(got, want)) {
                return Err(format!(
                    "WFP readback mismatch: extra cond[{i}] field=0x{:08x} got_match={} got_type={}",
                    got.fieldKey.data1, got.matchType, got.conditionValue.r#type
                ));
            }
        }
        Ok(())
    }
    struct Sessions {
        permanent: Engine,
        temporary: Engine,
    }
    impl Sessions {
        // The two lifetimes require separate transactions. Install and verify the
        // incoming policy before retiring the outgoing group.
        unsafe fn group(
            &self,
            g: Group,
            enabled: bool,
            target: Option<StreamTarget>,
            write: bool,
        ) -> Result<(), String> {
            let app = if enabled { Some(app_id(g)?) } else { None };
            self.group_with_app(g, 0, app.as_ref(), enabled, target, write)
        }
        unsafe fn group_with_app(
            &self,
            g: Group,
            key_offset: u128,
            app: Option<&Memory<FWP_BYTE_BLOB>>,
            enabled: bool,
            target: Option<StreamTarget>,
            write: bool,
        ) -> Result<(), String> {
            let direct = g == Group::Direct;
            let client = g == Group::Client;
            let engine = if direct {
                &self.permanent
            } else {
                &self.temporary
            };
            let h = engine.handle;
            if enabled && app.is_none() {
                return Err("supported executable unavailable".into());
            }
            let mut name = label();
            let mut provider = PROVIDER;
            let mut subnet = FWP_V4_ADDR_AND_MASK {
                addr: 0x0a7e7e00,
                mask: 0xffffff00,
            };
            let remote = match target {
                Some(StreamTarget::Et126) => 0x0a7e7f01,
                Some(StreamTarget::Wg127) => 0x0a7e7e01,
                None => 0x0a7e7e02,
            };
            let mut run = |add: bool| -> Result<(), String> {
                for (key, port) in g.keys_at(key_offset) {
                    if add {
                        let rc = FwpmFilterDeleteByKey0(h, &key);
                        if rc != FWP_E_FILTER_NOT_FOUND as u32 {
                            check(rc)?
                        }
                        if !enabled {
                            continue;
                        }
                    }
                    let mut got = Memory(null_mut());
                    if !add {
                        let rc = FwpmFilterGetByKey0(h, &key, &mut got.0);
                        if !enabled && rc == FWP_E_FILTER_NOT_FOUND as u32 {
                            continue;
                        }
                        check(rc)?;
                        if !enabled {
                            return Err("unexpected admission filter".into());
                        }
                    }
                    let mut c = vec![
                        cond(
                            FWPM_CONDITION_ALE_APP_ID,
                            FWP_BYTE_BLOB_TYPE,
                            Value {
                                byteBlob: app.unwrap().0,
                            },
                        ),
                        cond(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: 6 }),
                        cond(
                            if client {
                                FWPM_CONDITION_IP_REMOTE_PORT
                            } else {
                                FWPM_CONDITION_IP_LOCAL_PORT
                            },
                            FWP_UINT16,
                            Value { uint16: port },
                        ),
                        if direct {
                            cond(
                                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                FWP_V4_ADDR_MASK,
                                Value {
                                    v4AddrMask: &mut subnet,
                                },
                            )
                        } else {
                            cond(
                                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                FWP_UINT32,
                                Value { uint32: remote },
                            )
                        },
                    ];
                    if !client {
                        c.push(cond(
                            FWPM_CONDITION_IP_LOCAL_ADDRESS,
                            FWP_UINT32,
                            Value { uint32: 0x0a7e7e01 },
                        ))
                    }
                    let mut flags = cond(
                        FWPM_CONDITION_FLAGS,
                        FWP_UINT32,
                        Value {
                            uint32: FWP_CONDITION_FLAG_IS_REAUTHORIZE,
                        },
                    );
                    flags.matchType = FWP_MATCH_FLAGS_NONE_SET;
                    c.push(flags);
                    let mut f: FWPM_FILTER0 = zeroed();
                    f.filterKey = key;
                    f.displayData.name = name.as_mut_ptr();
                    f.providerKey = &mut provider;
                    f.layerKey = if client {
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4
                    } else {
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
                    };
                    if direct {
                        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                    }
                    f.subLayerKey = engine.sublayer;
                    f.action.r#type = FWP_ACTION_BLOCK;
                    f.numFilterConditions = c.len() as u32;
                    f.filterCondition = c.as_mut_ptr();
                    if add {
                        check(FwpmFilterAdd0(h, &f, null_mut(), null_mut()))?
                    } else {
                        matches_filter(&*got.0, &f)?;
                    }
                }
                Ok(())
            };
            if write {
                check(FwpmTransactionBegin0(h, 0))?;
                if let Err(e) = run(true).and_then(|_| check(FwpmTransactionCommit0(h))) {
                    FwpmTransactionAbort0(h);
                    return Err(e);
                }
            }
            run(false)
        }
        unsafe fn host(&self, p: Apollo126Policy, write: bool) -> Result<(), String> {
            let order = if p == DirectOnly {
                [Group::Direct, Group::Auto]
            } else {
                [Group::Auto, Group::Direct]
            };
            for g in order {
                let enabled = matches!(
                    (p, g),
                    (DirectOnly, Group::Direct) | (Prefer127, Group::Auto)
                );
                if !write || self.group(g, enabled, None, false).is_err() {
                    self.group(g, enabled, None, write)?
                }
            }
            Ok(())
        }
    }
    #[derive(Default)]
    pub struct WfpGateBackend(
        Mutex<Option<Sessions>>,
        Mutex<Option<(std::time::Instant, crate::apollo_monitor::ApolloLogTracker)>>,
    );
    impl WfpGateBackend {
        pub fn new() -> Self {
            Self::default()
        }
        fn with(&self, op: impl FnOnce(&Sessions) -> Result<(), String>) -> Result<(), String> {
            let mut lock = self.0.lock().unwrap();
            if lock.is_none() {
                unsafe {
                    *lock = Some(Sessions {
                        permanent: Engine::open(false)?,
                        temporary: Engine::open(true)?,
                    })
                }
            }
            op(lock.as_ref().unwrap())
        }
    }
    impl GateBackend for WfpGateBackend {
        fn name(&self) -> &'static str {
            "wfp"
        }
        fn apply_host(&self, p: Apollo126Policy) -> Result<(), String> {
            self.with(|s| unsafe {
                if p == Prefer127 && s.group(Group::Auto, true, None, false).is_err() {
                    let path = crate::network_probe::find_apollo_exe()
                        .ok_or("Apollo unavailable")?
                        .with_file_name("config")
                        .join("sunshine.log");
                    let mut tracker = self.1.lock().unwrap();
                    let (start, log) = tracker.get_or_insert_with(|| {
                        (
                            std::time::Instant::now(),
                            crate::apollo_monitor::ApolloLogTracker::new(path),
                        )
                    });
                    if log.poll(start.elapsed().as_millis() as u64) != Session::Idle {
                        return Err("Apollo admission deferred until idle".into());
                    }
                }
                s.host(p, true)
            })
        }
        fn verify_host(&self, p: Apollo126Policy) -> Result<(), String> {
            self.with(|s| unsafe { s.host(p, false) })
        }
        fn apply_client_launch_guard(&self, t: StreamTarget) -> Result<(), String> {
            self.with(|s| unsafe { s.group(Group::Client, true, Some(t), true) })
        }
        fn clear_client_launch_guard(&self) -> Result<(), String> {
            self.with(|s| unsafe { s.group(Group::Client, false, None, true) })
        }
        fn clear_automatic(&self) -> Result<(), String> {
            self.with(|s| unsafe { s.group(Group::Auto, false, None, true) })
        }
    }

    pub fn run_wfp_e2e_self_test(exe: &Path) -> Result<(), String> {
        if !exe.is_file() {
            return Err("executable missing for WFP E2E self-test".into());
        }
        unsafe {
            let sessions = Sessions {
                permanent: Engine::open(false)?,
                temporary: Engine::open(true)?,
            };
            struct Cleanup<'a>(&'a Sessions);
            impl Drop for Cleanup<'_> {
                fn drop(&mut self) {
                    unsafe {
                        for g in [Group::Auto, Group::Direct, Group::Client] {
                            let _ = self.0.group_with_app(g, 100, None, false, None, true);
                        }
                    }
                }
            }
            let _cleanup = Cleanup(&sessions);
            let app = app_id_for_path(exe)?;
            sessions.group_with_app(Group::Auto, 100, Some(&app), true, None, true)?;
            sessions.group_with_app(Group::Auto, 100, None, false, None, true)?;
            sessions.group_with_app(Group::Direct, 100, Some(&app), true, None, true)?;
            sessions.group_with_app(Group::Direct, 100, None, false, None, true)?;
            sessions.group_with_app(
                Group::Client,
                100,
                Some(&app),
                true,
                Some(StreamTarget::Wg127),
                true,
            )?;
            sessions.group_with_app(
                Group::Client,
                100,
                Some(&app),
                true,
                Some(StreamTarget::Et126),
                true,
            )?;
            sessions.group_with_app(Group::Client, 100, None, false, None, true)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GateEvent::{
        Ack, Connected, Direct, Disconnected, ManualOverride, Release, Reserve, Sample, Tick,
    };
    use StreamTarget::*;
    fn step(s: &mut GateReducerState, e: GateEvent, t: u64) -> Vec<GateEffect> {
        let (n, fx) = reduce_gate(s, e, t);
        *s = n;
        fx
    }
    fn sample(s: &mut GateReducerState, seq: u64, good: bool, t: u64) {
        step(
            s,
            Sample {
                generation: s.generation,
                seq,
                v127_ok: true,
                apollo_127_ok: good,
            },
            t,
        );
    }
    fn ready(session: Session) -> GateReducerState {
        let mut s = GateReducerState {
            session,
            ..Default::default()
        };
        for i in 1..=3 {
            sample(&mut s, i, true, i * 1000)
        }
        s
    }
    #[test]
    fn thresholds_and_flip_boundary() {
        let mut s = ready(Session::Idle);
        assert_eq!(s.desired, Prefer127);
        for i in 4..=8 {
            sample(&mut s, i, false, i * 1000)
        }
        step(&mut s, Tick, 12999);
        assert_eq!(s.desired, Prefer127);
        step(&mut s, Tick, 13000);
        assert_eq!(s.desired, AllowFallback);
        for i in 9..=11 {
            sample(&mut s, i, true, 11000 + i * 1000)
        }
        assert_eq!(s.desired, AllowFallback);
        step(&mut s, Tick, 23000);
        assert_eq!(s.desired, Prefer127)
    }
    #[test]
    fn consecutive_and_both_probes() {
        let mut s = GateReducerState {
            session: Session::Idle,
            ..Default::default()
        };
        for i in 1..=2 {
            sample(&mut s, i, true, i)
        }
        step(
            &mut s,
            Sample {
                generation: 0,
                seq: 3,
                v127_ok: false,
                apollo_127_ok: true,
            },
            3,
        );
        sample(&mut s, 4, true, 4);
        assert_eq!((s.good_samples, s.failed_samples), (1, 0));
        assert_eq!(s.desired, AllowFallback);
    }
    #[test]
    fn duplicates_and_reconnect() {
        let mut s = ready(Session::Idle);
        sample(&mut s, 3, false, 10000);
        sample(&mut s, 1, false, 10001);
        assert_eq!(s.failed_samples, 0);
        assert_eq!(s.last_report_ms, Some(3000));
        step(&mut s, Tick, 10999);
        assert_eq!(s.desired, Prefer127);
        step(&mut s, Tick, 11000);
        assert_eq!(s.desired, AllowFallback);
        sample(&mut s, 3, true, 11000);
        assert_eq!(s.good_samples, 0);
        step(&mut s, Connected(2), 12000);
        sample(&mut s, 1, true, 12000);
        step(&mut s, Disconnected(0), 12001);
        step(
            &mut s,
            Sample {
                generation: 0,
                seq: 90,
                v127_ok: true,
                apollo_127_ok: true,
            },
            12002,
        );
        assert_eq!(s.good_samples, 1);
        step(&mut s, Disconnected(2), 13000);
        sample(&mut s, 2, true, 14000);
        assert_eq!(s.good_samples, 0);
    }
    #[test]
    fn defer_and_quiet() {
        for v in [
            Session::Active,
            Session::Starting,
            Session::Unknown,
            Session::Ending,
        ] {
            let mut s = ready(v);
            assert_eq!(s.pending_target, Some(Wg127));
            assert_eq!(s.desired, AllowFallback);
            step(&mut s, GateEvent::Session(Session::Ending), 4000);
            step(&mut s, GateEvent::Session(Session::Idle), 8999);
            assert_eq!(s.desired, AllowFallback);
            step(&mut s, Tick, 9000);
            assert_eq!(s.desired, Prefer127);
            assert_eq!(s.pending_target, None)
        }
    }
    #[test]
    fn active_demotion_and_streak_reset() {
        let mut s = ready(Session::Idle);
        step(&mut s, GateEvent::Session(Session::Active), 4000);
        for i in 4..=7 {
            sample(&mut s, i, false, 2 * i * 1000)
        }
        assert_eq!(s.desired, Prefer127);
        sample(&mut s, 8, true, 15000);
        for i in 9..=12 {
            sample(&mut s, i, false, i * 2000)
        }
        assert_eq!(s.desired, Prefer127);
        sample(&mut s, 13, false, 26000);
        assert_eq!(s.desired, AllowFallback)
    }
    #[test]
    fn override_and_direct() {
        let mut s = ready(Session::Idle);
        step(&mut s, ManualOverride(Some(20000)), 3100);
        assert_eq!(s.desired, AllowFallback);
        step(&mut s, Direct(true), 3200);
        step(&mut s, ManualOverride(Some(100000)), 4000);
        step(&mut s, Tick, 30000);
        assert_eq!(s.manual_override_126_until_ms, None);
        assert_eq!(s.desired, DirectOnly);
        step(&mut s, Direct(false), 30001);
        assert_eq!(s.desired, AllowFallback);
        let mut s = ready(Session::Unknown);
        step(&mut s, ManualOverride(Some(5000)), 3100);
        step(&mut s, GateEvent::Session(Session::Idle), 4000);
        assert_eq!(s.desired, AllowFallback);
        step(&mut s, Tick, 5000);
        assert_eq!(s.desired, Prefer127)
    }
    #[test]
    fn ack_and_reservation() {
        let mut s = ready(Session::Idle);
        let epoch = s.epoch;
        step(
            &mut s,
            Ack {
                epoch: epoch - 1,
                verified: true,
            },
            3100,
        );
        assert!(!s.verified);
        step(
            &mut s,
            Ack {
                epoch,
                verified: true,
            },
            3200,
        );
        let reserve = |id: &str, t| Reserve {
            request_id: id.into(),
            target: t,
        };
        step(&mut s, reserve("a", Wg127), 4000);
        step(&mut s, GateEvent::Session(Session::Starting), 4100);
        assert!(step(&mut s, reserve("b", Et126), 4200).contains(&GateEffect::ReservationRejected));
        step(&mut s, Release("b".into()), 5000);
        step(&mut s, reserve("a", Wg127), 6000);
        step(&mut s, Tick, 35999);
        assert_eq!(s.desired, Prefer127);
        assert!(step(&mut s, Tick, 36000).contains(&GateEffect::ReservationExpired));
        assert_eq!(s.desired, AllowFallback)
    }
    #[test]
    fn no_launch_on_missing_or_expired_evidence() {
        let mut s = ready(Session::Idle);
        let epoch = s.epoch;
        step(
            &mut s,
            Ack {
                epoch,
                verified: true,
            },
            3100,
        );
        let reserve = |target| Reserve {
            request_id: "launch".into(),
            target,
        };
        assert!(step(&mut s, reserve(Wg127), 11000).contains(&GateEffect::ReservationRejected));
        assert_eq!(s.desired, AllowFallback);
        let epoch = s.epoch;
        step(
            &mut s,
            Ack {
                epoch,
                verified: true,
            },
            11001,
        );
        assert!(step(&mut s, reserve(Et126), 11002).contains(&GateEffect::ReservationRejected));
    }
    #[test]
    fn fallback_reservation_queues() {
        let mut s = GateReducerState {
            session: Session::Idle,
            ..Default::default()
        };
        step(&mut s, ManualOverride(Some(5)), 0);
        step(
            &mut s,
            Ack {
                epoch: 1,
                verified: true,
            },
            1,
        );
        step(
            &mut s,
            Reserve {
                target: Et126,
                request_id: "x".into(),
            },
            2,
        );
        step(&mut s, GateEvent::Session(Session::Starting), 3);
        for i in 1..=3 {
            sample(&mut s, i, true, 10 * i)
        }
        assert_eq!(s.desired, AllowFallback);
        assert_eq!(s.pending_target, Some(Wg127));
        step(&mut s, Direct(true), 40);
        assert_eq!(s.desired, DirectOnly);
        assert!(s.launch_reservation.is_none())
    }
    #[test]
    fn ports_and_wire() {
        let p = parse_ports("port = 47989 # HTTP").unwrap();
        assert_eq!(parse_ports("").unwrap(), p);
        assert_eq!(
            (p.http, p.https, p.rtsp, p.video),
            (47989, 47984, 48010, 47998)
        );
        for v in ["port=47990", "port = 65535", "port = x"] {
            assert!(parse_ports(v).is_err())
        }
        assert_eq!(serde_json::to_string(&Prefer127).unwrap(), "\"prefer127\"");
        assert!(serde_json::from_str::<StreamTarget>("\"other\"").is_err());
    }
    fn fake() -> (Arc<FakeGateBackend>, GateManager) {
        let b = Arc::new(FakeGateBackend::default());
        (b.clone(), GateManager::new(b))
    }
    #[test]
    fn epochs_ownership_and_shutdown() {
        let (b, m) = fake();
        m.set_host_gate("a", Prefer127, 10, 15000, 1).unwrap();
        for epoch in [9, 10] {
            assert!(m.set_host_gate("a", AllowFallback, epoch, 0, 2).is_err())
        }
        m.set_host_gate("b", DirectOnly, 0, 0, 3).unwrap();
        assert!(m.set_host_gate("a", AllowFallback, 11, 0, 4).is_err());
        m.tick_leases(60000);
        m.shutdown_cleanup().unwrap();
        assert_eq!(*b.host.lock().unwrap(), DirectOnly)
    }
    #[test]
    fn independent_leases_and_guard_race() {
        let (b, m) = fake();
        m.set_host_gate("a", Prefer127, 1, 99999, 100).unwrap();
        m.set_client_launch_guard(Wg127, 2, 99999, 200).unwrap();
        assert!(m.clear_client_launch_guard(1).is_err());
        assert!(m.set_client_launch_guard(Et126, 3, 100, 300).is_err());
        assert_eq!(m.get_host_gate(15099).lease_remaining_ms, 1);
        assert_eq!(m.get_host_gate(15100).desired, AllowFallback);
        m.tick_leases(30199);
        assert_eq!(*b.guard.lock().unwrap(), Some(Wg127));
        m.tick_leases(30200);
        assert_eq!(*b.guard.lock().unwrap(), None);
        assert!(m.set_client_launch_guard(Wg127, 2, 1, 30201).is_err());
    }
    #[test]
    fn failure_readback_and_cleanup_retry() {
        let (b, m) = fake();
        *b.mismatch.lock().unwrap() = true;
        assert!(m.set_host_gate("a", Prefer127, 1, 1000, 0).is_err());
        assert_eq!(m.get_host_gate(1).effective, GateEffectiveState::Degraded);
        assert!(m.set_client_launch_guard(Wg127, 1, 1000, 0).is_err());
        *b.mismatch.lock().unwrap() = false;
        *b.error.lock().unwrap() = Some("denied".into());
        m.tick_leases(1000);
        assert!(!m.get_host_gate(1000).verified);
        *b.error.lock().unwrap() = None;
        m.tick_leases(1001);
        assert!(m.get_host_gate(1001).verified);
        assert_eq!(*b.guard.lock().unwrap(), None);
        *b.host.lock().unwrap() = DirectOnly;
        assert!(!m.get_host_gate(1002).verified)
    }
    #[test]
    fn concurrent_epochs() {
        let (_, m) = fake();
        std::thread::scope(|scope| {
            for i in 1..=20 {
                let m = &m;
                scope.spawn(move || {
                    let _ = m.set_host_gate(
                        "a",
                        if i % 2 == 0 { Prefer127 } else { AllowFallback },
                        i,
                        1000,
                        0,
                    );
                });
            }
        });
        let v = m.get_host_gate(1);
        assert_eq!(v.epoch, 20);
        assert!(v.verified);
        assert_eq!(v.desired, Prefer127)
    }

    #[test]
    fn wfp_readback_canonicalization_and_flags() {
        use std::mem::zeroed;
        use windows_sys::core::GUID;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
        use FWP_CONDITION_VALUE0_0 as Value;

        let mut provider = GUID::from_u128(0xb2f799a7_90d5_480f_89bc_1f04cf580000);
        let dynamic = GUID::from_u128(0xb2f799a7_90d5_480f_89bc_1f04cf580000 + 1);
        let persistent = GUID::from_u128(0xb2f799a7_90d5_480f_89bc_1f04cf580000 + 2);

        let mut app_lower: Vec<u8> = "c:\\program files\\apollo\\sunshine.exe\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut app_mixed: Vec<u8> = "C:\\Program Files\\Apollo\\Sunshine.exe\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut blob_lower = FWP_BYTE_BLOB {
            size: app_lower.len() as u32,
            data: app_lower.as_mut_ptr(),
        };
        let mut blob_mixed = FWP_BYTE_BLOB {
            size: app_mixed.len() as u32,
            data: app_mixed.as_mut_ptr(),
        };
        let mut mask_exact = FWP_V4_ADDR_AND_MASK {
            addr: 0x0a7e7e02,
            mask: 0xffff_ffff,
        };
        let mut mask_subnet = FWP_V4_ADDR_AND_MASK {
            addr: 0x0a7e7e00,
            mask: 0xffff_ff00,
        };
        let mut range_ip = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7e01 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7e01 },
            },
        };
        let mut range_subnet = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7e00 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7eff },
            },
        };
        let mut range_wide = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7e00 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 0x0a7e7f00 },
            },
        };
        let mut range_port = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_VALUE0_0 { uint16: 47989 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_VALUE0_0 { uint16: 47989 },
            },
        };
        let mut range_proto = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 6 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 6 },
            },
        };
        let mk_cond = |field, match_type, ty, val| FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: match_type,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: val,
            },
        };

        let mut want_auto = vec![
            mk_cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                Value {
                    byteBlob: &mut blob_lower,
                },
            ),
            mk_cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                Value { uint8: 6 },
            ),
            mk_cond(
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                Value { uint16: 47989 },
            ),
            mk_cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                Value { uint32: 0x0a7e7e02 },
            ),
            mk_cond(
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                Value { uint32: 0x0a7e7e01 },
            ),
            mk_cond(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_NONE_SET,
                FWP_UINT32,
                Value {
                    uint32: FWP_CONDITION_FLAG_IS_REAUTHORIZE,
                },
            ),
        ];
        // Readback canonicalized by Windows BFE: INDEXED flag, mixed-case app blob,
        // FWP_V4_ADDR_MASK(/32), FWP_RANGE_TYPE singletons for IP/port/protocol.
        let mut got_canonical = vec![
            mk_cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                Value {
                    byteBlob: &mut blob_mixed,
                },
            ),
            mk_cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                Value {
                    rangeValue: &mut range_proto,
                },
            ),
            mk_cond(
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                Value {
                    rangeValue: &mut range_port,
                },
            ),
            mk_cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_V4_ADDR_MASK,
                Value {
                    v4AddrMask: &mut mask_exact,
                },
            ),
            mk_cond(
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                Value {
                    rangeValue: &mut range_ip,
                },
            ),
            mk_cond(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_NONE_SET,
                FWP_UINT32,
                Value {
                    uint32: FWP_CONDITION_FLAG_IS_REAUTHORIZE,
                },
            ),
        ];

        let mut want_filter: FWPM_FILTER0 = unsafe { zeroed() };
        want_filter.providerKey = &mut provider;
        want_filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
        want_filter.subLayerKey = dynamic;
        want_filter.action.r#type = FWP_ACTION_BLOCK;
        want_filter.numFilterConditions = want_auto.len() as u32;
        want_filter.filterCondition = want_auto.as_mut_ptr();

        let mut got_filter = want_filter;
        got_filter.flags = FWPM_FILTER_FLAG_INDEXED;
        got_filter.numFilterConditions = got_canonical.len() as u32;
        got_filter.filterCondition = got_canonical.as_mut_ptr();

        unsafe {
            assert!(native::matches_filter(&got_filter, &want_filter).is_ok());

            // Disabled or mismatched persistence must still be rejected.
            got_filter.flags = FWPM_FILTER_FLAG_INDEXED | FWPM_FILTER_FLAG_DISABLED;
            assert!(native::matches_filter(&got_filter, &want_filter).is_err());

            got_filter.flags = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_INDEXED;
            assert!(native::matches_filter(&got_filter, &want_filter).is_err());

            want_filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            want_filter.subLayerKey = persistent;
            got_filter.subLayerKey = persistent;
            assert!(native::matches_filter(&got_filter, &want_filter).is_ok());

            // /24 mask matches exact /24 range, rejects wider range.
            let c_mask = mk_cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_V4_ADDR_MASK,
                Value {
                    v4AddrMask: &mut mask_subnet,
                },
            );
            let c_range_ok = mk_cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                Value {
                    rangeValue: &mut range_subnet,
                },
            );
            let c_range_wide = mk_cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                Value {
                    rangeValue: &mut range_wide,
                },
            );
            assert!(native::same_condition(&c_range_ok, &c_mask));
            assert!(!native::same_condition(&c_range_wide, &c_mask));
        }
    }
}
