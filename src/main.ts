import "./style.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

interface InstalledApps {
  apollo: boolean;
  moonlight: boolean;
  wireguard: boolean;
  easytier: boolean;
  vbcable: boolean;
  clash_verge: boolean;
}

interface EnvProbeReport {
  is_admin: boolean;
  helper_ready?: boolean;
  helper_compatible?: boolean;
  helper_needs_upgrade?: boolean;
  helper_version?: string;
  hostname: string;
  local_ipv4: string;
  local_ipv6: string;
  public_ipv4: string;
  public_ipv6: string;
  has_public_ipv4: boolean;
  has_ipv6: boolean;
  apps: InstalledApps;
  apollo_running: boolean;
  wg_service_running: boolean;
  et_service_running: boolean;
  rtt_127_ms: number | null;
  rtt_126_ms: number | null;
  wg_endpoint: string;
  et_peers_summary: string[];
  clash_conflict: boolean;
  can_adopt_existing: boolean;
  existing_role_hint: string;
}

interface RefreshLinkCodeResult {
  config: AppConfig;
  elapsed_ms: number;
  used_helper: boolean;
  helper_just_installed: boolean;
}

interface LaunchResult {
  mode: "direct" | "pairing_gui" | "gui";
  target_ip: string;
  message: string;
}

interface RuntimeTelemetry {
  apollo_session?: "idle" | "starting" | "active" | "ending" | "unknown";
  apollo_stream_path?: "none" | "wg127" | "et126" | "other" | "mixed" | "unknown";
  apollo_gate_126?: "allowed" | "blocked_new_126" | "direct_blocked_126" | "degraded";
  apollo_gate_verified?: boolean;
  apollo_pending_target?: "" | "wg127" | "et126";
  apollo_video_127_bps?: number | null;
  apollo_video_126_bps?: number | null;
  client_127_ok?: boolean | null;
  client_127_rtt_ms?: number | null;
  client_health_age_ms?: number | null;
  manual_override_126_remaining_ms?: number | null;
  path_error?: string;
  last_gate_reason?: string;
  peer_gate_capable?: boolean;
  mode: string;
  carrier_state: string;
  rtt_127_ms: number | null;
  rtt_126_ms: number | null;
  sync_connected: boolean;
  active_control_host: string;
  wg_endpoint: string;
  apollo_streaming: boolean;
  mic_gate_active: boolean;
  mic_rms: number;
  external_sync_detected: boolean;
  last_event: string;
  recent_logs: string[];
}

interface AppConfig {
  mode: string;
  display_name: string;
  network_mode: string;
  host_display_mode: string;
  link_code: string;
  custom_et_peers: string[];
  signaling_url: string;
  clipboard_enabled: boolean;
  mic_enabled: boolean;
  auto_start: boolean;
}

interface AppStateSnapshot {
  config: AppConfig;
  probe: EnvProbeReport;
  runtime: RuntimeTelemetry;
}

interface LinkCodePayload {
  host_name: string;
  network_mode: string;
  host_ipv4: string;
  host_ipv6: string;
  mic_enabled: boolean;
  et_peers?: string[];
  signaling_url?: string;
}

interface ProvisionProgress {
  step: number;
  total: number;
  message: string;
  done: boolean;
  error: string | null;
}

interface RefreshOptions {
  fromBackground?: boolean;
  forceSyncDrafts?: boolean;
}

type View = "welcome" | "setup_host" | "setup_client" | "console";

let state: AppStateSnapshot | null = null;
let view: View = "welcome";
let drawerOpen = false;
let provisioning = false;
let progress: ProvisionProgress | null = null;
let setupError = "";
let toastTimer: number | null = null;
let probeCompleted = false;

// Track async actions in flight so elevated/async buttons disable cleanly
const busyActions = new Set<string>();
let busyDisplayTarget: "only_virtual" | "keep_physical" | null = null;
let bgRefreshInFlight = false;
let pointerDownInApp = false;
let validateSeq = 0;

// Setup form drafts
let hostNetMode = "all_scenario";
let hostMic = true;
let hostDisplayMode = "only_virtual";
let hostAutoStart = true;
let hostAdvOpen = false;
let hostSignalingDraft = "";
let hostPeersDraft = "";
let clientCodeInput = "";
let clientMic = true;
let clientAutoStart = true;
let parsedPreview: LinkCodePayload | null = null;
let parsedErr = "";

// Console drawer advanced network drafts
let signalingDraft = "";
let peersDraft = "";
let advDraftsDirty = false;
let lastConfigMode = "";

function formatError(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error && e.message) return e.message;
  try {
    return String(e);
  } catch {
    return "未知错误";
  }
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isBusy(key: string): boolean {
  return busyActions.has(key);
}

function showToast(msg: string, isError = false, duration = isError ? 4000 : 2400) {
  const host = document.getElementById("toast-root");
  if (!host) return;
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
    toastTimer = null;
  }
  host.innerHTML = `<div class="toast${isError ? " toast-error" : ""}">${esc(msg)}</div>`;
  toastTimer = window.setTimeout(() => {
    const el = document.getElementById("toast-root");
    if (el) el.innerHTML = "";
    toastTimer = null;
  }, duration);
}

function parsePeersList(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean);
}

function validateSignalingUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^https?:\/\/\S+$/i.test(trimmed)) {
    return "云端信令地址需以 https:// 或 http:// 开头且不能包含空格";
  }
  return null;
}

function syncAdvDraftsFromConfig(cfg: AppConfig) {
  signalingDraft = cfg.signaling_url || "";
  peersDraft = (cfg.custom_et_peers || []).join("\n");
  advDraftsDirty = false;
}

function isUserEditingInput(): boolean {
  const active = document.activeElement;
  if (!active) return false;
  const root = document.getElementById("app");
  if (!root || !root.contains(active)) return false;
  const tag = active.tagName;
  return tag === "INPUT" || tag === "TEXTAREA";
}

function isProbeReady(p: EnvProbeReport | undefined): boolean {
  if (!p) return false;
  return (
    probeCompleted ||
    Boolean(
      p.local_ipv4 ||
        p.public_ipv4 ||
        p.local_ipv6 ||
        p.public_ipv6 ||
        p.has_ipv6 ||
        p.has_public_ipv4 ||
        p.can_adopt_existing ||
        p.apps.apollo ||
        p.apps.moonlight ||
        p.apps.wireguard ||
        p.apps.easytier ||
        p.apps.vbcable ||
        p.apps.clash_verge
    )
  );
}

async function copyTextSafely(text: string): Promise<boolean> {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below for WebView2 contexts where Clipboard API rejects
    }
  }
  const prevActive = document.activeElement as HTMLElement | null;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.top = "0";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";
  document.body.appendChild(ta);
  try {
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, text.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    document.body.removeChild(ta);
    if (prevActive && typeof prevActive.focus === "function") {
      try {
        prevActive.focus({ preventScroll: true });
      } catch {
        // Ignore focus restoration errors
      }
    }
  }
}

function routeBadge(rt: RuntimeTelemetry, p: EnvProbeReport) {
  const warn = (text: string) => ({ cls: "warn", text });
  if (rt.apollo_session === "active") {
    if (rt.apollo_stream_path === "wg127") {
      const endpoint = rt.wg_endpoint?.trim();
      if (/^\[[\da-f:]+:[\da-f:]+\]:\d+$/i.test(endpoint)) {
        return { cls: "ok", text: "串流中 · 127 / IPv6 直连" };
      }
      if (/^(?:\d{1,3}\.){3}\d{1,3}:\d+$/.test(endpoint)) {
        return { cls: "info", text: "串流中 · 127 / IPv4" };
      }
    }
    if (rt.apollo_stream_path === "et126") {
      return warn(rt.apollo_pending_target === "wg127"
        ? "走备用线 126 · 结束后切 127" : "串流中 · 126 / EasyTier");
    }
    return warn("串流中 · 路径待确认");
  }
  if (!p.helper_compatible) return warn("线路保护未就绪");
  if (rt.apollo_gate_126 === "degraded") return warn("线路保护降级");
  const fresh = (rt.client_health_age_ms ?? 0) < 8000;
  if (fresh && rt.client_127_ok) {
    return { cls: "ok", text: "127 可用 · 待串流" };
  }
  if (fresh && rt.rtt_126_ms != null && rt.client_127_ok === false) return warn("仅备用线 126 可用");
  return { cls: "", text: rt.sync_connected ? "正在确认主力线路" : "等待连接" };
}

function videoPath(rt: RuntimeTelemetry): string {
  const path = rt.apollo_stream_path ?? "unknown";
  const label = { wg127: "127 / WireGuard", et126: "126 / EasyTier", none: "无串流",
    mixed: "多条线路", other: "其他线路", unknown: "待确认" }[path];
  if (rt.apollo_session !== "active") return label;
  const bps = path === "wg127" ? rt.apollo_video_127_bps : path === "et126" ? rt.apollo_video_126_bps : null;
  return bps == null ? label : `${label} · ${bps.toLocaleString()} bps`;
}

async function runAction(key: string, task: () => Promise<void>, errorPrefix?: string): Promise<void> {
  if (busyActions.has(key)) return;
  busyActions.add(key);
  render();
  try {
    await task();
  } catch (e) {
    const msg = formatError(e);
    showToast(errorPrefix ? `${errorPrefix}：${msg}` : msg, true);
  } finally {
    busyActions.delete(key);
    if (key === "display-mode") {
      busyDisplayTarget = null;
    }
    render();
  }
}

async function refreshState(opts: RefreshOptions = {}): Promise<void> {
  const fromBackground = Boolean(opts.fromBackground);
  const forceSyncDrafts = Boolean(opts.forceSyncDrafts);

  if (fromBackground && bgRefreshInFlight) {
    return;
  }
  if (fromBackground) {
    bgRefreshInFlight = true;
  }

  try {
    const nextState = await invoke<AppStateSnapshot>("get_state");
    const modeChanged = lastConfigMode !== "" && lastConfigMode !== nextState.config.mode;
    lastConfigMode = nextState.config.mode;
    state = nextState;

    if (isProbeReady(state.probe)) {
      probeCompleted = true;
    }

    if (state.config.mode === "host" || state.config.mode === "client") {
      if (view === "welcome") {
        view = "console";
      }
    } else if (view === "console") {
      view = "welcome";
    }

    if (forceSyncDrafts || modeChanged || !advDraftsDirty) {
      syncAdvDraftsFromConfig(state.config);
    }

    if (fromBackground && (isUserEditingInput() || pointerDownInApp)) {
      if (view === "setup_host") {
        patchHostNetHintInPlace();
      }
      return;
    }

    render();
  } catch (e) {
    if (!fromBackground) {
      throw e;
    }
    console.error("Background state refresh failed:", e);
  } finally {
    if (fromBackground) {
      bgRefreshInFlight = false;
    }
  }
}

function renderHeader(badge?: { cls: string; text: string }): string {
  const b = badge
    ? `<span class="pill ${badge.cls}"><span class="dot"></span>${esc(badge.text)}</span>`
    : state?.probe?.hostname
      ? `<span class="pill"><span class="dot"></span>${esc(state.probe.hostname)}</span>`
      : "";
  return `
    <div class="topbar">
      <div class="brand">
        <div class="brand-mark">S</div>
        <span>StreamLink</span>
      </div>
      ${b}
    </div>
  `;
}

function renderWelcome(): string {
  const p = state?.probe;
  const adopting = isBusy("adopt");
  const adoptBanner = p?.can_adopt_existing
    ? `
      <div class="banner">
        <span>检测到本机已有 ${p.existing_role_hint === "host" ? "被控主机" : "主控客户端"} 环境</span>
        <button class="btn btn-primary btn-sm" type="button" id="btn-adopt" ${adopting ? "disabled" : ""}>${adopting ? "接管中..." : "立即接管"}</button>
      </div>
    `
    : "";

  return `
    ${renderHeader()}
    ${adoptBanner}
    <div class="hero-title">选择本机角色</div>
    <div class="role-grid">
      <button class="role-card" type="button" id="go-host">
        <div class="role-icon">🖥️</div>
        <div class="role-name">作为被控电脑</div>
        <div class="role-tag">生成连接码，供其他设备远程控制</div>
      </button>
      <button class="role-card" type="button" id="go-client">
        <div class="role-icon">💻</div>
        <div class="role-name">连接远程电脑</div>
        <div class="role-tag">输入连接码，进入高刷远程桌面</div>
      </button>
    </div>
  `;
}

function renderProgressCard(): string {
  if (!progress) return "";
  const pct = Math.min(100, Math.round((progress.step / Math.max(1, progress.total)) * 100));
  const hasErr = Boolean(progress.error);
  return `
    <div class="card">
      <div class="row">
        <span style="font-size:14px;font-weight:600">${esc(progress.error || progress.message)}</span>
        <span style="font-size:12px;color:var(--muted)">${progress.step}/${progress.total}</span>
      </div>
      <div class="progress-track"><div class="progress-fill${hasErr ? " err" : ""}" style="width:${pct}%"></div></div>
    </div>
  `;
}

function buildHostNetworkHintHtml(): string {
  const p = state?.probe;
  const reprobing = isBusy("setup-reprobe");
  const refreshBtn = `<button class="btn-inline" type="button" id="btn-setup-reprobe" ${provisioning || reprobing ? "disabled" : ""}>${reprobing ? "探测中..." : "刷新探测"}</button>`;

  if (!isProbeReady(p) || !p) {
    return `
      <div class="net-hint loading">
        <div class="net-hint-head">
          <span class="net-hint-title"><span class="dot"></span>正在探测本机网络能力...</span>
          ${refreshBtn}
        </div>

      </div>
    `;
  }

  const cls = p.has_ipv6 ? "ok" : p.has_public_ipv4 ? "info" : "warn";
  const title = p.has_ipv6
    ? (p.has_public_ipv4 ? "检测到公网 IPv6 和 IPv4" : "检测到公网 IPv6")
    : (p.has_public_ipv4 ? "检测到公网 IPv4" : "未检测到公网地址");
  const desc = cls === "warn" && hostNetMode === "direct" ? "外网可能无法直连" : "";

  const clashNote = p.clash_conflict
    ? `<div class="net-hint-sub">已检测到 Clash Verge</div>`
    : "";

  return `
    <div class="net-hint ${cls}">
      <div class="net-hint-head">
        <span class="net-hint-title"><span class="dot"></span>${title}</span>
        ${refreshBtn}
      </div>
      <div class="net-hint-desc">${desc}</div>
      ${clashNote}
    </div>
  `;
}

function patchHostNetHintInPlace() {
  const host = document.getElementById("host-net-hint");
  if (!host) return;
  host.innerHTML = buildHostNetworkHintHtml();
  bindSetupReprobe();
}

function renderSetupHost(): string {
  const dis = provisioning ? "disabled" : "";
  const advPanel = hostAdvOpen
    ? `
      <div class="adv-panel">
        <div>
          <div class="field-head">
            <div class="diag-label" style="font-size:12px">云端信令地址（Cloudflare Worker，可选）</div>
          </div>
          <input class="input" id="host-signaling" placeholder="https://your-worker.workers.dev" value="${esc(hostSignalingDraft)}" ${dis} />
        </div>
        <div>
          <div class="field-head">
            <div class="diag-label" style="font-size:12px">自定义 EasyTier 引导节点（每行一条，可选）</div>
          </div>
          <textarea class="textarea textarea-sm" id="host-peers" placeholder="留空自动使用内置公共节点，每行一条如 tcp://host:11010" ${provisioning || hostNetMode === "direct" ? "disabled" : ""}>${esc(hostPeersDraft)}</textarea>
          ${hostNetMode === "direct" ? `<div class="field-note">纯直连模式下不使用 EasyTier 引导节点。</div>` : ""}
        </div>
      </div>
    `
    : "";

  return `
    ${renderHeader()}
    <div class="row">
      <div class="hero-title" style="margin:0">配置被控电脑</div>
      <button class="btn btn-ghost btn-sm" type="button" id="back-welcome" ${dis}>返回</button>
    </div>
    <div id="host-net-hint">${buildHostNetworkHintHtml()}</div>
    <div class="card">
      <div class="row">
        <span>网络穿透模式</span>
        <div class="segmented">
          <button class="seg-btn ${hostNetMode === "all_scenario" ? "active" : ""}" type="button" data-net="all_scenario" ${dis}>全场景</button>
          <button class="seg-btn ${hostNetMode === "direct" ? "active" : ""}" type="button" data-net="direct" ${dis}>纯直连</button>
        </div>
      </div>
      <div class="row">
        <span>串流时主机屏幕</span>
        <div class="segmented">
          <button class="seg-btn ${hostDisplayMode === "only_virtual" ? "active" : ""}" type="button" data-disp="only_virtual" ${dis}>自动熄屏</button>
          <button class="seg-btn ${hostDisplayMode === "keep_physical" ? "active" : ""}" type="button" data-disp="keep_physical" ${dis}>保持亮屏</button>
        </div>
      </div>
      <div class="row">
        <span>远程语音麦克风</span>
        <div class="segmented">
          <button class="seg-btn ${hostMic ? "active" : ""}" type="button" data-hmic="1" ${dis}>开启</button>
          <button class="seg-btn ${!hostMic ? "active" : ""}" type="button" data-hmic="0" ${dis}>关闭</button>
        </div>
      </div>
      <div class="row">
        <span>开机自动守护</span>
        <div class="segmented">
          <button class="seg-btn ${hostAutoStart ? "active" : ""}" type="button" data-hauto="1" ${dis}>开启</button>
          <button class="seg-btn ${!hostAutoStart ? "active" : ""}" type="button" data-hauto="0" ${dis}>关闭</button>
        </div>
      </div>
      <button class="adv-toggle" type="button" id="btn-host-adv" ${dis}>
        <span>高级网络设置（可选：云端信令 / 自定义节点）</span>
        <span>${hostAdvOpen ? "▴" : "▾"}</span>
      </button>
      ${advPanel}
      <button class="btn btn-primary btn-hero" type="button" id="btn-run-host" ${dis}>
        ${provisioning ? "正在部署..." : "一键配置本机"}
      </button>
      ${setupError ? `<div class="error-text">${esc(setupError)}</div>` : ""}
    </div>
    ${renderProgressCard()}
  `;
}

function buildClientCodePreviewHtml(): string {
  if (parsedPreview) {
    const modeLabel = parsedPreview.network_mode === "direct" ? "纯直连" : "全场景";
    return `<div class="pill ok"><span class="dot"></span>已识别主机：${esc(parsedPreview.host_name)} · ${modeLabel}</div>`;
  }
  if (parsedErr) {
    return `<div class="error-text">${esc(parsedErr)}</div>`;
  }
  return "";
}

function renderSetupClient(): string {
  const dis = provisioning ? "disabled" : "";
  return `
    ${renderHeader()}
    <div class="row">
      <div class="hero-title" style="margin:0">连接远程电脑</div>
      <button class="btn btn-ghost btn-sm" type="button" id="back-welcome" ${dis}>返回</button>
    </div>
    <div class="card">
      <textarea class="textarea" id="client-code-input" placeholder="粘贴主控连接码 (SL1-...)" ${dis}>${esc(clientCodeInput)}</textarea>
      <div id="client-code-preview">${buildClientCodePreviewHtml()}</div>
      <div class="row">
        <span>远程语音麦克风</span>
        <div class="segmented">
          <button class="seg-btn ${clientMic ? "active" : ""}" type="button" data-cmic="1" ${dis}>开启</button>
          <button class="seg-btn ${!clientMic ? "active" : ""}" type="button" data-cmic="0" ${dis}>关闭</button>
        </div>
      </div>
      <div class="row">
        <span>开机自动守护</span>
        <div class="segmented">
          <button class="seg-btn ${clientAutoStart ? "active" : ""}" type="button" data-cauto="1" ${dis}>开启</button>
          <button class="seg-btn ${!clientAutoStart ? "active" : ""}" type="button" data-cauto="0" ${dis}>关闭</button>
        </div>
      </div>
      <button class="btn btn-primary btn-hero" type="button" id="btn-run-client" ${provisioning || !parsedPreview ? "disabled" : ""}>
        ${provisioning ? "正在配置..." : "一键配置并连接"}
      </button>
      ${setupError ? `<div class="error-text">${esc(setupError)}</div>` : ""}
    </div>
    ${renderProgressCard()}
  `;
}

function renderConsole(): string {
  if (!state) return "";
  const { config: cfg, probe: p, runtime: rt } = state;
  const isHost = cfg.mode === "host";
  const badge = routeBadge(rt, p);
  const micPct = Math.min(100, Math.round((rt.mic_rms / 5000) * 100));

  const fixingClash = isBusy("fix-clash");
  const dispBusy = isBusy("display-mode");
  const newCodeBusy = isBusy("new-code");
  const launchBusy = isBusy("launch-desktop");
  const streamActive = ["starting", "active", "ending"].includes(rt.apollo_session ?? "");
  const openPinBusy = isBusy("open-pin");
  const forceV6Busy = isBusy("force-v6");
  const togglesBusy = isBusy("toggles");
  const autoStartBusy = isBusy("auto-start");
  const saveAdvBusy = isBusy("save-adv");
  const resetBusy = isBusy("reset-role");

  const clashWarn = p.clash_conflict
    ? `
      <div class="row">
        <span>检测到代理规则可能拦截直连</span>
        <button class="btn btn-primary btn-sm" type="button" id="btn-fix-clash" ${fixingClash ? "disabled" : ""}>${fixingClash ? "应用中..." : "一键避让"}</button>
      </div>
    `
    : "";

  const heroBlock = isHost
    ? `
      <div class="card">
        <div class="row">
          <div>
            <div style="font-size:16px;font-weight:700">${esc(cfg.display_name)}</div>
            <div style="font-size:12px;color:var(--muted);margin-top:3px">被控主机</div>
          </div>
          <div class="segmented">
            <button class="seg-btn ${cfg.host_display_mode === "only_virtual" ? "active" : ""}" type="button" id="disp-only" ${dispBusy ? "disabled" : ""}>${dispBusy && busyDisplayTarget === "only_virtual" ? (p.helper_ready ? "切换中..." : "授权中...") : "熄屏保护"}</button>
            <button class="seg-btn ${cfg.host_display_mode === "keep_physical" ? "active" : ""}" type="button" id="disp-keep" ${dispBusy ? "disabled" : ""}>${dispBusy && busyDisplayTarget === "keep_physical" ? (p.helper_ready ? "切换中..." : "授权中...") : "保持亮屏"}</button>
          </div>
        </div>
        ${
          cfg.link_code
            ? `<div class="code-box">${esc(cfg.link_code)}</div>
               <div class="row">
                 <button class="btn btn-primary" type="button" style="flex:1" id="btn-copy-code">复制连接码</button>
                 <button class="btn btn-ghost" type="button" id="btn-new-code" ${newCodeBusy ? "disabled" : ""}>${newCodeBusy ? "刷新中..." : "刷新连接码"}</button>
               </div>`
            : `<button class="btn btn-primary btn-hero" type="button" id="btn-new-code" ${newCodeBusy ? "disabled" : ""}>${newCodeBusy ? "生成中..." : "生成专属连接码"}</button>`
        }
      </div>
    `
    : `
      <div class="card">
        <div class="row">
          <div>
            <div style="font-size:16px;font-weight:700">${esc(cfg.display_name)}</div>
            <div style="font-size:12px;color:var(--muted);margin-top:3px">远程主机</div>
          </div>
          <div class="row-wrap">
            <button class="btn btn-ghost btn-sm" type="button" id="btn-moonlight" ${launchBusy ? "disabled" : ""}>打开 Moonlight</button>
            <button class="btn btn-ghost btn-sm" type="button" id="btn-open-pin" ${openPinBusy ? "disabled" : ""}>${openPinBusy ? "打开中..." : "首次配对"}</button>
            ${rt.carrier_state === "ipv4_fallback" ? `<button class="btn btn-sm btn-primary" type="button" id="btn-force-v6" ${forceV6Busy ? "disabled" : ""}>${forceV6Busy ? "切换中..." : "切回 IPv6"}</button>` : ""}
          </div>
        </div>
        <button class="btn btn-primary btn-hero" type="button" id="btn-launch-desktop" ${launchBusy || streamActive ? "disabled" : ""}>${launchBusy ? "正在启动..." : streamActive ? "远程桌面已连接" : "进入远程桌面"}</button>
      </div>
    `;

  const v4Summary = p.public_ipv4
    ? `${p.public_ipv4}${p.has_public_ipv4 ? " (公网)" : " (NAT)"}`
    : p.local_ipv4 || "-";

  const helper = p.helper_needs_upgrade ? "需要升级" : p.helper_compatible
    ? `v${p.helper_version || "1.1.10"} · 兼容` : "未就绪";
  const gate = rt.apollo_gate_126 ? {
    allowed: "允许", blocked_new_126: "限制新连接", direct_blocked_126: "纯直连限制", degraded: "降级"
  }[rt.apollo_gate_126] : "待确认";
  const seconds = Math.ceil((rt.manual_override_126_remaining_ms ?? 0) / 1000);
  const disabled = isBusy("route") ? "disabled" : "";
  const repair = `<button class="btn btn-sm btn-ghost" id="btn-repair" ${disabled}>修复后台服务</button>`;
  const warning = [p.helper_needs_upgrade && "后台助手需要升级",
    rt.apollo_stream_path === "et126" && "当前画面走备用线 126", !p.helper_needs_upgrade && rt.path_error].filter(Boolean).join(" · ");
  const rtt = (ms?: number | null) => ms == null ? "暂无结果" : `${ms} ms`;
  const diag = (name: string, value: string) =>
    `<div class="diag-item"><div class="diag-label">${name}</div><div class="diag-val">${esc(value)}</div></div>`;

  const drawerContent = drawerOpen
    ? `
      <div class="card" style="gap:12px">
        <div class="diag-grid">
          ${diag("实际画面路径", videoPath(rt))}
          ${diag("126 准入闸门", `${gate} · ${rt.apollo_gate_verified ? "已验证" : "未验证"}`)}
          ${diag("主力隧道探测 (127)", rtt(rt.rtt_127_ms))}
          ${diag("备用控制线 (126)", rtt(rt.rtt_126_ms))}
          ${diag("控制通道", rt.active_control_host || "未连接")}
          ${diag("后台助手", helper)}
          ${diag("WireGuard 当前节点", rt.wg_endpoint || "待确认")}
          ${diag("本机出口", v4Summary)}
          ${diag("主控端探测", rt.client_health_age_ms == null ? "暂无报告" :
            `${rtt(rt.client_127_rtt_ms)} · ${Math.floor(rt.client_health_age_ms / 1000)} 秒前`)}
          ${diag("线路保护", rt.peer_gate_capable === false ? "对端暂不支持" : rt.last_gate_reason || "暂无记录")}
        </div>
        <div class="row-wrap route-actions">
          <button class="btn btn-sm btn-primary" id="btn-calibrate" ${disabled}>重新检测并校准</button>
          ${p.helper_needs_upgrade ? "" : repair}
          ${cfg.network_mode === "all_scenario" ? `<button class="btn btn-sm btn-ghost" id="btn-override"
            aria-pressed="${seconds > 0}" ${disabled}>本次允许备用线路 · ${seconds > 0 ? `取消 (${seconds}s)` : "10 分钟"}</button>` : ""}
        </div>
        ${clashWarn}
        <div>
          <div class="field-head">
            <div class="diag-label" style="font-size:12px">云端信令地址（双无公网可选）</div>
            <span class="dirty-tag" id="adv-dirty-hint">${advDraftsDirty ? "未保存" : ""}</span>
          </div>
          <input class="input" id="adv-signaling" placeholder="https://your-worker.workers.dev" value="${esc(signalingDraft)}" ${saveAdvBusy ? "disabled" : ""} />
        </div>
        <div>
          <div class="diag-label" style="font-size:12px">EasyTier 公共引导节点（每行一条）</div>
          <textarea class="textarea" id="adv-peers" placeholder="每行一条节点地址，如 tcp://host:11010（留空使用默认公共节点）" ${saveAdvBusy ? "disabled" : ""}>${esc(peersDraft)}</textarea>
        </div>
        <div class="row">
          <button class="btn btn-sm btn-primary" type="button" id="btn-save-adv" ${saveAdvBusy ? "disabled" : ""}>${saveAdvBusy ? "保存中..." : "保存网络设置"}</button>
          <button class="btn btn-sm btn-ghost" type="button" id="btn-reset-role" ${resetBusy ? "disabled" : ""}>${resetBusy ? "重置中..." : "切换身份"}</button>
        </div>
        <div class="log-box">${rt.recent_logs.length ? rt.recent_logs.slice(-15).map(esc).join("<br/>") : "暂无运行日志"}</div>
      </div>
    `
    : "";

  return `
    ${renderHeader(badge)}
    ${warning ? `<div class="banner banner-warn route-warning" role="status"><span>${esc(warning)}</span>${p.helper_needs_upgrade ? repair : ""}</div>` : ""}
    ${heroBlock}
    <div class="toggle-grid">
      <button class="toggle-tile ${cfg.clipboard_enabled ? "on" : ""}" type="button" id="tog-clip" ${togglesBusy ? "disabled" : ""}>
        <div class="toggle-title">图文剪贴板</div>
        <div class="toggle-state"><span class="dot" style="background:currentColor"></span>${cfg.clipboard_enabled ? "互通中" : "已暂停"}</div>
      </button>
      <button class="toggle-tile ${cfg.mic_enabled ? "on" : ""}" type="button" id="tog-mic" ${togglesBusy ? "disabled" : ""}>
        <div class="toggle-title">语音麦克风</div>
        <div class="toggle-state">
          <span class="dot" style="background:currentColor"></span>
          ${!cfg.mic_enabled ? "已关闭" : rt.mic_gate_active ? "拾音中" : "待机"}
        </div>
        <div class="rms-bar"><div class="rms-fill" style="width:${cfg.mic_enabled && rt.mic_gate_active ? micPct : 0}%"></div></div>
      </button>
      <button class="toggle-tile ${cfg.auto_start ? "on" : ""}" type="button" id="tog-auto" ${autoStartBusy ? "disabled" : ""}>
        <div class="toggle-title">开机自启</div>
        <div class="toggle-state"><span class="dot" style="background:currentColor"></span>${autoStartBusy ? "保存中..." : cfg.auto_start ? "已启用" : "未开启"}</div>
      </button>
    </div>
    <button class="drawer-toggle" type="button" id="btn-drawer">
      <span>诊断与详情</span>
      <span>${drawerOpen ? "▴" : "▾"}</span>
    </button>
    ${drawerContent}
  `;
}

function bindSetupReprobe() {
  document.getElementById("btn-setup-reprobe")?.addEventListener("click", () => {
    void runAction(
      "setup-reprobe",
      async () => {
        await invoke("probe_env");
        probeCompleted = true;
        await refreshState();
        showToast("网络探测已更新");
      },
      "网络探测失败"
    );
  });
}

function bindEvents() {
  document.getElementById("go-host")?.addEventListener("click", () => {
    setupError = "";
    progress = null;
    view = "setup_host";
    render();
  });

  document.getElementById("go-client")?.addEventListener("click", () => {
    setupError = "";
    progress = null;
    view = "setup_client";
    render();
  });

  document.getElementById("back-welcome")?.addEventListener("click", () => {
    if (provisioning) return;
    setupError = "";
    progress = null;
    view = "welcome";
    render();
  });

  document.getElementById("btn-adopt")?.addEventListener("click", () => {
    void runAction(
      "adopt",
      async () => {
        await invoke("adopt_existing");
        drawerOpen = false;
        view = "console";
        await refreshState({ forceSyncDrafts: true });
        showToast("已接管当前环境");
      },
      "接管环境失败"
    );
  });

  bindSetupReprobe();

  document.querySelectorAll<HTMLElement>("[data-net]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      hostNetMode = el.dataset.net || "all_scenario";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-disp]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      hostDisplayMode = el.dataset.disp || "only_virtual";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-hmic]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      hostMic = el.dataset.hmic === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-hauto]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      hostAutoStart = el.dataset.hauto === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-cmic]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      clientMic = el.dataset.cmic === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-cauto]").forEach((el) =>
    el.addEventListener("click", () => {
      if (provisioning) return;
      clientAutoStart = el.dataset.cauto === "1";
      render();
    })
  );

  document.getElementById("btn-host-adv")?.addEventListener("click", () => {
    if (provisioning) return;
    hostAdvOpen = !hostAdvOpen;
    render();
  });

  const hostSigInput = document.getElementById("host-signaling") as HTMLInputElement | null;
  hostSigInput?.addEventListener("input", () => {
    hostSignalingDraft = hostSigInput.value;
  });

  const hostPeersInput = document.getElementById("host-peers") as HTMLTextAreaElement | null;
  hostPeersInput?.addEventListener("input", () => {
    hostPeersDraft = hostPeersInput.value;
  });

  document.getElementById("btn-run-host")?.addEventListener("click", async () => {
    if (provisioning) return;
    const sigErr = validateSignalingUrl(hostSignalingDraft);
    if (sigErr) {
      setupError = sigErr;
      render();
      showToast(sigErr, true);
      return;
    }

    provisioning = true;
    setupError = "";
    progress = null;
    render();
    try {
      const customPeers = hostNetMode === "direct" ? [] : parsePeersList(hostPeersDraft);
      await invoke("setup_host", {
        options: {
          network_mode: hostNetMode,
          mic_enabled: hostMic,
          host_display_mode: hostDisplayMode,
          auto_start: hostAutoStart,
          signaling_url: hostSignalingDraft.trim(),
          custom_et_peers: customPeers
        }
      });
      hostAdvOpen = false;
      hostSignalingDraft = "";
      hostPeersDraft = "";
      drawerOpen = false;
      progress = null;
      view = "console";
      await refreshState({ forceSyncDrafts: true });
      showToast("被控端配置完成");
    } catch (e) {
      const msg = formatError(e);
      setupError = msg;
      progress = null;
      showToast(`配置失败：${msg}`, true);
    } finally {
      provisioning = false;
      render();
    }
  });

  const codeBox = document.getElementById("client-code-input") as HTMLTextAreaElement | null;
  codeBox?.addEventListener("input", async () => {
    clientCodeInput = codeBox.value;
    const seq = ++validateSeq;
    const previewEl = document.getElementById("client-code-preview");
    const runBtn = document.getElementById("btn-run-client") as HTMLButtonElement | null;

    if (!clientCodeInput.trim()) {
      parsedPreview = null;
      parsedErr = "";
      if (previewEl) previewEl.innerHTML = "";
      if (runBtn) runBtn.disabled = true;
      return;
    }

    try {
      const res = await invoke<LinkCodePayload>("validate_link_code", { code: clientCodeInput });
      if (seq !== validateSeq) return;
      parsedPreview = res;
      parsedErr = "";
    } catch (e) {
      if (seq !== validateSeq) return;
      parsedPreview = null;
      parsedErr = formatError(e);
    }

    if (previewEl) previewEl.innerHTML = buildClientCodePreviewHtml();
    if (runBtn) runBtn.disabled = provisioning || !parsedPreview;
  });

  document.getElementById("btn-run-client")?.addEventListener("click", async () => {
    if (provisioning || !parsedPreview) return;
    provisioning = true;
    setupError = "";
    progress = null;
    render();
    try {
      await invoke("setup_client", {
        options: {
          link_code: clientCodeInput,
          mic_enabled: clientMic,
          auto_start: clientAutoStart
        }
      });
      drawerOpen = false;
      progress = null;
      view = "console";
      await refreshState({ forceSyncDrafts: true });
      showToast("客户端配置完成");
    } catch (e) {
      const msg = formatError(e);
      setupError = msg;
      progress = null;
      showToast(`配置失败：${msg}`, true);
    } finally {
      provisioning = false;
      render();
    }
  });

  document.getElementById("btn-copy-code")?.addEventListener("click", async () => {
    const code = state?.config.link_code;
    if (!code) return;
    try {
      const ok = await copyTextSafely(code);
      if (ok) {
        showToast("连接码已复制");
      } else {
        showToast("自动复制失败，请手动选中连接码复制", true);
      }
    } catch (e) {
      showToast(`复制失败：${formatError(e)}`, true);
    }
  });

  document.getElementById("btn-new-code")?.addEventListener("click", () => {
    if (!state) return;
    const cfg = state.config;
    void runAction(
      "new-code",
      async () => {
        const res = await invoke<RefreshLinkCodeResult>("generate_fresh_link_code", {
          options: {
            network_mode: cfg.network_mode,
            mic_enabled: cfg.mic_enabled,
            host_display_mode: cfg.host_display_mode,
            auto_start: cfg.auto_start,
            signaling_url: cfg.signaling_url,
            custom_et_peers: cfg.custom_et_peers
          }
        });
        await refreshState();
        const sec = (Math.max(100, res.elapsed_ms) / 1000).toFixed(1);
        if (res.helper_just_installed && state?.probe.helper_compatible) {
          showToast(`已生成新连接码（后台助手已就绪）`);
        } else {
          showToast(`已生成新连接码（${sec} 秒）`);
        }
      },
      "生成连接码失败"
    );
  });

  document.getElementById("disp-only")?.addEventListener("click", () => {
    if (isBusy("display-mode")) return;
    busyDisplayTarget = "only_virtual";
    void runAction(
      "display-mode",
      async () => {
        await invoke("set_host_display_mode", { mode: "only_virtual" });
        await refreshState();
        showToast("已切换为串流时熄屏");
      },
      "切换屏幕模式失败"
    );
  });

  document.getElementById("disp-keep")?.addEventListener("click", () => {
    if (isBusy("display-mode")) return;
    busyDisplayTarget = "keep_physical";
    void runAction(
      "display-mode",
      async () => {
        await invoke("set_host_display_mode", { mode: "keep_physical" });
        await refreshState();
        showToast("已切换为保持亮屏");
      },
      "切换屏幕模式失败"
    );
  });

  function launch(directStream: boolean) {
    void runAction("launch-desktop", async () => {
      const result = await invoke<LaunchResult>("launch_desktop", { directStream });
      if (result.mode === "pairing_gui") {
        const copied = await copyTextSafely(result.target_ip);
        showToast(`在 Moonlight 添加 ${result.target_ip}${copied ? "（已复制）" : ""}，在 Apollo 输入配对码`, false, 9000);
      } else if (result.message) {
        showToast(result.message);
      }
    }, directStream ? "启动远程桌面失败" : "打开 Moonlight 失败");
  }
  document.getElementById("btn-launch-desktop")?.addEventListener("click", () => launch(true));
  document.getElementById("btn-moonlight")?.addEventListener("click", () => launch(false));

  document.getElementById("btn-calibrate")?.addEventListener("click", () => {
    void runAction("route", async () => {
      await invoke("recheck_and_calibrate");
      await refreshState();
      showToast("已请求重新检测");
    }, "校准失败");
  });
  document.getElementById("btn-repair")?.addEventListener("click", () => {
    void runAction("route", async () => {
      await invoke("repair_helper_service");
      await invoke("probe_env");
      await refreshState();
      if (!state?.probe.helper_compatible) throw new Error("后台助手尚未通过检查");
      showToast("后台助手已就绪");
    }, "修复失败");
  });
  document.getElementById("btn-override")?.addEventListener("click", () => {
    if (state?.config.network_mode !== "all_scenario") return;
    const enabled = (state.runtime.manual_override_126_remaining_ms ?? 0) <= 0;
    void runAction("route", async () => {
      await invoke("set_manual_126_override", { enabled, durationSecs: 600 });
      await refreshState();
      showToast(enabled ? "已请求临时允许备用线路" : "已取消临时允许");
    }, "更新备用线路失败");
  });

  document.getElementById("btn-open-pin")?.addEventListener("click", () => {
    void runAction(
      "open-pin",
      async () => {
        await invoke("open_pairing");
      },
      "打开配对页面失败"
    );
  });

  document.getElementById("btn-force-v6")?.addEventListener("click", () => {
    void runAction(
      "force-v6",
      async () => {
        await invoke("force_upgrade_v6");
        showToast("已发起 IPv6 切换");
      },
      "发起 IPv6 切换失败"
    );
  });

  document.getElementById("btn-fix-clash")?.addEventListener("click", () => {
    void runAction(
      "fix-clash",
      async () => {
        await invoke("patch_clash_bypass");
        await invoke("probe_env");
        probeCompleted = true;
        await refreshState();
        showToast("代理避让已应用，请在 Clash 重新应用增强配置");
      },
      "应用代理避让失败"
    );
  });

  document.getElementById("tog-clip")?.addEventListener("click", () => {
    if (!state) return;
    const nextClip = !state.config.clipboard_enabled;
    const curMic = state.config.mic_enabled;
    void runAction(
      "toggles",
      async () => {
        await invoke("set_toggles", {
          clipboardEnabled: nextClip,
          micEnabled: curMic
        });
        await refreshState();
      },
      "切换剪贴板状态失败"
    );
  });

  document.getElementById("tog-mic")?.addEventListener("click", () => {
    if (!state) return;
    const curClip = state.config.clipboard_enabled;
    const nextMic = !state.config.mic_enabled;
    void runAction(
      "toggles",
      async () => {
        await invoke("set_toggles", {
          clipboardEnabled: curClip,
          micEnabled: nextMic
        });
        await refreshState();
      },
      "切换麦克风状态失败"
    );
  });

  document.getElementById("tog-auto")?.addEventListener("click", () => {
    if (!state) return;
    const nextAuto = !state.config.auto_start;
    void runAction(
      "auto-start",
      async () => {
        await invoke("toggle_auto_start", { enabled: nextAuto });
        await refreshState();
        showToast(nextAuto ? "已启用开机自启" : "已关闭开机自启");
      },
      "设置开机自启失败"
    );
  });

  document.getElementById("btn-drawer")?.addEventListener("click", () => {
    drawerOpen = !drawerOpen;
    render();
  });

  const advSigInput = document.getElementById("adv-signaling") as HTMLInputElement | null;
  advSigInput?.addEventListener("input", () => {
    signalingDraft = advSigInput.value;
    advDraftsDirty = true;
    const hint = document.getElementById("adv-dirty-hint");
    if (hint) hint.textContent = "未保存";
  });

  const advPeersInput = document.getElementById("adv-peers") as HTMLTextAreaElement | null;
  advPeersInput?.addEventListener("input", () => {
    peersDraft = advPeersInput.value;
    advDraftsDirty = true;
    const hint = document.getElementById("adv-dirty-hint");
    if (hint) hint.textContent = "未保存";
  });

  document.getElementById("btn-save-adv")?.addEventListener("click", () => {
    const sEl = document.getElementById("adv-signaling") as HTMLInputElement | null;
    const pEl = document.getElementById("adv-peers") as HTMLTextAreaElement | null;
    if (sEl) signalingDraft = sEl.value;
    if (pEl) peersDraft = pEl.value;

    const sigErr = validateSignalingUrl(signalingDraft);
    if (sigErr) {
      showToast(sigErr, true);
      return;
    }

    const trimmedSig = signalingDraft.trim();
    const list = parsePeersList(peersDraft);
    void runAction(
      "save-adv",
      async () => {
        await invoke("save_advanced_settings", {
          signalingUrl: trimmedSig,
          customEtPeers: list
        });
        await refreshState({ forceSyncDrafts: true });
        showToast("已保存网络设置");
      },
      "保存网络设置失败"
    );
  });

  document.getElementById("btn-reset-role")?.addEventListener("click", () => {
    void runAction(
      "reset-role",
      async () => {
        await invoke("reset_config");
        drawerOpen = false;
        hostAdvOpen = false;
        hostSignalingDraft = "";
        hostPeersDraft = "";
        clientCodeInput = "";
        parsedPreview = null;
        parsedErr = "";
        setupError = "";
        progress = null;
        view = "welcome";
        await refreshState({ forceSyncDrafts: true });
        showToast("已重置本机身份");
      },
      "重置身份失败"
    );
  });
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;

  // Preserve scroll & input focus/caret defensively if a forced render runs
  const prevLogScroll = (root.querySelector(".log-box") as HTMLElement | null)?.scrollTop ?? null;
  const prevCodeScroll = (root.querySelector(".code-box") as HTMLElement | null)?.scrollTop ?? null;

  let activeInputId: string | null = null;
  let activeSelStart: number | null = null;
  let activeSelEnd: number | null = null;
  let activeInputScroll = 0;

  const active = document.activeElement;
  if (
    active &&
    root.contains(active) &&
    (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) &&
    active.id
  ) {
    activeInputId = active.id;
    activeSelStart = active.selectionStart;
    activeSelEnd = active.selectionEnd;
    activeInputScroll = active.scrollTop;
  }

  let body = "";
  if (view === "welcome") body = renderWelcome();
  else if (view === "setup_host") body = renderSetupHost();
  else if (view === "setup_client") body = renderSetupClient();
  else body = renderConsole();

  root.innerHTML = body;
  bindEvents();

  if (prevLogScroll !== null) {
    const logEl = root.querySelector(".log-box") as HTMLElement | null;
    if (logEl) logEl.scrollTop = prevLogScroll;
  }
  if (prevCodeScroll !== null) {
    const codeEl = root.querySelector(".code-box") as HTMLElement | null;
    if (codeEl) codeEl.scrollTop = prevCodeScroll;
  }

  if (activeInputId) {
    const restored = document.getElementById(activeInputId);
    if (
      (restored instanceof HTMLInputElement || restored instanceof HTMLTextAreaElement) &&
      !restored.disabled
    ) {
      restored.focus({ preventScroll: true });
      if (activeSelStart !== null && activeSelEnd !== null) {
        try {
          restored.setSelectionRange(activeSelStart, activeSelEnd);
        } catch {
          // Ignore selection restoration errors on unsupported input types
        }
      }
      restored.scrollTop = activeInputScroll;
    }
  }
}

async function boot() {
  const appEl = document.getElementById("app");
  appEl?.addEventListener("pointerdown", () => {
    pointerDownInApp = true;
  });
  const clearPointer = () => {
    pointerDownInApp = false;
  };
  window.addEventListener("pointerup", clearPointer);
  window.addEventListener("pointercancel", clearPointer);
  window.addEventListener("blur", clearPointer);

  try {
    await listen<ProvisionProgress>("provision-progress", (ev) => {
      progress = ev.payload;
      render();
    });
    await listen<EnvProbeReport>("env-probed", () => {
      probeCompleted = true;
      void refreshState({ fromBackground: true });
    });
    await refreshState({ forceSyncDrafts: true });
    if (!probeCompleted) {
      window.setTimeout(() => {
        if (!probeCompleted) {
          probeCompleted = true;
          if (view === "setup_host") {
            patchHostNetHintInPlace();
          }
        }
      }, 6000);
    }
  } catch (e) {
    render();
    showToast(`初始化失败：${formatError(e)}`, true);
  }

  window.setInterval(() => {
    if (view === "console") {
      void refreshState({ fromBackground: true });
    }
  }, 2000);
}

void boot();
