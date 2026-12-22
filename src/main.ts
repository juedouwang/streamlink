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

interface RuntimeTelemetry {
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
}

interface ProvisionProgress {
  step: number;
  total: number;
  message: string;
  done: boolean;
  error: string | null;
}

type View = "welcome" | "setup_host" | "setup_client" | "console";

let state: AppStateSnapshot | null = null;
let view: View = "welcome";
let drawerOpen = false;
let provisioning = false;
let progress: ProvisionProgress | null = null;
let setupError = "";
let toastMsg = "";
let toastTimer: number | null = null;

// Setup form drafts
let hostNetMode = "all_scenario";
let hostMic = true;
let hostDisplayMode = "only_virtual";
let hostAutoStart = true;
let clientCodeInput = "";
let clientMic = true;
let clientAutoStart = true;
let parsedPreview: LinkCodePayload | null = null;
let parsedErr = "";
let signalingDraft = "";
let peersDraft = "";

function showToast(msg: string) {
  toastMsg = msg;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastMsg = "";
    render();
  }, 2400);
  render();
}

function carrierBadge(rt: RuntimeTelemetry, cfg: AppConfig): { cls: string; text: string } {
  const latency = rt.rtt_127_ms ?? rt.rtt_126_ms;
  const ms = latency !== null ? ` · ${latency} ms` : "";
  switch (rt.carrier_state) {
    case "ipv6_direct":
      return { cls: "ok", text: `IPv6 直连${ms}` };
    case "ipv4_fallback":
      return { cls: "warn", text: `IPv4 备用${ms}` };
    case "public_relay":
      return { cls: "info", text: `公共节点直通${ms}` };
    case "external":
      return { cls: "ok", text: cfg.mode === "host" ? `主机已就绪${ms}` : `协同运行中${ms}` };
    default:
      return { cls: "", text: cfg.mode === "host" ? "等待连接" : "连接待机" };
  }
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function refreshState() {
  state = await invoke<AppStateSnapshot>("get_state");
  if (state.config.mode === "host" || state.config.mode === "client") {
    if (view === "welcome") {
      view = "console";
    }
    if (!signalingDraft && !peersDraft) {
      signalingDraft = state.config.signaling_url || "";
      peersDraft = (state.config.custom_et_peers || []).join("\n");
    }
  } else if (view === "console") {
    view = "welcome";
  }
  render();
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
  const adoptBanner = p?.can_adopt_existing
    ? `
      <div class="banner">
        <span>检测到本机已有 ${p.existing_role_hint === "host" ? "被控主机" : "主控客户端"} 环境</span>
        <button class="btn btn-primary btn-sm" id="btn-adopt">立即接管</button>
      </div>
    `
    : "";

  return `
    ${renderHeader()}
    ${adoptBanner}
    <div class="hero-title">选择本机角色</div>
    <div class="role-grid">
      <button class="role-card" id="go-host">
        <div class="role-icon">🖥️</div>
        <div class="role-name">作为被控电脑</div>
        <div class="role-tag">生成连接码，供其他设备远程控制</div>
      </button>
      <button class="role-card" id="go-client">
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
  return `
    <div class="card">
      <div class="row">
        <span style="font-size:14px;font-weight:600">${esc(progress.message)}</span>
        <span style="font-size:12px;color:var(--muted)">${progress.step}/${progress.total}</span>
      </div>
      <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
    </div>
  `;
}

function renderSetupHost(): string {
  return `
    ${renderHeader()}
    <div class="row">
      <div class="hero-title" style="margin:0">配置被控电脑</div>
      <button class="btn btn-ghost btn-sm" id="back-welcome" ${provisioning ? "disabled" : ""}>返回</button>
    </div>
    <div class="card">
      <div class="row">
        <span>网络穿透模式</span>
        <div class="segmented">
          <button class="seg-btn ${hostNetMode === "all_scenario" ? "active" : ""}" data-net="all_scenario">全场景</button>
          <button class="seg-btn ${hostNetMode === "direct" ? "active" : ""}" data-net="direct">纯直连</button>
        </div>
      </div>
      <div class="row">
        <span>串流时主机屏幕</span>
        <div class="segmented">
          <button class="seg-btn ${hostDisplayMode === "only_virtual" ? "active" : ""}" data-disp="only_virtual">自动熄屏</button>
          <button class="seg-btn ${hostDisplayMode === "keep_physical" ? "active" : ""}" data-disp="keep_physical">保持亮屏</button>
        </div>
      </div>
      <div class="row">
        <span>远程语音麦克风</span>
        <div class="segmented">
          <button class="seg-btn ${hostMic ? "active" : ""}" data-hmic="1">开启</button>
          <button class="seg-btn ${!hostMic ? "active" : ""}" data-hmic="0">关闭</button>
        </div>
      </div>
      <div class="row">
        <span>开机自动守护</span>
        <div class="segmented">
          <button class="seg-btn ${hostAutoStart ? "active" : ""}" data-hauto="1">开启</button>
          <button class="seg-btn ${!hostAutoStart ? "active" : ""}" data-hauto="0">关闭</button>
        </div>
      </div>
      <button class="btn btn-primary btn-hero" id="btn-run-host" ${provisioning ? "disabled" : ""}>
        ${provisioning ? "正在部署..." : "一键配置本机"}
      </button>
      ${setupError ? `<div class="error-text">${esc(setupError)}</div>` : ""}
    </div>
    ${renderProgressCard()}
  `;
}

function renderSetupClient(): string {
  const preview = parsedPreview
    ? `<div class="pill ok"><span class="dot"></span>已识别主机：${esc(parsedPreview.host_name)}</div>`
    : parsedErr
      ? `<div class="error-text">${esc(parsedErr)}</div>`
      : "";

  return `
    ${renderHeader()}
    <div class="row">
      <div class="hero-title" style="margin:0">连接远程电脑</div>
      <button class="btn btn-ghost btn-sm" id="back-welcome" ${provisioning ? "disabled" : ""}>返回</button>
    </div>
    <div class="card">
      <textarea class="textarea" id="client-code-input" placeholder="粘贴主控连接码 (SL1-...)">${esc(clientCodeInput)}</textarea>
      ${preview}
      <div class="row">
        <span>远程语音麦克风</span>
        <div class="segmented">
          <button class="seg-btn ${clientMic ? "active" : ""}" data-cmic="1">开启</button>
          <button class="seg-btn ${!clientMic ? "active" : ""}" data-cmic="0">关闭</button>
        </div>
      </div>
      <div class="row">
        <span>开机自动守护</span>
        <div class="segmented">
          <button class="seg-btn ${clientAutoStart ? "active" : ""}" data-cauto="1">开启</button>
          <button class="seg-btn ${!clientAutoStart ? "active" : ""}" data-cauto="0">关闭</button>
        </div>
      </div>
      <button class="btn btn-primary btn-hero" id="btn-run-client" ${provisioning || !parsedPreview ? "disabled" : ""}>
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
  const badge = carrierBadge(rt, cfg);
  const micPct = Math.min(100, Math.round((rt.mic_rms / 5000) * 100));

  const clashWarn = p.clash_conflict
    ? `
      <div class="banner">
        <span>检测到代理规则可能拦截直连</span>
        <button class="btn btn-primary btn-sm" id="btn-fix-clash">一键避让</button>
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
            <button class="seg-btn ${cfg.host_display_mode === "only_virtual" ? "active" : ""}" id="disp-only">熄屏保护</button>
            <button class="seg-btn ${cfg.host_display_mode === "keep_physical" ? "active" : ""}" id="disp-keep">保持亮屏</button>
          </div>
        </div>
        ${
          cfg.link_code
            ? `<div class="code-box">${esc(cfg.link_code)}</div>
               <div class="row">
                 <button class="btn btn-primary" style="flex:1" id="btn-copy-code">复制连接码</button>
                 <button class="btn btn-ghost" id="btn-new-code">刷新连接码</button>
               </div>`
            : `<button class="btn btn-primary btn-hero" id="btn-new-code">生成专属连接码</button>`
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
            <button class="btn btn-ghost btn-sm" id="btn-open-pin">首次配对</button>
            ${rt.carrier_state === "ipv4_fallback" ? `<button class="btn btn-sm btn-primary" id="btn-force-v6">切回 IPv6</button>` : ""}
          </div>
        </div>
        <button class="btn btn-primary btn-hero" id="btn-launch-desktop">进入远程桌面</button>
      </div>
    `;

  const drawerContent = drawerOpen
    ? `
      <div class="card" style="gap:12px">
        <div class="diag-grid">
          <div class="diag-item">
            <div class="diag-label">主力隧道 (127)</div>
            <div class="diag-val">${rt.rtt_127_ms !== null ? rt.rtt_127_ms + " ms" : "离线"}</div>
          </div>
          <div class="diag-item">
            <div class="diag-label">备用控制线 (126)</div>
            <div class="diag-val">${rt.rtt_126_ms !== null ? rt.rtt_126_ms + " ms" : "离线"}</div>
          </div>
          <div class="diag-item">
            <div class="diag-label">WireGuard 当前节点</div>
            <div class="diag-val">${esc(rt.wg_endpoint || p.wg_endpoint || "-")}</div>
          </div>
          <div class="diag-item">
            <div class="diag-label">本机出口</div>
            <div class="diag-val">${esc(p.public_ipv4 || p.local_ipv4 || "-")} / ${p.has_ipv6 ? "IPv6 就绪" : "无 IPv6"}</div>
          </div>
        </div>
        <div>
          <div class="diag-label" style="font-size:12px">云端信令地址（双无公网可选）</div>
          <input class="input" id="adv-signaling" placeholder="https://your-worker.workers.dev" value="${esc(signalingDraft)}" />
        </div>
        <div>
          <div class="diag-label" style="font-size:12px">EasyTier 公共引导节点（每行一条）</div>
          <textarea class="textarea" id="adv-peers">${esc(peersDraft)}</textarea>
        </div>
        <div class="row">
          <button class="btn btn-sm btn-primary" id="btn-save-adv">保存网络设置</button>
          <button class="btn btn-sm btn-ghost" id="btn-reprobe">重新体检</button>
          <button class="btn btn-sm btn-ghost" id="btn-reset-role">切换身份</button>
        </div>
        <div class="log-box">${rt.recent_logs.length ? rt.recent_logs.slice(-15).map(esc).join("<br/>") : "暂无运行日志"}</div>
      </div>
    `
    : "";

  return `
    ${renderHeader(badge)}
    ${clashWarn}
    ${heroBlock}
    <div class="toggle-grid">
      <button class="toggle-tile ${cfg.clipboard_enabled ? "on" : ""}" id="tog-clip">
        <div class="toggle-title">图文剪贴板</div>
        <div class="toggle-state"><span class="dot" style="background:currentColor"></span>${cfg.clipboard_enabled ? "互通中" : "已暂停"}</div>
      </button>
      <button class="toggle-tile ${cfg.mic_enabled ? "on" : ""}" id="tog-mic">
        <div class="toggle-title">语音麦克风</div>
        <div class="toggle-state">
          <span class="dot" style="background:currentColor"></span>
          ${!cfg.mic_enabled ? "已关闭" : rt.mic_gate_active ? "拾音中" : "待机"}
        </div>
        <div class="rms-bar"><div class="rms-fill" style="width:${cfg.mic_enabled && rt.mic_gate_active ? micPct : 0}%"></div></div>
      </button>
      <button class="toggle-tile ${cfg.auto_start ? "on" : ""}" id="tog-auto">
        <div class="toggle-title">开机自启</div>
        <div class="toggle-state"><span class="dot" style="background:currentColor"></span>${cfg.auto_start ? "已启用" : "未开启"}</div>
      </button>
    </div>
    <button class="drawer-toggle" id="btn-drawer">
      <span>诊断与详情</span>
      <span>${drawerOpen ? "▴" : "▾"}</span>
    </button>
    ${drawerContent}
  `;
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
    view = "welcome";
    render();
  });
  document.getElementById("btn-adopt")?.addEventListener("click", async () => {
    try {
      await invoke("adopt_existing");
      view = "console";
      await refreshState();
      showToast("已接管当前环境");
    } catch (e) {
      showToast(String(e));
    }
  });

  document.querySelectorAll<HTMLElement>("[data-net]").forEach((el) =>
    el.addEventListener("click", () => {
      hostNetMode = el.dataset.net || "all_scenario";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-disp]").forEach((el) =>
    el.addEventListener("click", () => {
      hostDisplayMode = el.dataset.disp || "only_virtual";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-hmic]").forEach((el) =>
    el.addEventListener("click", () => {
      hostMic = el.dataset.hmic === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-hauto]").forEach((el) =>
    el.addEventListener("click", () => {
      hostAutoStart = el.dataset.hauto === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-cmic]").forEach((el) =>
    el.addEventListener("click", () => {
      clientMic = el.dataset.cmic === "1";
      render();
    })
  );
  document.querySelectorAll<HTMLElement>("[data-cauto]").forEach((el) =>
    el.addEventListener("click", () => {
      clientAutoStart = el.dataset.cauto === "1";
      render();
    })
  );

  document.getElementById("btn-run-host")?.addEventListener("click", async () => {
    provisioning = true;
    setupError = "";
    render();
    try {
      await invoke("setup_host", {
        options: {
          network_mode: hostNetMode,
          mic_enabled: hostMic,
          host_display_mode: hostDisplayMode,
          auto_start: hostAutoStart,
          signaling_url: "",
          custom_et_peers: []
        }
      });
      view = "console";
      await refreshState();
      showToast("被控端配置完成");
    } catch (e) {
      setupError = String(e);
    } finally {
      provisioning = false;
      render();
    }
  });

  const codeBox = document.getElementById("client-code-input") as HTMLTextAreaElement | null;
  codeBox?.addEventListener("input", async () => {
    clientCodeInput = codeBox.value;
    if (!clientCodeInput.trim()) {
      parsedPreview = null;
      parsedErr = "";
      render();
      return;
    }
    try {
      parsedPreview = await invoke<LinkCodePayload>("validate_link_code", { code: clientCodeInput });
      parsedErr = "";
    } catch (e) {
      parsedPreview = null;
      parsedErr = String(e);
    }
    render();
    const reFocus = document.getElementById("client-code-input") as HTMLTextAreaElement | null;
    if (reFocus) {
      reFocus.focus();
      reFocus.setSelectionRange(clientCodeInput.length, clientCodeInput.length);
    }
  });

  document.getElementById("btn-run-client")?.addEventListener("click", async () => {
    provisioning = true;
    setupError = "";
    render();
    try {
      await invoke("setup_client", {
        options: {
          link_code: clientCodeInput,
          mic_enabled: clientMic,
          auto_start: clientAutoStart
        }
      });
      view = "console";
      await refreshState();
      showToast("客户端配置完成");
    } catch (e) {
      setupError = String(e);
    } finally {
      provisioning = false;
      render();
    }
  });

  document.getElementById("btn-copy-code")?.addEventListener("click", async () => {
    if (!state?.config.link_code) return;
    await navigator.clipboard.writeText(state.config.link_code);
    showToast("连接码已复制");
  });

  document.getElementById("btn-new-code")?.addEventListener("click", async () => {
    if (!state) return;
    try {
      await invoke("generate_fresh_link_code", {
        options: {
          network_mode: state.config.network_mode,
          mic_enabled: state.config.mic_enabled,
          host_display_mode: state.config.host_display_mode,
          auto_start: state.config.auto_start,
          signaling_url: state.config.signaling_url,
          custom_et_peers: state.config.custom_et_peers
        }
      });
      await refreshState();
      showToast("已生成新连接码");
    } catch (e) {
      showToast(String(e));
    }
  });

  document.getElementById("disp-only")?.addEventListener("click", async () => {
    await invoke("set_host_display_mode", { mode: "only_virtual" });
    await refreshState();
    showToast("已切换为串流时熄屏");
  });

  document.getElementById("disp-keep")?.addEventListener("click", async () => {
    await invoke("set_host_display_mode", { mode: "keep_physical" });
    await refreshState();
    showToast("已切换为保持亮屏");
  });

  document.getElementById("btn-launch-desktop")?.addEventListener("click", async () => {
    try {
      await invoke("launch_desktop", { directStream: false });
    } catch (e) {
      showToast(String(e));
    }
  });

  document.getElementById("btn-open-pin")?.addEventListener("click", async () => {
    await invoke("open_pairing");
  });

  document.getElementById("btn-force-v6")?.addEventListener("click", async () => {
    await invoke("force_upgrade_v6");
    showToast("已发起 IPv6 切换");
  });

  document.getElementById("btn-fix-clash")?.addEventListener("click", async () => {
    try {
      await invoke("patch_clash_bypass");
      await invoke("probe_env");
      await refreshState();
      showToast("代理避让已应用，请在 Clash 重新应用增强配置");
    } catch (e) {
      showToast(String(e));
    }
  });

  document.getElementById("tog-clip")?.addEventListener("click", async () => {
    if (!state) return;
    await invoke("set_toggles", {
      clipboardEnabled: !state.config.clipboard_enabled,
      micEnabled: state.config.mic_enabled
    });
    await refreshState();
  });

  document.getElementById("tog-mic")?.addEventListener("click", async () => {
    if (!state) return;
    await invoke("set_toggles", {
      clipboardEnabled: state.config.clipboard_enabled,
      micEnabled: !state.config.mic_enabled
    });
    await refreshState();
  });

  document.getElementById("tog-auto")?.addEventListener("click", async () => {
    if (!state) return;
    await invoke("toggle_auto_start", { enabled: !state.config.auto_start });
    await refreshState();
  });

  document.getElementById("btn-drawer")?.addEventListener("click", () => {
    drawerOpen = !drawerOpen;
    render();
  });

  document.getElementById("btn-save-adv")?.addEventListener("click", async () => {
    const sEl = document.getElementById("adv-signaling") as HTMLInputElement | null;
    const pEl = document.getElementById("adv-peers") as HTMLTextAreaElement | null;
    signalingDraft = sEl?.value || "";
    peersDraft = pEl?.value || "";
    const list = peersDraft
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter(Boolean);
    await invoke("save_advanced_settings", { signalingUrl: signalingDraft, customEtPeers: list });
    await refreshState();
    showToast("已保存网络设置");
  });

  document.getElementById("btn-reprobe")?.addEventListener("click", async () => {
    await invoke("probe_env");
    await refreshState();
    showToast("体检完成");
  });

  document.getElementById("btn-reset-role")?.addEventListener("click", async () => {
    await invoke("reset_config");
    view = "welcome";
    await refreshState();
  });
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;
  let body = "";
  if (view === "welcome") body = renderWelcome();
  else if (view === "setup_host") body = renderSetupHost();
  else if (view === "setup_client") body = renderSetupClient();
  else body = renderConsole();

  const toastHtml = toastMsg ? `<div class="toast">${esc(toastMsg)}</div>` : "";
  root.innerHTML = body + toastHtml;
  bindEvents();
}

async function boot() {
  await listen<ProvisionProgress>("provision-progress", (ev) => {
    progress = ev.payload;
    render();
  });
  await listen<EnvProbeReport>("env-probed", () => {
    void refreshState();
  });
  await refreshState();
  window.setInterval(() => {
    if (view === "console") {
      void refreshState();
    }
  }, 2000);
}

void boot();
