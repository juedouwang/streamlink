# StreamLink

[![Build & Windows E2E](https://github.com/juedouwang/streamlink/actions/workflows/release.yml/badge.svg)](https://github.com/juedouwang/streamlink/actions/workflows/release.yml)

> 把 **Apollo + Moonlight + WireGuard (IPv6/IPv4) + EasyTier (跨网控制线/公共中继) + 原生剪贴板/虚拟麦** 打包成一个零 Python 依赖的独立 Windows 桌面软件。
>
> **直接下载安装即用**：前往 [GitHub Releases 最新版](https://github.com/juedouwang/streamlink/releases/latest) 下载 `StreamLink.exe`（绿色单文件，无需 Python 环境）。

## 使用方法（两步开箱即用）

1. **被控电脑（主机）**：打开 `StreamLink.exe` → 点击 **「作为被控电脑」**（界面会实时提示当前 IPv6 / IPv4 / 双侧 NAT 探测状态，可按需展开「高级网络设置」填入自定义 EasyTier 节点或云端信令地址）→ 点击 **「一键配置本机」** → 复制生成的 `SL1-...` 连接码。
2. **主控电脑（随身本）**：打开同一个 `StreamLink.exe` → 点击 **「连接远程电脑」** → 粘贴连接码 → **「一键配置并连接」** → 点击 **「进入远程桌面」**。首次使用时，在 Moonlight 添加提示的地址，再到 Apollo 输入配对码。只想浏览主机列表时选「打开 Moonlight」。

## v1.1.6 线路保护

- **升级**。两端都换成新版，在「诊断与详情」查看后台助手。需要升级时点「修复后台服务」并授权，确认显示 v1.1.6 兼容。修复保留 WireGuard 密钥、EasyTier 凭据、连接码和配对，无需重新配置。
- **开始串流**。Moonlight 可能记住上次的地址。使用「进入远程桌面」前请先退出空闲的 Moonlight。StreamLink 会检查主控端到 Apollo 的可达性并校准启动地址。普通「打开 Moonlight」只打开界面。
- **全场景**。主力 WireGuard（`10.126.127.1`）健康时，主机助手通过 Windows Filtering Platform（WFP）限制来自对端的新 Apollo 126 连接。确认主力失效后可用 EasyTier（`10.126.126.1`）备用。「本次允许备用线路」临时放行 10 分钟，可提前取消。纯直连模式禁用备用串流。
- **串流不中途换线**。126 串流期间恢复 127 时，保持当前会话，下次启动再优先选择 127。自动准入限制针对新连接，控制通道、剪贴板和麦克风仍可走 126。
- **看实际画面路径**。标题按 Apollo 会话和视频流量显示。待串流只表示线路可用，路径待确认表示证据不足。诊断中的 ms 是隧道探测往返时间，bps 是视频比特率。线路保护未就绪、降级或未验证时，请检查两端助手版本，再点「重新检测并校准」。

## 特性亮点

- **双线路连接**。WireGuard 支持 IPv6 和 IPv4，EasyTier 提供跨网控制线。
- **零侵入后台引擎**：纯 Rust 内置协议级兼容 StreamSync v3.2（双向无损图文剪贴板、16kHz VAD 虚拟麦克风自动跟随当前可达通道、Apollo 串流状态隐私门控、重启前先改配置防 IPv4 回弹）。
- **自愈与代理避让**：自动检测 Clash Verge 规则并一键写入 Fake-IP 与公共节点域名直连避让规则，保证串流 0 VPN 流量消耗。

## 公共引导节点与零成本云端信令

- **内置 EasyTier 社区公共节点**：默认使用已验证可用的社区中继节点（`tcp://easytier.weiai.org.cn:11010`、`tcp://225284.xyz:11010`、`tcp://sh.akkio.cc:33355`、`tcp://hk.akkio.cc:33355`），并自动迁移历史配置中已停服的 `public.easytier.*` 节点；也可以在控制台「诊断与详情」或主机初始化「高级网络设置」中替换为自建节点。
- **可选 0 成本 Cloudflare Worker 信令**（[`signaling-worker/worker.js`](signaling-worker/worker.js)）：
  1. 在 Cloudflare Dashboard 创建 Worker 并粘贴 `signaling-worker/worker.js`（可选绑定名为 `SL_ROOMS` 的 KV 命名空间，记录 TTL 为 180 秒）。
  2. 所有写请求均使用房间 ID 派生密钥的 **HMAC-SHA256**（`X-SL-Sig`）恒定时间校验，仅交换脱敏后的端点地址与端口。
  3. 将 Worker URL 填入 StreamLink「高级网络设置」或「诊断与详情 → 云端信令」即可随 `SL1-...` 连接码自动下发给主控端。

## 自动化云端 E2E 连通性测试

本项目通过 [`.github/workflows/release.yml`](.github/workflows/release.yml) 在每次 `push`（`main` / `v*`）、`pull_request` 及手动触发时于 `windows-latest` 执行端到端验证（仅 `v*` 标签或显式勾选 `publish_release` 时发布 GitHub Release）：

1. **版本与构建**。核对 npm、锁文件、Cargo、Tauri 版本后执行 `npm ci && npm run build`、`node tests/e2e_signaling_server.mjs --self-test`、`cargo test`（含本地 TCP/UDP Sync 回环与 HMAC 信令测试）。
2. **Release 二进制实测**（[`tests/e2e_windows_connectivity.ps1`](tests/e2e_windows_connectivity.ps1)）：
   - `StreamLink.exe --self-test`：核心编解码、VAD/SM16、回环 Sync 协议、配置渲染与环境探测自检。
   - `StreamLink.exe --test-signaling`：启动 [`tests/e2e_signaling_server.mjs`](tests/e2e_signaling_server.mjs) 本地桥接 `signaling-worker/worker.js`，验证真实 Rust `reqwest` + HMAC-SHA256 与 Worker Web Crypto 的 Host/Client 双向同步。
   - `StreamLink.exe --render-e2e-configs` + **EasyTier 双节点真隧道测试**：使用 StreamLink 生成的配置拉起双 `easytier-core.exe`（`10.126.126.1` ↔ `10.126.126.2`），验证 `easytier-cli peer` 双向发现、Wintun 网卡绑定、双向 ICMP `ping` 及真实 TCP Echo 通信。
   - **WireGuard MSI 真服务测试**：静默安装官方 WireGuard MSI，加载 StreamLink 生成的 `wg_v6.conf` 隧道服务，校验 `wg.exe show wg_v6` 的公钥、对端公钥与监听端口后干净卸载。

## 本地编译与自测

需要 Windows 10/11、Node.js 22+、Rust（`x86_64-pc-windows-msvc`）与 VS Build Tools：

```powershell
npm ci
npm run build
node tests/e2e_signaling_server.mjs --self-test

cd src-tauri
cargo test
cargo build --release --features custom-protocol
cd ..

# 本机只运行自检
Copy-Item "src-tauri\target\release\streamlink.exe" "StreamLink.exe" -Force
.\StreamLink.exe --self-test
```

**危险操作**。完整的 `tests/e2e_windows_connectivity.ps1` 只供一次性 Windows CI 管理员环境运行。它安装、卸载服务并删除配置目录。CI 还会验证助手版本、126 准入回读、视频监测接口和两条 ICMP 规则，退出时清理测试资源。

## 双机实测（发布前）

在两台测试机保留现有配对，升级助手，确认控制连接走 126。主机安装带 Npcap 的 TShark，用 `tshark -D` 查两张虚拟网卡编号。保持两张网卡及服务运行，提前验证两张网卡均可抓到各自的视频流。主机在 PowerShell 运行以下命令，按提示操作主控端。编号 3、4 仅为示例，非默认视频源端口用 `-VideoPort` 指定。

```powershell
$adapters = @{ WgAdapter = 3; EtAdapter = 4 }
.\tests\e2e_apollo_path.ps1 @adapters -Scenario Cold127 -Launcher Console
```

1. 在测试配置中复现 Moonlight 缓存 126（含非空 hostsbackup）。使用 Cold127，分别通过 Console、Tray 冷启动各 10 次。每次保持画面运动 60 秒，确认仅 127 有视频、标题正确、剪贴板与麦克风正常。
2. 空闲时在受控环境暂时阻断主控端的 127 可达性，保持网卡在线。等回落后用 Fallback126 启动并保持会话。接着用 Recovery126，按提示恢复 127，保证反向 ICMP 可用。观察至少 120 秒，确认画面持续走 126、无断连或服务重启。主动退出后用 Next127 启动，确认回到 127。
3. 纯直连下阻断 127，用 DirectDenied 尝试连接，人工确认启动被拒。重复检查关麦、短暂报告丢失、控制重连及助手重启、退出和重启系统后的表现。

每次生成独立 JSON，含时间、助手版本、准入和会话采样、两路 UDP 视频负载字节数与失败项。脚本只读，按约一秒采样，超过三秒无视频判失败。人工核对启动动作、缓存、UI、Apollo 断连日志和短暂中断。单机 CI 或无流量本身无法证明双机验收通过。只归档脱敏摘要，不上传抓包、密钥或配置。
