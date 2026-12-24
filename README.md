# StreamLink

[![Build & Windows E2E](https://github.com/juedouwang/streamlink/actions/workflows/release.yml/badge.svg)](https://github.com/juedouwang/streamlink/actions/workflows/release.yml)

> 把 **Apollo + Moonlight + WireGuard (IPv6/IPv4) + EasyTier (跨网控制线/公共中继) + 原生剪贴板/虚拟麦** 打包成一个零 Python 依赖的独立 Windows 桌面软件。
>
> **直接下载安装即用**：前往 [GitHub Releases 最新版](https://github.com/juedouwang/streamlink/releases/latest) 下载 `StreamLink.exe`（绿色单文件，无需 Python 环境）。

## 使用方法（两步开箱即用）

1. **被控电脑（主机）**：打开 `StreamLink.exe` → 点击 **「作为被控电脑」**（界面会实时提示当前 IPv6 / IPv4 / 双侧 NAT 探测状态，可按需展开「高级网络设置」填入自定义 EasyTier 节点或云端信令地址）→ 点击 **「一键配置本机」** → 复制生成的 `SL1-...` 连接码。
2. **主控电脑（随身本）**：打开同一个 `StreamLink.exe` → 点击 **「连接远程电脑」** → 粘贴连接码 → **「一键配置并连接」** → 点击 **「进入远程桌面」**（自动优先走低延迟 WireGuard `10.126.127.1`，无直连时自动回落至 EasyTier `10.126.126.1`）。

## 特性亮点

- **全场景自适应连接**：有公网 IPv6 时自动抢占低延迟直连；无 IPv6 或受限网络下自动回落 IPv4 与 EasyTier 虚拟网（`10.126.126.0/24`）；支持实时链路探测与一键刷新连接码（自动原子重载 WireGuard / EasyTier 服务）。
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

1. **前端与 Rust 测试**：`npm ci && npm run build`、`node tests/e2e_signaling_server.mjs --self-test`、`cargo test`（含本地 TCP/UDP Sync 回环与 HMAC 信令测试）。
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

# 管理员权限下运行完整 Windows E2E 连通性套件
Copy-Item "src-tauri\target\release\streamlink.exe" "StreamLink.exe" -Force
.\tests\e2e_windows_connectivity.ps1 -ExePath .\StreamLink.exe
```
