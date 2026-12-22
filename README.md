# StreamLink

> 把 **Apollo + Moonlight + WireGuard (IPv6) + EasyTier (IPv4/公共引导) + 原生剪贴板/虚拟麦** 打包成一个零 Python 依赖的独立 Windows 桌面软件。
>
> **直接下载安装即用**：前往 [GitHub Releases 最新版](https://github.com/juedouwang/streamlink/releases/latest) 下载 `StreamLink.exe`（约 7 MB，绿色单文件，无需 Python 环境）。

## 使用方法（两步开箱即用）

1. **被控电脑（主机）**：打开 `StreamLink.exe` → 点击 **「作为被控电脑」** → **「一键配置本机」** → 复制生成的 `SL1-...` 连接码。
2. **主控电脑（随身本）**：打开同一个 `StreamLink.exe` → 点击 **「连接远程电脑」** → 粘贴连接码 → **「一键配置并连接」** → 点击 **「进入远程桌面」**。

## 特性亮点

- **全场景自适应连接**：有公网 IPv6 时自动抢占同城 4–5 ms 低延迟直连；无 IPv6 或酒店拦截 UDP 51820 时自动走 IPv4 兜底；双侧均无公网时支持通过 EasyTier 公共引导节点打洞或选配 0 成本 Cloudflare Worker 信令（见 `signaling-worker/worker.js`）。
- **零侵入后台引擎**：纯 Rust 内置协议级兼容 StreamSync v3.2（双向无损图文剪贴板、16kHz VAD 虚拟麦克风、Apollo 状态自动隐私门控、重启先改配置防 IPv4 回弹）。
- **自愈与代理避让**：自动检测 Clash Verge 规则并支持一键避让 Fake-IP/虚拟网卡，保证串流 0 VPN 流量消耗。

## 本地编译（Release 独立 `.exe`）

需要 Windows 10/11、Node.js、Rust (`x86_64-pc-windows-msvc`) 与 VS Build Tools：

```powershell
npm install
npm run build
# 通过 VS 2022 Developer Prompt 运行：
cd src-tauri
cargo build --release
```
