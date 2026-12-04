<div align="center">

<img src="docs/assets/logo.svg" width="108" height="108" alt="ShadowICBM Logo" />

# ShadowICBM

**基于 Rust 高性能异步核心与 Material 3 Expressive 打造的现代 Android 原生代理客户端**

[![Platform](https://img.shields.io/badge/Android-12%2B%20(API%2031--35)-3DDC84?style=flat-square&logo=android&logoColor=white)](#build)
[![Core](https://img.shields.io/badge/Core-Rust%20%C2%B7%20shoes%200.3.8-CE422B?style=flat-square&logo=rust&logoColor=white)](#architecture)
[![UI](https://img.shields.io/badge/Design-Material%203%20Expressive-6750A4?style=flat-square&logo=materialdesign&logoColor=white)](#why-shadowicbm)
[![Protocols](https://img.shields.io/badge/Protocols-25%20Built--in-00838F?style=flat-square)](#protocols)
[![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%7C%20armeabi--v7a%20%7C%20x86__64-0097A7?style=flat-square)](#build)

**简体中文** · [English](README_EN.md)

</div>

---

**ShadowICBM** 是一款专为现代 Android 设备设计的轻量级、高可靠系统级 VPN 代理与分流工具。底层采用 **Rust (`shoes`)** 异步网络核心与扩展协议栈，前端采用纯原生 Android 视图与 **Material 3 Expressive（Material You 动态取色）** 构建，在单安装包内原生集成 **25 种代理与隧道协议**，兼顾低内存占用、瞬时断连响应与清晰直观的可观测体验。

---

<a id="why-shadowicbm"></a>
## ✨ 为什么选择 ShadowICBM？

相比常见的 Android 代理管理软件（传统 Go 内核客户端、依赖外部插件的老旧工具或 Flutter / WebView 跨平台套壳客户端），ShadowICBM 在性能、协议完整度、状态透明度与交互体验上具有显著优势：

| 对比维度 | 🚀 **ShadowICBM** | 传统 Go 内核客户端 | 跨平台套壳客户端 (Flutter / WebView) |
| :--- | :--- | :--- | :--- |
| **底层内核与内存开销** | **Rust (`shoes`) 原生异步核心**，无 GC 停顿，常驻内存低，单架构包体仅 **~17 MB** | `gomobile` 桥接庞大运行时，后台常驻内存高（常见 60–150 MB）与周期性 GC 抖动 | 叠加图形引擎或浏览器内核与代理核心双重内存开销 |
| **断连与切换速度** | **探针实例隔离架构**，即使出口探测仍在进行中，关闭开关也能**毫秒级释放 TUN** | 探测请求阻塞在主实例内时，断开或切节点易出现界面卡死与假死等待 | 状态同步链路长，前后台唤醒与状态栏磁贴切换易不同步 |
| **协议覆盖与插件依赖** | **单 APK 原生内置 25 种协议**（含 ShadowTLS v3、Juicity、MASQUE、SSH、Sudoku 等） | 常需额外寻找安装 `v2ray-plugin`、`naive`、`ssr` 等独立插件 APK，或缺失新型/小众协议 | 受限于封装层更新节奏，协议表单与底层参数往往残缺 |
| **连接状态真实性** | **自动真实出口校验 + 故障归因**，区分「已连通」与「出口异常」并指出具体原因 | 仅在本地 TUN 建立瞬间显示“已连接”，出现节点失效时用户难以排查“假连接” | 多数仅展示抽象错误码或原始内核日志堆栈，普通用户难以定位 |
| **多生态订阅直解** | **设备端本地直解**分享链接、Base64、Clash YAML 与 `.conf` 配置，**零第三方订阅转换** | 往往锁定单一配置生态，跨格式需借助第三方在线转换服务（存在泄露节点凭据风险） | 依赖特定面板接口或固定订阅格式，通用性受限 |
| **原生交互与大屏适配** | **纯原生视图 + M3 Expressive 动效**、系统动态配色、连接成功触感反馈及**三档大屏自适应** | 界面陈旧、列表层级割裂，平板与折叠屏下常被简单拉伸放大 | 滚动物理曲线、返回手势与系统级配色与原生 Android 存在割裂感 |

### 核心亮点详解

- ⚡ **告别“假连接”与黑盒排障**：隧道建立后自动通过独立短期实例访问 `generate_204` 校验真实出口并展示实时延迟。探测失败时直接给出可读诊断（DNS 解析失败、节点端口拒绝/超时、TLS/SNI 证书校验失败、传输层握手不匹配、或端口可达但上游出口不通），支持在首页卡片一键重测。
- 🔒 **零云端转换、零遥测的隐私设计**：所有订阅拉取、配置编译与规则匹配均在本地离线完成；订阅重定向内置 HTTPS 降级拦截，异常提示自动脱敏隐藏订阅 URL 凭据；无任何统计、广告或崩溃上报 SDK。
- 📱 **从手机到桌面模式的全尺寸自适应**：
  - `< 600 dp`（竖屏手机）：单手友好的底部导航栏与紧凑连接英雄卡片；
  - `600–839 dp`（小折叠屏 / 竖屏平板）：自动切换为侧边导航栏（Navigation Rail）；
  - `≥ 840 dp`（横屏平板 / 折叠屏展开 / Android 桌面窗口模式）：双栏主从并排布局，调整窗口尺寸时完整保留当前页面滚动位置与正在进行的并发测速任务。

---

<a id="protocols"></a>
## 🌐 协议与传输矩阵

单安装包开箱即用支持 **25 种出站协议**，无需安装任何外部插件：

| 协议分类 | 支持协议 | 传输层 / 特性支持 |
| :--- | :--- | :--- |
| **主流 AEAD 与 XTLS** | `VLESS` · `VMess` · `Trojan` / `Trojan-Go` · `Shadowsocks` · `AnyTLS` | TCP / WebSocket / gRPC (`gun` & `multi`) / HTTPUpgrade / XHTTP；支持 `REALITY`、`XTLS Vision`、VLESS 原生后量子加密（`mlkem768x25519plus`）、SS 2022、内置 `v2ray-plugin` 与 `ShadowTLS v3`、Trojan-Go 二次 SS 加密与 `H2MUX` 多路复用、AnyTLS 填充抗探测 |
| **下一代 QUIC 与 HTTP/3** | `Hysteria 2` · `Hysteria v1` · `TUIC v5` · `Juicity` · `MASQUE` · `HTTP/3` · `NaiveProxy` | QUIC 低延迟传输；Hysteria 2 Salamander 混淆与动态端口跳跃（Port Hopping）；Juicity 证书链 SHA-256 指纹固定；RFC 9484 CONNECT-IP（原生兼容 Cloudflare WARP）；NaiveProxy HTTP/2 与 QUIC 流量填充 |
| **混淆、隐匿与专用协议** | `TrustTunnel` · `Sudoku` · `Snell v3` · `ShadowsocksR` · `Brook` · `GOST Relay` | AdGuard TrustTunnel（HTTP/2 & HTTP/3）；Sudoku AEAD 编码表混淆、KIP 握手与 HTTP 伪装；Snell v1–v3；SSR 流加密与协议/混淆兼容；Brook 官方链接（TCP / WS / WSS）；GOST Relay v1 |
| **标准代理与网络隧道** | `WireGuard` · `SSH` · `SOCKS5` · `SOCKS5-TLS` · `HTTP` · `HTTPS` · `HTTP/2` | 用户态 WireGuard UDP 隧道（支持 WARP / Reserved 字段 / 双栈 CIDR）；SSH `direct-tcpip` 端口转发（支持密码、PEM / OpenSSH 私钥及口令、服务端公钥校验）；全系列标准 HTTP/SOCKS 明文与 TLS 代理 |

---

<a id="architecture"></a>
## 🏗️ 架构设计

```mermaid
flowchart LR
    Apps["Android 应用流量<br/>(IPv4 / IPv6 双栈)"] --> TUN["系统 VpnService TUN<br/>(自动绕过客户端自身 UID)"]
    TUN --> JNI["ShoesNative JNI 桥接"]

    subgraph RustCore["Rust 核心引擎 (shoes + 扩展模块)"]
        Sniff["协议嗅探<br/>HTTP / TLS / QUIC"]
        Router["顺序分流引擎<br/>DOMAIN / CIDR / GEOIP"]
        Outbounds["25 种出站协议链"]
        Probe["隔离探测实例<br/>瞬时断连不阻塞"]
        Sniff --> Router --> Outbounds
    end

    JNI --> Sniff
    JNI -. "HTTPS 204 校验" .-> Probe
    Outbounds --> Remote["远端代理节点 / 直连网络"]
```

- **底层回环免疫**：通过 `VpnService.Builder.addDisallowedApplication` 与 `protect(fd)` 双重保障客户端自身的出站套接字直走物理底层网络，并自动提取底层非 VPN 网络的本地 DNS 解析节点域名。
- **探针生命周期解耦**：真实连通性测速（HTTPS）与隧道出口检测均在独立的轻量级临时 `shoes` 实例中执行，用户点击断开时可立即销毁主 TUN 句柄，彻底杜绝网络恶劣环境下断连卡死的问题。

---

## 🛠️ 功能全览

- **📥 多源订阅与批量导入**
  - 支持单行/多行分享链接、Base64 编码订阅、Clash YAML（自动提取 `proxies`、`proxy-groups` 与 `rules`）以及主流 `.conf` 配置文件（支持 `[Proxy]`、`[WireGuard]`、`[Host]`、`[Rule]`，兼容 Shadowrocket `.conf` 规则与节点语法）。
  - 支持相机扫描节点/配置二维码、生成节点分享二维码（可保存至系统相册）、文本文件批量导入与完整凭据导出。
  - **无损订阅更新**：刷新成功后仅清理该订阅已下线的节点，单独添加的本地节点或其他订阅共享的节点完好保留；网络异常导致更新失败时自动保留上一次可用节点。
  - 可选同名节点自动编号或相同连接参数覆盖旧名称。

- **🧭 分流路由与规则测试**
  - 全局路由一键切换：**配置分流**、**全局代理**、**全局直连**。
  - 配置模式默认开启 `HTTP`、`TLS` 与 `QUIC` 流量域名嗅探，按文件顺序匹配 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`（内置离线 `geoip-cn.srs` 及局域网地址段绕过）与 `FINAL` / `MATCH`，支持 `PROXY`、`DIRECT`、`REJECT` 策略。
  - **交互式规则测试器**：在配置页直接输入任意域名或 IP，即可实时预览命中的具体规则类型、匹配值与最终策略；导入配置遇到语法错误时精确提示行号。

- **⚡ 并发测速与系统级操控**
  - 支持 **TCP 握手测速** 与 **HTTPS 真连接端到端测速**（经由 Rust 核心实际代理请求 204），支持分组内按延迟一键升序重排与折叠管理。
  - 提供 **Android 快捷设置磁贴（Quick Settings Tile）**，无需打开主界面即可在下拉通知栏一键开关 VPN 并查看当前节点或异常状态。
  - 自定义隧道 DNS（默认 `1.1.1.1, 2606:4700:4700::1111`）、自定义 MTU、深浅色与中英文独立语言切换、连接成功双脉冲震动反馈，以及上限 500 条、支持按 1 / 7 / 30 天自动清理的代理与 DNS 日志。

---

<a id="build"></a>
## 📦 构建与测试

### 环境要求

- **操作系统**：Linux / macOS（`x86_64` Android SDK Build Tools）
- **工具链**：JDK 17+、Android SDK Platform 35、Build Tools `35.0.1`
- **最低运行系统**：Android 12（API 31）
- **可选（重编 Rust 核心时）**：Rust Stable 工具链 + Android NDK `r28c`

### 常用构建命令

```bash
# 1. 运行本地单元测试并构建 Debug APK
./gradlew :app:testDebugUnitTest :app:assembleDebug

# 2. 构建分架构精简 Release APK（生成 arm64-v8a、armeabi-v7a 与 x86_64 三个独立包）
./gradlew :app:testDebugUnitTest :app:assembleRelease

# 3. 构建全兼容 Universal Release APK（单包同时包含 arm64-v8a 与 armeabi-v7a）
./gradlew :app:testDebugUnitTest :app:assembleRelease -PsplitAbi=false

# 4. 通过 ADB 安装并启动
adb -s <SERIAL> install -r app/build/outputs/apk/debug/app-debug.apk
adb -s <SERIAL> shell am start -W -n dev.shadowicbm/.MainActivity
```

> [!TIP]
> 若修改了 `core/shoes-android/` 下的 Rust 扩展协议或 JNI 桥接代码，可先运行 `scripts/build-shoes --debug` 或 `scripts/build-shoes --release` 重新交叉编译并缓存 `libshoes.so`。

### 自动化验证套件

项目内置完整的本地单元测试（`app/src/test/`）与真机端到端回环测试（`app/src/androidTest/`）：

- **单元测试**：覆盖 25 种协议分享链接与表单双向序列化、Clash YAML / `.conf` 订阅与分流规则解析、连接视觉状态映射、快捷设置磁贴状态机及双语本地化资源完整性校验。
- **真机数据通路测试**：在设备本地动态拉起临时代理服务端与 HTTP/TLS 源站，端到端验证各协议真实数据转发、订阅下载及系统 VPN 隧道异常诊断。

```bash
# 运行真机端到端测试
ANDROID_SERIAL=<SERIAL> ./gradlew :app:connectedDebugAndroidTest
```

---

## 📂 目录结构

```text
ShadowIcbm/
├── app/
│   ├── src/main/java/dev/shadowicbm/   # 原生 Material 3 Expressive 界面、订阅解析、规则编译与 VpnService
│   ├── src/main/java/com/shoesproxy/   # Rust 核心 JNI 接口声明
│   ├── src/main/res/                   # 自适应布局（w600dp / w840dp）、矢量协议图标与中英双语资源
│   ├── src/test/                       # JUnit 本地单元测试套件
│   └── src/androidTest/                # 真机端到端转发与 UI 自动化测试
├── core/
│   └── shoes-android/                  # Rust shoes 核心扩展协议实现、补丁与 Android JNI 绑定
├── docs/assets/                        # 文档矢量图标资源
└── scripts/                            # 核心交叉编译、远程构建与设备验证脚本
```
