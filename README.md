<div align="center">

<img src="docs/assets/logo.svg" width="108" height="108" alt="ShadowICBM Logo" />

# ShadowICBM

**A modern, native Android proxy & tunnel client powered by an async Rust core and Material 3 Expressive**

[![Platform](https://img.shields.io/badge/Android-12%2B%20(API%2031--35)-3DDC84?style=flat-square&logo=android&logoColor=white)](#build)
[![Core](https://img.shields.io/badge/Core-Rust%20%C2%B7%20shoes%200.3.8-CE422B?style=flat-square&logo=rust&logoColor=white)](#architecture)
[![UI](https://img.shields.io/badge/Design-Material%203%20Expressive-6750A4?style=flat-square&logo=materialdesign&logoColor=white)](#why-shadowicbm)
[![Protocols](https://img.shields.io/badge/Protocols-25%20Built--in-00838F?style=flat-square)](#protocols)
[![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%7C%20armeabi--v7a%20%7C%20x86__64-0097A7?style=flat-square)](#build)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](#license)

**English** · [简体中文](README_ZH.md)

</div>

---

**ShadowICBM** is a lightweight, high-reliability system-wide VPN proxy and rule-routing client built for modern Android devices. Powered by an async **Rust (`shoes`)** networking engine underneath and pure native **Material 3 Expressive (Material You dynamic color)** views on top, it ships **25 proxy and tunnel protocols** inside a single self-contained APK—delivering low memory overhead, instant disconnect responsiveness, and transparent connection diagnostics.

---

<a id="why-shadowicbm"></a>
## ✨ Why ShadowICBM?

Compared with conventional Android proxy managers—whether heavyweight Go-runtime clients, legacy apps requiring separate plugin APKs, or cross-platform Flutter / WebView wrappers—ShadowICBM offers clear engineering and UX advantages:

| Dimension | 🚀 **ShadowICBM** | Traditional Go-Core Clients | Cross-Platform Wrappers (Flutter / WebView) |
| :--- | :--- | :--- | :--- |
| **Core Runtime & RAM** | **Async Rust (`shoes`) core** via thin JNI; zero GC pauses, low idle RAM, **~17 MB** single-ABI APK | Heavy `gomobile` runtime with periodic GC spikes and 60–150 MB background memory footprint | Stacks an entire rendering/browser engine on top of the proxy daemon |
| **Disconnect & Switch Speed** | **Isolated short-lived probe instances** allow **instant TUN teardown** even mid-probe | In-flight probes sharing the main runtime often freeze the UI when disconnecting on poor networks | Multi-layer IPC state sync frequently lags behind Quick Settings or background transitions |
| **Protocol Coverage** | **25 protocols built into a single APK** (ShadowTLS v3, Juicity, MASQUE, SSH, Sudoku, etc.) | Often requires hunting down external plugin APKs (`v2ray-plugin`, `naive`, `ssr`) or drops newer protocols | UI forms and parameter editors frequently lag behind core protocol capabilities |
| **True Connectivity Verification** | **Automated HTTPS 204 exit check + plain-language root-cause diagnostics** | Marks VPN "Connected" the instant local TUN opens, leaving users guessing during "fake-connected" blackholes | Exposes raw stack traces or cryptic error codes instead of actionable guidance |
| **Multi-Format Subscriptions** | **On-device native parser** for share URIs, Base64 feeds, Clash YAML, and `.conf` rules—**zero cloud converters** | Locked into a single config format, pushing users toward third-party web converters that risk leaking credentials | Often coupled to proprietary panel APIs or rigid subscription schemas |
| **Native UI & Large-Screen UX** | **Pure native Views + M3 Expressive motion**, dynamic theming, tactile haptics, and **3-tier adaptive layout** | Dated list-heavy screens that simply stretch across foldables and tablets | Non-native scroll physics, back-navigation quirks, and missing system dynamic color |

### Standout Highlights

- ⚡ **No More "Fake Connected" Guesswork**: Right after establishing the system TUN interface, ShadowICBM verifies real outbound reachability via an isolated `generate_204` probe and displays live exit latency. When an exit check fails, it pinpoints *why*—DNS failure, refused/timed-out server port, TLS/SNI certificate mismatch, handshake failure, or reachable port with broken upstream routing—with one-tap re-verification directly on the hero card.
- 🔒 **Zero Cloud Converters, Zero Telemetry**: Subscription parsing, Clash YAML / `.conf` rule compilation, and GeoIP matching all execute locally on-device. Subscription redirects enforce HTTPS downgrade protection, error dialogs scrub sensitive URL credentials, and the app contains zero analytics, ad, or crash-reporting SDKs.
- 📱 **True Adaptive Layout Across Phones, Foldables & Desktop Mode**:
  - `< 600 dp` (Phones): One-handed bottom navigation bar with an animated status hero card.
  - `600–839 dp` (Foldables / Portrait Tablets): Seamless transition to a side `NavigationRail`.
  - `≥ 840 dp` (Landscape Tablets / Desktop Windowing): Two-pane master-detail workspace that preserves scroll position and active latency tests across live window resizing.

---

<a id="protocols"></a>
## 🌐 Protocol & Transport Matrix

All **25 outbound protocols** are natively built into a single APK with zero external plugins required:

| # | Protocol | URI Schemes & Configs | Transports | Key Features & Security |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **VLESS** | `vless://` · Clash · `.conf` | TCP · WS · gRPC · HTTPUpgrade · XHTTP | `TLS` · `REALITY` · `XTLS Vision` · Native PQ Encryption (`mlkem768x25519plus`) |
| 2 | **VMess** | `vmess://` · Clash · `.conf` | TCP · WS · gRPC · HTTPUpgrade · XHTTP | AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305`) · `TLS` |
| 3 | **Trojan / Trojan-Go** | `trojan://` · `trojan-go://` · Clash · `.conf` | TCP · WS · gRPC · HTTPUpgrade · XHTTP | `TLS` · Trojan-Go inner SS AEAD · `H2MUX` multiplexing & padding |
| 4 | **Shadowsocks** | `ss://` · Clash · `.conf` | TCP · WS (`v2ray-plugin`) | AEAD & `2022-blake3-*` ciphers · `TLS` · Built-in `ShadowTLS v3` |
| 5 | **ShadowsocksR** | `ssr://` · Clash · `.conf` | TCP | Stream ciphers · SSR protocol & obfs (`http_simple` / `tls1.2_ticket_auth`) |
| 6 | **AnyTLS** | `anytls://` · Clash · `.conf` | TCP | `TLS` traffic padding anti-probing · ALPN / SNI |
| 7 | **Hysteria 2** | `hysteria2://` · `hy2://` · Clash · `.conf` | QUIC | Salamander obfs · Dynamic port hopping · Bandwidth control |
| 8 | **Hysteria v1** | `hysteria://` · `hy://` · Clash · `.conf` | QUIC | Legacy Hysteria v1 QUIC tunnel · Up/Down Mbps shaping |
| 9 | **TUIC v5** | `tuic://` · Clash · `.conf` | QUIC | `native` / `quic` UDP relay mode · Heartbeat · ALPN / SNI |
| 10 | **Juicity** | `juicity://` · Clash · `.conf` | QUIC | UUID + password auth · TLS exporter · SHA-256 cert pinning |
| 11 | **MASQUE** | `masque://` · Clash · `.conf` | HTTP/3 (QUIC) | RFC 9484 `CONNECT-IP` · Bearer token & mTLS · Cloudflare WARP ready |
| 12 | **NaiveProxy** | `naive://` · `naive+https://` · Clash · `.conf` | HTTP/2 | HTTP/2 + `TLS` with traffic padding anti-censorship |
| 13 | **HTTP/3** | `http3://` · `naive+quic://` · Clash · `.conf` | HTTP/3 (QUIC) | HTTP/3 `CONNECT` over QUIC · NaiveProxy QUIC padding |
| 14 | **TrustTunnel** | `trusttunnel://` · `tt://` · Clash · `.conf` | HTTP/2 · HTTP/3 | AdGuard TrustTunnel over `H2` (TLS) & `H3` (QUIC) |
| 15 | **Sudoku** | `sudoku://` · Clash · `.conf` | TCP · HTTP Mask | AEAD obfuscation · KIP handshake · Pure/packed downlink · Custom tables |
| 16 | **Snell** | `snell://` · Clash · `.conf` | TCP | Snell v1–v3 lightweight AEAD proxy |
| 17 | **WireGuard** | `wireguard://` · `wg://` · Clash · `.conf` | UDP | Userspace tunnel · Dual-stack CIDR · Reserved bytes · WARP & MTU |
| 18 | **Brook** | `brook://` · `brook+ws://` · `brook+wss://` · Clash · `.conf` | TCP · WS · WSS | HKDF-SHA256 + AES-256-GCM · Official & URI formats |
| 19 | **GOST Relay** | `relay://` · `relay+tls://` · `relay+ws://` · `relay+wss://` · Clash · `.conf` | TCP · WS · WSS | GOST Relay v1 · Optional `TLS` & auth |
| 20 | **SSH** | `ssh://` · Clash · `.conf` | TCP | `direct-tcpip` forwarding · Password / PEM & OpenSSH key · Host key pinning |
| 21 | **SOCKS5** | `socks5://` · `socks://` · Clash · `.conf` | TCP | Standard SOCKS5 proxy · Optional username/password |
| 22 | **SOCKS5-TLS** | `socks5+tls://` · `socks+tls://` · Clash · `.conf` | TCP | TLS-encrypted SOCKS5 proxy · SNI & cert verification |
| 23 | **HTTP** | `http://` · Clash · `.conf` | TCP | Standard HTTP `CONNECT` proxy · Optional Basic auth |
| 24 | **HTTPS** | `https://` · Clash · `.conf` | TCP | TLS-encrypted HTTP `CONNECT` proxy |
| 25 | **HTTP/2** | `http2://` · Clash · `.conf` | HTTP/2 | HTTP/2 `CONNECT` tunnel over `TLS` |

---

<a id="architecture"></a>
## 🏗️ Architecture

```mermaid
flowchart LR
    Apps["Android App Traffic<br/>(IPv4 / IPv6 Dual-Stack)"] --> TUN["System VpnService TUN<br/>(Self-UID Excluded)"]
    TUN --> JNI["ShoesNative JNI Bridge"]

    subgraph RustCore["Rust Engine (shoes + Protocol Extensions)"]
        Sniff["Protocol Sniffer<br/>HTTP / TLS / QUIC"]
        Router["Ordered Rule Engine<br/>DOMAIN / CIDR / GEOIP"]
        Outbounds["25 Outbound Protocol Chains"]
        Probe["Isolated Probe Instance<br/>Non-Blocking Teardown"]
        Sniff --> Router --> Outbounds
    end

    JNI --> Sniff
    JNI -. "HTTPS 204 Check" .-> Probe
    Outbounds --> Remote["Remote Proxy Node / Direct Network"]
```

- **Loopback-Proof Routing**: Combines `VpnService.Builder.addDisallowedApplication` with per-socket `protect(fd)` callbacks so outbound proxy connections always traverse the physical underlying network, resolving server hostnames via the active non-VPN network's DNS.
- **Decoupled Probe Lifecycle**: Both batch HTTPS latency benchmarks and post-connect exit checks spin up isolated short-lived `shoes` instances, guaranteeing that toggling VPN off tears down the primary TUN file descriptor immediately without waiting on stalled sockets.

---

## 🛠️ Key Capabilities

- **📥 Multi-Ecosystem Subscriptions & Node Management**
  - Directly imports URI share links, Base64 node lists, Clash YAML (`proxies`, `proxy-groups`, and `rules`), and `.conf` profiles (`[Proxy]`, `[WireGuard]`, `[Host]`, `[Rule]`, including Shadowrocket `.conf` syntax).
  - Built-in QR scanner for both nodes and remote configs, high-contrast QR code generator with gallery export, UTF-8 batch file import, and full credential backup export.
  - **Safe Incremental Sync**: Updating a subscription prunes retired nodes from that feed while preserving standalone local nodes and nodes shared by other feeds; failed refreshes automatically retain the last working node set.
  - Configurable duplicate handling: overwrite existing node names with identical credentials or auto-number colliding names.

- **🧭 Rule Routing & Interactive Rule Tester**
  - One-tap global routing modes: **Config**, **Proxy**, and **Direct**.
  - Config mode enables `HTTP`, `TLS`, and `QUIC` domain sniffing and evaluates `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `GEOIP` (bundled offline `geoip-cn.srs` plus private/LAN CIDR bypass), and `FINAL` / `MATCH` in declaration order with `PROXY`, `DIRECT`, and `REJECT` policies.
  - **Built-in Rule Matcher**: Test any domain or IP address against the active ruleset to inspect the exact matching rule and policy before connecting; syntax errors report exact line numbers on import.

- **⚡ Concurrent Latency Testing & System Integration**
  - Choose between **TCP handshake** or **end-to-end HTTPS** latency testing via the Rust core, with one-tap ascending latency sort per group and collapsible subscription sections.
  - **Quick Settings Tile** for one-tap VPN toggling and live node/status visibility straight from the Android notification shade.
  - Customizable tunnel DNS (default `1.1.1.1, 2606:4700:4700::1111`), custom MTU, independent per-app Light/Dark/System theme and English/Chinese language switches, connection-verified double-click haptic feedback, and bounded local proxy/DNS event logs (500 entries max with 1 / 7 / 30-day auto-deletion).

---

<a id="build"></a>
## 📦 Building & Testing

### Requirements

- **Host OS**: Linux / macOS (`x86_64` Android SDK Build Tools)
- **Toolchain**: JDK 17+, Android SDK Platform 35, Build Tools `35.0.1`
- **Minimum Target**: Android 12 (API 31)
- **Optional (when rebuilding the Rust core)**: Rust stable toolchain + Android NDK `r28c`

### Common Build Commands

```bash
# 1. Run unit tests and assemble the Debug APK
./gradlew :app:testDebugUnitTest :app:assembleDebug

# 2. Assemble ABI-split Release APKs (arm64-v8a, armeabi-v7a, and x86_64)
./gradlew :app:testDebugUnitTest :app:assembleRelease

# 3. Assemble a single Universal Release APK (bundles both arm64-v8a & armeabi-v7a)
./gradlew :app:testDebugUnitTest :app:assembleRelease -PsplitAbi=false

# 4. Install and launch via ADB
adb -s <SERIAL> install -r app/build/outputs/apk/debug/app-debug.apk
adb -s <SERIAL> shell am start -W -n dev.shadowicbm/.MainActivity
```

> [!TIP]
> If you modify the Rust protocol extensions or JNI bindings under `core/shoes-android/`, run `scripts/build-shoes --debug` or `scripts/build-shoes --release` to cross-compile and cache `libshoes.so` before building the APK.

### Automated Test Suites

ShadowICBM includes both fast JVM unit tests (`app/src/test/`) and on-device end-to-end loopback tests (`app/src/androidTest/`):

- **Unit Tests**: Cover round-trip URI/form serialization across all 25 protocols, Clash YAML and `.conf` parsing, connection visual state mapping, Quick Settings tile state transitions, and bilingual string resource parity.
- **On-Device Data-Plane Tests**: Spin up ephemeral local proxy servers and HTTP/TLS origins on the Android device to verify real payload forwarding, subscription fetching, and VPN failure diagnostics.

```bash
# Run on-device instrumentation tests
ANDROID_SERIAL=<SERIAL> ./gradlew :app:connectedDebugAndroidTest
```

---

## 📂 Project Layout

```text
ShadowIcbm/
├── app/
│   ├── src/main/java/dev/shadowicbm/   # Native Material 3 Expressive UI, parsers, rule compiler & VpnService
│   ├── src/main/java/com/shoesproxy/   # JNI interface to the Rust core
│   ├── src/main/res/                   # Adaptive layouts (w600dp / w840dp), protocol vectors & bilingual strings
│   ├── src/test/                       # Local JUnit test suite
│   └── src/androidTest/                # On-device proxy forwarding & UI instrumentation tests
├── core/
│   └── shoes-android/                  # Rust shoes protocol extensions, patches & Android JNI bindings
├── docs/assets/                        # Vector logo & documentation assets
└── scripts/                            # Core cross-compilation, remote build & device verification scripts
```

---

<a id="license"></a>
## 📄 License

Licensed under the [Apache License, Version 2.0](LICENSE).
