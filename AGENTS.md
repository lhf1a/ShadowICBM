# ShawdowICBM

ShawdowICBM 是一款 Android 代理客户端，目标是在功能和使用体验上对齐 iOS 版 Shadowrocket。

以用户能否完成同一项任务来检验体验是否对齐。例如，从导入配置、选择节点到建立连接，用户应能看清当前使用的节点、连接状态，以及连接失败时的原因。

界面采用 Material 3 Expressive 设计语言，导航和返回操作遵循 Android 平台习惯。主题跟随系统浅色或深色模式，在支持的设备上使用 Material You 动态配色。[Android 官方设计文档](https://developer.android.com/develop/ui/compose/designsystems/material3)

## Android 工程

最低支持 Android 12（API 31）。应用模块位于 `app/`，Java 源码位于 `app/src/main/java/dev/shadowicbm/`，Material 3 Expressive 界面资源位于 `app/src/main/res/`，本地单元测试位于 `app/src/test/`。

首页加号打开「添加节点」，默认添加订阅。手动节点支持 Shadowsocks（AES-GCM、ChaCha20-Poly1305）、VMess AEAD、VLESS、Trojan、SOCKS5、HTTP 和 HTTPS。VMess 兼容 Shadowrocket 与 v2rayN 的链接格式。VMess、VLESS 和 Trojan 支持 TCP、WebSocket 和 TLS，VLESS 另支持 TCP + REALITY 及 Vision。可扫码、粘贴分享链接或从 UTF-8 文本文件批量导入。

HTTP(S) 订阅支持逐行分享链接、Base64 链接列表和 Clash YAML 中的 `proxies`。在「数据 → 订阅」选择订阅即可更新或删除。更新成功后移除该来源已下线的节点，单独添加或其他订阅仍在使用的节点会保留。更新失败时保留上一次成功导入的节点。

系统 VPN 将 IPv4 和 IPv6 默认路由交给 Xray TUN，应用自身的出站连接走底层网络。默认 DNS 为 Cloudflare，默认配置下，建立隧道后通过所选节点访问 `https://www.gstatic.com/generate_204` 检测出口。探测失败时可查看原因、重新检测或断开。

### 界面与路由

首页、配置、数据和设置共享四个导航入口。窗口宽度小于 600 dp 时使用底部导航栏，达到 600 dp 时切换到侧边导航栏。达到 840 dp 后，连接控制与本地节点列表并排显示，配置、数据和设置也按任务分成两栏。调整窗口时保留当前页面和正在进行的节点测速。首页显示当前节点和 VPN 状态，可折叠本地节点列表，按 TCP 或 HTTPS 测试节点延迟。配置页支持从系统文件选择器导入本地配置，预览文件、测试匹配规则、切换配置或恢复默认配置。数据页保存最近 500 条隧道和 DNS 配置事件，支持按天自动删除。节点导入可覆盖相同连接的旧名称，也可为连接不同的同名节点自动添加编号。导出的文本包含连接凭据。设置页可调整外观、测试方式、DNS 和 MTU。

全局路由可选配置、代理或直连。本地配置支持 UTF-8 文本中的 `[Rule]` 分区，按文件顺序匹配 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6` 和 `FINAL`，策略为 `PROXY`、`DIRECT` 或 `REJECT`。配置模式对 HTTP、TLS 和 QUIC 启用域名嗅探。无法识别的分区、规则或策略在导入时报错并标明行号。

### 构建与运行

Linux 编译环境使用 JDK 17、Android SDK Platform 35 和 Build Tools 35.0.1。首次构建会从 GitHub 下载 AndroidLibXrayLite v26.11.26（Xray-core v26.11.9），构建脚本按固定 SHA-256 校验 AAR。[Android 绑定发布页](https://github.com/2dust/AndroidLibXrayLite/releases/tag/v26.11.26)

```bash
./gradlew :app:testDebugUnitTest :app:assembleDebug
adb -s SERIAL install -r app/build/outputs/apk/debug/app-debug.apk
adb -s SERIAL shell am start -W -n dev.shadowicbm/.MainActivity
```

使用编译机和 SPX 时，在本机项目根目录运行以下命令。构建脚本创建独立的远程目录，取回 APK 并比较两端摘要。通过设备列表确认目标序列号，验证脚本按该序列号安装并启动应用。

```bash
scripts/build-remote
ssh-dev-spx --adb 'adb devices -l'
scripts/verify-spx SERIAL
```

主机安装了 Xray 和 Gson 时，还可以直接验证导入逻辑，并让 Xray 读取测试生成的四种传输配置。

```bash
GSON_JAR=/path/to/gson.jar scripts/test-vmess
```

`app/src/androidTest/` 包含首页加号、订阅下载以及七种手动节点的数据通路测试。转发测试在设备上启动临时代理服务端和 HTTP 源站，通过节点发送请求并校验随机路径。HTTPS 和 Trojan 使用测试包内的本地 TLS 证书。编译机可使用 `./gradlew :app:assembleDebugAndroidTest` 生成测试 APK。设备直接连接当前 ADB 时运行以下命令。

```bash
ANDROID_SERIAL=SERIAL ./gradlew :app:connectedDebugAndroidTest
```

手机已在应用内完成系统 VPN 授权后，可显式启用系统隧道测试。该测试使用临时不可达节点，断言界面状态包含端口失败原因，随后断开 VPN 并恢复之前的节点选择。

```bash
ANDROID_SERIAL=SERIAL ./gradlew :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.testSystemVpn=true
```

在已授权且存在所选代理节点的测试机上，可以单独运行新版首页的真实出口测试。测试点击首页开关建立 VPN，从 shell UID 请求 HTTPS 204，再断开隧道并检查所选节点。四页导航测试默认运行，传入 `capturePages=true` 可将原生页面截图写到应用缓存；同时传入 `captureDark=true` 可在测试进程中验证深色外观。

```bash
adb -s SERIAL shell am instrument -w -e testSelectedNode true -e capturePages true \
  -e class dev.shadowicbm.NavigationDeviceTest dev.shadowicbm.test/androidx.test.runner.AndroidJUnitRunner
```
