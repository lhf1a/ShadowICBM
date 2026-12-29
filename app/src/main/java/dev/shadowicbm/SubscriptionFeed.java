package dev.shadowicbm;

import android.content.Context;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

final class SubscriptionFeed {
    static final int LIMIT = 1024 * 1024;
    final List<String> links = new ArrayList<>();
    int skipped;

    /** Controlled fetch error with a safe, localized user-facing message (no raw URLs). */
    static final class FetchException extends IOException {
        FetchException(String message) {
            super(message);
        }
    }

    static final class ScannedSubscription {
        final String url;
        final String name;

        ScannedSubscription(String url, String name) {
            this.url = url;
            this.name = name;
        }
    }

    static boolean isSubscriptionScan(String text) {
        URI uri;
        try {
            uri = address(text);
        } catch (IllegalArgumentException notSubscription) {
            return false;
        }
        if (uri.getPort() == -1 && uri.getRawQuery() == null) return true;
        try {
            ProxyNode.parse(text);
            return false;
        } catch (IllegalArgumentException notNode) {
            return true;
        }
    }

    static ScannedSubscription parseScanLink(String text) {
        if (text == null) return null;
        String unwrapped = NodeLinks.unwrapScanLink(text).trim();
        if (unwrapped.isEmpty()) return null;
        if (unwrapped.regionMatches(true, 0, "sub://", 0, 6)) {
            String rest = unwrapped.substring(6);
            int hash = rest.indexOf('#');
            String fragment = hash >= 0 ? NodeLinks.decode(rest.substring(hash + 1)).trim() : "";
            String beforeHash = hash >= 0 ? rest.substring(0, hash) : rest;
            int qm = beforeHash.indexOf('?');
            String encoded = (qm >= 0 ? beforeHash.substring(0, qm) : beforeHash).trim();
            String query = qm >= 0 ? beforeHash.substring(qm + 1) : "";
            String remarks = fragment;
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) continue;
                String[] kv = pair.split("=", 2);
                if (kv.length == 2 && "remarks".equalsIgnoreCase(NodeLinks.decode(kv[0]))) {
                    String val = NodeLinks.decode(kv[1]).trim();
                    if (!val.isEmpty()) remarks = val;
                }
            }
            try {
                String decodedUrl = NodeLinks.base64(encoded).trim();
                address(decodedUrl);
                return new ScannedSubscription(decodedUrl, remarks);
            } catch (IllegalArgumentException invalid) {
                return null;
            }
        }
        if (isSubscriptionScan(unwrapped)) {
            return new ScannedSubscription(unwrapped, "");
        }
        return null;
    }

    static URI address(String text) {
        try {
            URI uri = URI.create(text.trim());
            if (uri.getHost() == null
                    || !Set.of("https", "http").contains(uri.getScheme().toLowerCase(Locale.ROOT)))
                throw new IllegalArgumentException();
            return uri;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    NodeLinks.tr(
                            "Enter a valid HTTP or HTTPS subscription URL",
                            "请填写有效的 HTTP 或 HTTPS 订阅地址"));
        }
    }

    static SubscriptionFeed fetch(String url) throws IOException {
        return fetch(null, url);
    }

    static SubscriptionFeed fetch(Context context, String url) throws IOException {
        URI uri = RouteProfile.stripFragment(address(url));
        for (int hop = 0; hop <= 5; hop++) {
            HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
            try {
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(15000);
                connection.setRequestProperty("User-Agent", RouteProfile.SHADOWROCKET_USER_AGENT);
                connection.setRequestProperty("Accept", "*/*");
                DeviceHwid.applyHeaders(context, connection);
                int code = connection.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String to = connection.getHeaderField("Location");
                    if (to == null)
                        throw new FetchException(
                                NodeLinks.tr(
                                        "Subscription redirect is missing Location",
                                        "订阅重定向缺少地址"));
                    URI next;
                    try {
                        next = RouteProfile.stripFragment(address(uri.resolve(to).toString()));
                    } catch (IllegalArgumentException e) {
                        throw new FetchException(
                                NodeLinks.tr(
                                        "Invalid subscription redirect URL", "订阅重定向地址无效"));
                    }
                    if ("https".equalsIgnoreCase(uri.getScheme())
                            && !"https".equalsIgnoreCase(next.getScheme()))
                        throw new FetchException(
                                NodeLinks.tr(
                                        "Subscription redirect downgraded connection security",
                                        "订阅重定向降低了连接安全性"));
                    uri = next;
                    continue;
                }
                if (code < 200 || code >= 300)
                    throw new FetchException(
                            NodeLinks.tr(
                                    "Subscription server returned HTTP " + code,
                                    "订阅服务器返回 HTTP " + code));
                try (InputStream in = connection.getInputStream()) {
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int n;
                    while ((n = in.read(buffer)) != -1) {
                        if (bytes.size() + n > LIMIT)
                            throw new FetchException(
                                    NodeLinks.tr("Subscription file exceeds 1 MiB", "订阅文件超过 1 MiB"));
                        bytes.write(buffer, 0, n);
                    }
                    return parse(bytes.toString("UTF-8"));
                }
            } finally {
                connection.disconnect();
            }
        }
        throw new FetchException(NodeLinks.tr("Too many subscription redirects", "订阅重定向次数过多"));
    }

    static SubscriptionFeed parseConfigProxies(String body) {
        if (body == null) return null;
        String text = body.replaceFirst("^\uFEFF", "").trim();
        if (text.isEmpty() || text.length() > RouteProfile.MAX_BYTES) return null;
        if (java.util.regex.Pattern.compile("(?mi)^\\[Proxy\\]\\s*$").matcher(text).find()) {
            SubscriptionFeed result = new SubscriptionFeed();
            try {
                parseShadowrocketConf(text, result);
            } catch (IllegalArgumentException ignored) {
                return null;
            }
            return result.links.isEmpty() ? null : result;
        }
        if (java.util.regex.Pattern.compile("(?mi)^\\[Rule\\]\\s*$").matcher(text).find()) {
            return null;
        }
        try {
            SubscriptionFeed result = parse(text);
            return result.links.isEmpty() ? null : result;
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    static SubscriptionFeed parse(String body) {
        String text = body.replaceFirst("^\uFEFF", "").trim();
        if (text.isEmpty() || text.length() > LIMIT)
            throw new IllegalArgumentException(
                    NodeLinks.tr("Subscription is empty or exceeds 1 MiB", "订阅为空或超过 1 MiB"));
        if (text.matches("(?s)[A-Za-z0-9_+/=\\s-]+"))
            text = NodeLinks.base64(text.replaceAll("\\s", "")).trim();
        SubscriptionFeed result = new SubscriptionFeed();
        if (java.util.regex.Pattern.compile("(?mi)^\\[Proxy\\]\\s*$").matcher(text).find()) {
            parseShadowrocketConf(text, result);
        } else if (java.util.regex.Pattern.compile("(?m)^\\s*proxies\\s*:").matcher(text).find()
                || text.startsWith("{")) {
            LoaderOptions options = new LoaderOptions();
            options.setAllowDuplicateKeys(true);
            options.setMaxAliasesForCollections(512);
            options.setCodePointLimit(RouteProfile.MAX_BYTES);
            Object root;
            try {
                root = new Yaml(new SafeConstructor(options)).load(text);
            } catch (RuntimeException e) {
                throw new IllegalArgumentException(
                        NodeLinks.tr("Invalid Clash YAML format", "Clash YAML 格式无效"));
            }
            Object proxies = root instanceof Map ? ((Map<?, ?>) root).get("proxies") : null;
            if (!(proxies instanceof List))
                throw new IllegalArgumentException(
                        NodeLinks.tr(
                                "Clash config is missing the proxies list",
                                "Clash 配置缺少 proxies 节点列表"));
            for (Object proxy : (List<?>) proxies) {
                if (!(proxy instanceof Map)) {
                    result.skipped++;
                    continue;
                }
                try {
                    result.add(clash((Map<?, ?>) proxy));
                } catch (IllegalArgumentException e) {
                    result.skipped++;
                }
            }
        } else {
            for (String line : text.split("\n")) {
                String link = line.trim();
                if (link.isEmpty() || link.startsWith("#")) continue;
                try {
                    result.add(link);
                } catch (IllegalArgumentException e) {
                    result.skipped++;
                }
            }
        }
        if (result.links.isEmpty())
            throw new IllegalArgumentException(
                    NodeLinks.tr(
                            "No supported nodes found in subscription. Check format and node types",
                            "订阅中没有可用节点，请检查格式和节点类型"));
        return result;
    }

    private void add(String link) {
        ProxyNode.parse(link);
        links.add(link);
    }

    private static String scalar(Map<?, ?> values, String key, String fallback) {
        Object value = values.get(key);
        if (value == null) return fallback;
        if (!(value instanceof String || value instanceof Number || value instanceof Boolean))
            throw new IllegalArgumentException();
        return value.toString();
    }

    private static Map<?, ?> section(Map<?, ?> values, String key) {
        Object nested = values.get(key);
        if (nested == null) return java.util.Collections.emptyMap();
        if (!(nested instanceof Map)) throw new IllegalArgumentException();
        return (Map<?, ?>) nested;
    }

    private static String clash(Map<?, ?> p) {
        String kind = scalar(p, "type", "");
        boolean tls = Boolean.parseBoolean(scalar(p, "tls", "false"));
        boolean insecure = Boolean.parseBoolean(scalar(p, "skip-cert-verify", "false"));
        String plugin = scalar(p, "plugin", "").trim().toLowerCase(Locale.ROOT);
        if (!scalar(p, "dialer-proxy", "").isEmpty()
                || (!plugin.isEmpty() && !kind.equals("ss"))) throw new IllegalArgumentException();
        String type;
        switch (kind) {
            case "vmess":
                type = "VMess";
                break;
            case "vless":
                type = "VLESS";
                break;
            case "trojan":
                type = "Trojan";
                tls = true;
                break;
            case "anytls":
                type = "AnyTLS";
                tls = true;
                break;
            case "ss":
                type = "Shadowsocks";
                break;
            case "ssr":
            case "shadowsocksr":
                type = "ShadowsocksR";
                break;
            case "hysteria2":
                type = "Hysteria2";
                tls = true;
                break;
            case "hysteria":
                type = "Hysteria";
                tls = true;
                break;
            case "tuic":
                type = "TUIC";
                tls = true;
                break;
            case "juicity":
                type = "Juicity";
                tls = true;
                break;
            case "masque":
                type = "MASQUE";
                tls = true;
                break;
            case "snell":
                type = "Snell";
                break;
            case "wireguard":
                type = "WireGuard";
                break;
            case "brook":
                type = "Brook";
                break;
            case "relay":
            case "gost-relay":
                type = "Relay";
                break;
            case "socks5":
            case "socks5-tls":
                type = tls ? "SOCKS5-TLS" : "SOCKS5";
                break;
            case "http":
                type = tls ? "HTTPS" : "HTTP";
                break;
            case "http2":
                type = "HTTP2";
                tls = true;
                break;
            case "http3":
                type = "HTTP3";
                tls = true;
                break;
            case "naive":
            case "naiveproxy":
                if ("quic".equalsIgnoreCase(scalar(p, "network", ""))
                        || Boolean.parseBoolean(scalar(p, "quic", "false"))) {
                    type = "HTTP3";
                } else {
                    type = "NaiveProxy";
                }
                tls = true;
                break;
            case "ssh":
                type = "SSH";
                break;
            case "trusttunnel":
            case "tt":
                type = "TrustTunnel";
                tls = true;
                break;
            case "sudoku":
                type = "Sudoku";
                break;
            default:
                throw new IllegalArgumentException();
        }
        Map<String, String> f = new LinkedHashMap<>();
        f.put("address", scalar(p, "server", ""));
        f.put("port", scalar(p, "port", ""));
        f.put("name", scalar(p, "name", ""));
        f.put("user", scalar(p, "username", ""));
        f.put("password", scalar(p, "password", scalar(p, "auth-str", scalar(p, "psk", ""))));
        f.put("uuid", scalar(p, "uuid", ""));
        f.put("aid", scalar(p, "alterId", "0"));
        f.put("method", scalar(p, "cipher", "auto"));
        String net = NodeLinks.normalizeTransport(scalar(p, "network", "tcp"));
        f.put("network", net);
        f.put("security", tls ? "tls" : "none");
        if (insecure) f.put("insecure", "true");
        f.put("sni", scalar(p, "servername", scalar(p, "sni", "")));
        f.put("flow", scalar(p, "flow", ""));
        f.put("fp", scalar(p, "client-fingerprint", ""));
        if (p.get("alpn") instanceof List) {
            List<String> alpn = new ArrayList<>();
            for (Object item : (List<?>) p.get("alpn")) {
                if (!(item instanceof String)) throw new IllegalArgumentException();
                alpn.add((String) item);
            }
            f.put("alpn", String.join(",", alpn));
        }
        if (kind.equals("anytls")) {
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("tuic")) {
            String udpMode = scalar(p, "udp-relay-mode", "");
            if (!udpMode.isEmpty()) f.put("udpRelayMode", udpMode);
            String hb = scalar(p, "heartbeat-interval", "");
            if (!hb.isEmpty()) f.put("heartbeatInterval", hb);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("juicity")) {
            String pinned =
                    scalar(
                            p,
                            "pinned-certchain-sha256",
                            scalar(p, "pinned_certchain_sha256", ""));
            if (!pinned.isEmpty()) f.put("pinnedSha256", pinned);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("masque")) {
            String path = scalar(p, "uri-path", scalar(p, "path", "/"));
            if (!path.isEmpty()) f.put("path", path);
            String ip = scalar(p, "ip", "");
            String ipv6 = scalar(p, "ipv6", "");
            String local = ip.isEmpty() ? ipv6 : (ipv6.isEmpty() ? ip : ip + "," + ipv6);
            if (!local.isEmpty()) f.put("localAddress", local);
            String mtu = scalar(p, "mtu", "");
            if (!mtu.isEmpty()) f.put("mtu", mtu);
            String privKey = scalar(p, "private-key", scalar(p, "private_key", ""));
            if (!privKey.isEmpty()) f.put("privateKey", privKey);
            String token = scalar(p, "token", "");
            if (!token.isEmpty()) f.put("token", token);
            String pinned = scalar(p, "pinned-sha256", scalar(p, "pinned-certchain-sha256", ""));
            if (!pinned.isEmpty()) f.put("pinnedSha256", pinned);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("hysteria")) {
            String up = scalar(p, "up", scalar(p, "up-mbps", "10"));
            String down = scalar(p, "down", scalar(p, "down-mbps", "50"));
            f.put("upMbps", up);
            f.put("downMbps", down);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("brook")) {
            if (!net.equals("tcp") && !net.equals("ws")) throw new IllegalArgumentException();
            if (net.equals("ws")) {
                Map<?, ?> wsOpts = section(p, "ws-opts");
                f.put("path", scalar(wsOpts, "path", "/ws"));
                Map<?, ?> headers = section(wsOpts, "headers");
                String wsHost = scalar(headers, "Host", scalar(headers, "host", ""));
                if (!wsHost.isEmpty()) f.put("host", wsHost);
            }
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("ssr") || kind.equals("shadowsocksr")) {
            f.put("protocol", scalar(p, "protocol", "origin"));
            String pp = scalar(p, "protocol-param", scalar(p, "protocol_param", ""));
            if (!pp.isEmpty()) f.put("protocolParam", pp);
            f.put("obfs", scalar(p, "obfs", "plain"));
            String op = scalar(p, "obfs-param", scalar(p, "obfs_param", ""));
            if (!op.isEmpty()) f.put("obfsParam", op);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("relay") || kind.equals("gost-relay")) {
            if (!net.equals("tcp") && !net.equals("ws")) throw new IllegalArgumentException();
            if (net.equals("ws")) {
                Map<?, ?> wsOpts = section(p, "ws-opts");
                f.put("path", scalar(wsOpts, "path", "/"));
                Map<?, ?> headers = section(wsOpts, "headers");
                String wsHost = scalar(headers, "Host", scalar(headers, "host", ""));
                if (!wsHost.isEmpty()) f.put("host", wsHost);
            }
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("snell")) {
            Map<?, ?> obfsOpts = section(p, "obfs-opts");
            String obfsMode = scalar(obfsOpts, "mode", "");
            if (!obfsMode.isEmpty() && !"none".equalsIgnoreCase(obfsMode)) {
                throw new IllegalArgumentException();
            }
            String ver = scalar(p, "version", "3");
            f.put("version", ver);
            String cipher = scalar(p, "cipher", "");
            f.put(
                    "method",
                    cipher.isEmpty()
                            ? ("1".equals(ver.trim()) ? "chacha20-ietf-poly1305" : "aes-128-gcm")
                            : cipher);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("http2")
                || kind.equals("http3")
                || kind.equals("naive")
                || kind.equals("naiveproxy")) {
            if (kind.equals("http3")) {
                String padding = scalar(p, "padding", "");
                if (!padding.isEmpty()) f.put("padding", padding);
            } else if (kind.equals("naive") || kind.equals("naiveproxy")) {
                String padding = scalar(p, "padding", type.equals("HTTP3") ? "true" : "");
                if (!padding.isEmpty()) f.put("padding", padding);
            }
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("ssh")) {
            String privKey = scalar(p, "private-key", scalar(p, "private_key", ""));
            if (!privKey.isEmpty()) f.put("sshPrivateKey", privKey);
            String pass =
                    scalar(
                            p,
                            "private-key-passphrase",
                            scalar(p, "passphrase", scalar(p, "private_key_passphrase", "")));
            if (!pass.isEmpty()) f.put("passphrase", pass);
            Object hkObj = p.get("host-key") != null ? p.get("host-key") : p.get("host_key");
            if (hkObj instanceof List) {
                List<String> keys = new ArrayList<>();
                for (Object item : (List<?>) hkObj) {
                    if (item != null && !item.toString().trim().isEmpty()) {
                        keys.add(item.toString().trim());
                    }
                }
                if (!keys.isEmpty()) f.put("hostKey", String.join(",", keys));
            } else {
                String hostKey = scalar(p, "host-key", scalar(p, "host_key", ""));
                if (!hostKey.isEmpty()) f.put("hostKey", hostKey);
            }
            String clientVer = scalar(p, "client-version", scalar(p, "client_version", ""));
            if (!clientVer.isEmpty()) f.put("clientVersion", clientVer);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("trusttunnel") || kind.equals("tt")) {
            String proto =
                    scalar(
                            p,
                            "proto",
                            scalar(
                                    p,
                                    "transport",
                                    scalar(
                                            p,
                                            "network",
                                            Boolean.parseBoolean(scalar(p, "quic", "false"))
                                                    ? "http3"
                                                    : "http2")));
            String lowerProto = proto.trim().toLowerCase(Locale.ROOT);
            f.put(
                    "network",
                    (lowerProto.equals("h3")
                                    || lowerProto.equals("quic")
                                    || lowerProto.equals("http3"))
                            ? "http3"
                            : "http2");
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("sudoku")) {
            f.put("password", scalar(p, "key", scalar(p, "password", "")));
            f.put(
                    "method",
                    scalar(
                            p,
                            "aead-method",
                            scalar(
                                    p,
                                    "aead",
                                    scalar(p, "cipher", "chacha20-poly1305"))));
            String tableType =
                    scalar(
                            p,
                            "table-type",
                            scalar(p, "table_type", scalar(p, "table", "prefer_entropy")));
            if (!tableType.isEmpty()) f.put("tableType", tableType);
            String pure =
                    scalar(
                            p,
                            "enable-pure-downlink",
                            scalar(p, "pure-downlink", scalar(p, "enable_pure_downlink", "true")));
            if (!pure.isEmpty()) f.put("pureDownlink", pure);
            String pMin = scalar(p, "padding-min", scalar(p, "padding_min", ""));
            if (!pMin.isEmpty()) f.put("paddingMin", pMin);
            String pMax = scalar(p, "padding-max", scalar(p, "padding_max", ""));
            if (!pMax.isEmpty()) f.put("paddingMax", pMax);
            String customTable = scalar(p, "custom-table", scalar(p, "custom_table", ""));
            if (!customTable.isEmpty()) f.put("customTable", customTable);
            String mask = scalar(p, "http-mask", scalar(p, "http_mask", "true"));
            if (!mask.isEmpty()) f.put("httpMask", mask);
            String maskHost = scalar(p, "http-mask-host", scalar(p, "http_mask_host", ""));
            if (!maskHost.isEmpty()) f.put("httpMaskHost", maskHost);
            String maskPath =
                    scalar(
                            p,
                            "http-mask-path-root",
                            scalar(p, "http-mask-path", scalar(p, "http_mask_path_root", "")));
            if (!maskPath.isEmpty()) f.put("httpMaskPath", maskPath);
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("hysteria2")) {
            String obfs = scalar(p, "obfs", "");
            if (!obfs.isEmpty()) f.put("obfs", obfs);
            String obfsPass = scalar(p, "obfs-password", "");
            if (!obfsPass.isEmpty()) f.put("obfsPassword", obfsPass);
            String ports = scalar(p, "ports", scalar(p, "mport", ""));
            if (!ports.isEmpty()) f.put("mport", ports);
            String hopInterval = scalar(p, "hop-interval", "");
            if (!hopInterval.isEmpty()) f.put("hopInterval", hopInterval);
        }
        if (kind.equals("wireguard")) {
            f.put("privateKey", scalar(p, "private-key", ""));
            f.put("publicKey", scalar(p, "public-key", ""));
            String ip = scalar(p, "ip", "");
            String ipv6 = scalar(p, "ipv6", "");
            String local = ip.isEmpty() ? ipv6 : (ipv6.isEmpty() ? ip : ip + "," + ipv6);
            if (!local.isEmpty()) f.put("localAddress", local);
            String psk = scalar(p, "preshared-key", scalar(p, "pre-shared-key", ""));
            if (!psk.isEmpty()) f.put("presharedKey", psk);
            String mtu = scalar(p, "mtu", "");
            if (!mtu.isEmpty()) f.put("mtu", mtu);
            if (p.get("reserved") instanceof List) {
                List<String> res = new ArrayList<>();
                for (Object item : (List<?>) p.get("reserved")) res.add(String.valueOf(item));
                f.put("reserved", String.join(",", res));
            } else if (p.get("reserved") instanceof String) {
                f.put("reserved", (String) p.get("reserved"));
            }
            return NodeLinks.fromFields(type, f);
        }
        if (kind.equals("ss") && !plugin.isEmpty()) {
            Map<?, ?> opts = section(p, "plugin-opts");
            if (plugin.equals("v2ray-plugin")) {
                String mode = scalar(opts, "mode", "websocket").trim().toLowerCase(Locale.ROOT);
                if (!mode.isEmpty() && !mode.equals("websocket") && !mode.equals("ws")) {
                    throw new IllegalArgumentException();
                }
                boolean ptls = Boolean.parseBoolean(scalar(opts, "tls", String.valueOf(tls)));
                boolean pinsecure =
                        insecure || Boolean.parseBoolean(scalar(opts, "skip-cert-verify", "false"));
                f.put("plugin", "v2ray-plugin");
                f.put("security", ptls ? "tls" : "none");
                if (pinsecure) f.put("insecure", "true");
                f.put("path", scalar(opts, "path", "/"));
                Map<?, ?> pHeaders = section(opts, "headers");
                String pHost =
                        scalar(
                                opts,
                                "host",
                                scalar(pHeaders, "Host", scalar(pHeaders, "host", "")));
                if (!pHost.isEmpty()) f.put("host", pHost);
                String pSni = scalar(opts, "sni", pHost);
                if (!pSni.isEmpty()) f.put("sni", pSni);
                return NodeLinks.fromFields(type, f);
            }
            if (plugin.equals("shadow-tls") || plugin.equals("shadowtls")) {
                String ver = scalar(opts, "version", "3").trim();
                if (!ver.isEmpty() && !ver.equals("3")) throw new IllegalArgumentException();
                f.put("plugin", "shadow-tls");
                f.put("pluginPassword", scalar(opts, "password", ""));
                String stHost = scalar(opts, "host", scalar(opts, "sni", ""));
                if (!stHost.isEmpty()) f.put("sni", stHost);
                return NodeLinks.fromFields(type, f);
            }
            throw new IllegalArgumentException();
        }
        if (kind.equals("trojan")) {
            Map<?, ?> ssOpts = section(p, "ss-opts");
            if (Boolean.parseBoolean(scalar(ssOpts, "enabled", "false"))) {
                f.put("ssMethod", scalar(ssOpts, "method", "aes-128-gcm"));
                f.put("ssPassword", scalar(ssOpts, "password", ""));
            }
            Map<?, ?> smux = section(p, "smux");
            if (Boolean.parseBoolean(scalar(smux, "enabled", "false"))) {
                String muxProto = scalar(smux, "protocol", "h2mux").trim().toLowerCase(Locale.ROOT);
                if (!muxProto.isEmpty() && !muxProto.equals("h2mux")) {
                    throw new IllegalArgumentException();
                }
                f.put("h2mux", "true");
                if (Boolean.parseBoolean(scalar(smux, "padding", "false"))) {
                    f.put("muxPadding", "true");
                }
            }
        }
        if (p.containsKey("reality-opts")) {
            if (!kind.equals("vless")) throw new IllegalArgumentException();
            Map<?, ?> reality = section(p, "reality-opts");
            f.put("security", "reality");
            f.put("pbk", scalar(reality, "public-key", ""));
            f.put("sid", scalar(reality, "short-id", ""));
        }
        if (!kind.equals("hysteria2")
                && (!Set.of("tcp", "ws", "httpupgrade", "grpc", "xhttp").contains(net)
                        || ((kind.equals("ss") || kind.equals("socks5") || kind.equals("http"))
                                && !net.equals("tcp"))
                        || (tls && kind.equals("ss"))))
            throw new IllegalArgumentException();
        String encryption = scalar(p, "encryption", "none");
        if (kind.equals("vless")) {
            if (!encryption.isEmpty() && !encryption.equalsIgnoreCase("none")) {
                f.put("encryption", encryption);
            }
        } else if (!"none".equals(encryption)) {
            throw new IllegalArgumentException();
        }
        if (net.equals("grpc")) {
            Map<?, ?> grpc = section(p, "grpc-opts");
            String sn = scalar(grpc, "grpc-service-name", scalar(grpc, "service-name", ""));
            if (!sn.isEmpty()) f.put("serviceName", sn);
            String host = scalar(grpc, "host", scalar(grpc, "authority", ""));
            if (!host.isEmpty()) f.put("host", host);
            String gmode = scalar(grpc, "mode", "");
            if (!gmode.isEmpty()) f.put("mode", gmode);
        } else {
            Map<?, ?> ws =
                    p.containsKey("xhttp-opts")
                            ? section(p, "xhttp-opts")
                            : p.containsKey("httpupgrade-opts")
                                    ? section(p, "httpupgrade-opts")
                                    : section(p, "ws-opts");
            Map<?, ?> headers = section(ws, "headers");
            String path = scalar(ws, "path", "/");
            if (path.isEmpty()) path = "/";
            else if (!path.startsWith("/")) path = "/" + path;
            f.put("path", path);
            f.put(
                    "host",
                    scalar(headers, "Host", scalar(headers, "host", scalar(ws, "host", ""))));
            if (net.equals("xhttp")) {
                String xmode = scalar(ws, "mode", "");
                if (!xmode.isEmpty()) f.put("mode", xmode);
            }
        }
        return NodeLinks.fromFields(type, f);
    }

    private static void parseShadowrocketConf(String text, SubscriptionFeed result) {
        String[] lines = text.split("\\r?\\n", -1);
        boolean useLocalHost = false;
        Map<String, String> hosts = new LinkedHashMap<>();
        Map<String, Map<String, String>> wgSections = new LinkedHashMap<>();
        String section = "";
        for (String raw : lines) {
            String s = raw.trim();
            if (s.isEmpty() || s.startsWith("#") || s.startsWith(";") || s.startsWith("//")) {
                continue;
            }
            if (s.startsWith("[") && s.endsWith("]")) {
                section = s.toLowerCase(Locale.ROOT);
                continue;
            }
            int eq = s.indexOf('=');
            if (eq <= 0) continue;
            String k = s.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String v = s.substring(eq + 1).trim();
            if (section.equals("[general]") && k.equals("use-local-host-item-for-proxy")) {
                useLocalHost = Boolean.parseBoolean(v);
            } else if (section.equals("[host]")) {
                if (!k.contains("*") && !v.isEmpty() && !v.contains(",") && !v.startsWith("server:")) {
                    hosts.put(k, v);
                }
            } else if (section.startsWith("[wireguard ") && section.endsWith("]")) {
                String wgName = section.substring("[wireguard ".length(), section.length() - 1).trim();
                Map<String, String> wg =
                        wgSections.computeIfAbsent(wgName, ignored -> new LinkedHashMap<>());
                if (k.equals("peer")) {
                    String inner = v.trim();
                    if (inner.startsWith("(") && inner.endsWith(")")) {
                        inner = inner.substring(1, inner.length() - 1);
                    }
                    for (String token : splitCsv(inner)) {
                        int peq = token.indexOf('=');
                        if (peq <= 0) continue;
                        String pk = token.substring(0, peq).trim().toLowerCase(Locale.ROOT);
                        String pv = unquote(token.substring(peq + 1).trim());
                        wg.put(pk, pv);
                    }
                } else {
                    wg.put(k, unquote(v));
                }
            }
        }

        Set<String> unsupportedProtocols = new LinkedHashSet<>();
        section = "";
        for (String raw : lines) {
            String s = raw.trim();
            if (s.isEmpty() || s.startsWith("#") || s.startsWith(";") || s.startsWith("//")) {
                continue;
            }
            if (s.startsWith("[") && s.endsWith("]")) {
                section = s.toLowerCase(Locale.ROOT);
                continue;
            }
            if (!section.equals("[proxy]")) continue;
            int eq = s.indexOf('=');
            if (eq <= 0) continue;
            String name = s.substring(0, eq).trim();
            String rhs = s.substring(eq + 1).trim();
            List<String> parts = splitCsv(rhs);
            if (parts.isEmpty()) continue;
            String kind = parts.get(0).trim().toLowerCase(Locale.ROOT);
            if (kind.equals("direct") || kind.equals("reject") || kind.startsWith("reject-")) {
                continue;
            }
            if (!Set.of(
                            "ss",
                            "shadowsocks",
                            "vmess",
                            "vless",
                            "trojan",
                            "trojan-go",
                            "anytls",
                            "hysteria2",
                            "hy2",
                            "tuic",
                            "snell",
                            "wireguard",
                            "wg",
                            "socks5",
                            "socks5-tls",
                            "http",
                            "https",
                            "http2",
                            "http3",
                            "juicity",
                            "masque",
                            "hysteria",
                            "hy",
                            "brook",
                            "ssr",
                            "shadowsocksr",
                            "relay",
                            "gost-relay",
                            "naive",
                            "naiveproxy",
                            "ssh",
                            "trusttunnel",
                            "tt",
                            "sudoku")
                    .contains(kind)) {
                if (parts.size() >= 3) unsupportedProtocols.add(kind);
                result.skipped++;
                continue;
            }
            if (kind.equals("wireguard") || kind.equals("wg")) {
                try {
                    result.add(
                            shadowrocketWireGuard(name, parts, wgSections, useLocalHost, hosts));
                } catch (IllegalArgumentException e) {
                    result.skipped++;
                }
                continue;
            }
            if (parts.size() < 3) {
                result.skipped++;
                continue;
            }
            String server = parts.get(1).trim();
            String port = parts.get(2).trim();
            Map<String, String> opts = new LinkedHashMap<>();
            for (int i = 3; i < parts.size(); i++) {
                String token = parts.get(i).trim();
                int peq = token.indexOf('=');
                if (peq <= 0) continue;
                String key = token.substring(0, peq).trim().toLowerCase(Locale.ROOT);
                String val = unquote(token.substring(peq + 1).trim());
                opts.put(key, val);
            }
            try {
                result.add(shadowrocketProxy(name, kind, server, port, opts, useLocalHost, hosts));
            } catch (IllegalArgumentException e) {
                result.skipped++;
            }
        }
        if (result.links.isEmpty() && !unsupportedProtocols.isEmpty()) {
            throw new IllegalArgumentException(
                    NodeLinks.tr(
                            "Config contains unsupported node protocols ("
                                    + String.join(", ", unsupportedProtocols)
                                    + "); import routing rules in the Config tab",
                            "配置包含当前暂未启用的节点协议（"
                                    + String.join("、", unsupportedProtocols)
                                    + "）；分流规则请在「配置」页导入"));
        }
    }

    private static String shadowrocketWireGuard(
            String name,
            List<String> parts,
            Map<String, Map<String, String>> wgSections,
            boolean useLocalHost,
            Map<String, String> hosts) {
        Map<String, String> opts = new LinkedHashMap<>();
        String server = "";
        String port = "";
        int optStart = 1;
        if (parts.size() >= 3 && !parts.get(1).contains("=") && !parts.get(2).contains("=")) {
            server = parts.get(1).trim();
            port = parts.get(2).trim();
            optStart = 3;
        }
        for (int i = optStart; i < parts.size(); i++) {
            String token = parts.get(i).trim();
            int peq = token.indexOf('=');
            if (peq <= 0) continue;
            String key = token.substring(0, peq).trim().toLowerCase(Locale.ROOT);
            String val = unquote(token.substring(peq + 1).trim());
            opts.put(key, val);
        }
        String secName = opts.getOrDefault("section-name", "").trim().toLowerCase(Locale.ROOT);
        if (!secName.isEmpty()) {
            Map<String, String> sec = wgSections.get(secName);
            if (sec == null) throw new IllegalArgumentException();
            Map<String, String> merged = new LinkedHashMap<>(sec);
            merged.putAll(opts);
            opts = merged;
        }
        if (!opts.getOrDefault("underlying-proxy", "").isEmpty()
                || !opts.getOrDefault("dialer-proxy", "").isEmpty()) {
            throw new IllegalArgumentException();
        }
        if (server.isEmpty() || port.isEmpty()) {
            String endpoint = opts.getOrDefault("endpoint", "").trim();
            if (endpoint.isEmpty()) throw new IllegalArgumentException();
            if (endpoint.startsWith("[")) {
                int close = endpoint.indexOf(']');
                if (close < 0 || close + 2 > endpoint.length() || endpoint.charAt(close + 1) != ':') {
                    throw new IllegalArgumentException();
                }
                server = endpoint.substring(1, close).trim();
                port = endpoint.substring(close + 2).trim();
            } else {
                int colon = endpoint.lastIndexOf(':');
                if (colon <= 0 || colon == endpoint.length() - 1) {
                    throw new IllegalArgumentException();
                }
                server = endpoint.substring(0, colon).trim();
                port = endpoint.substring(colon + 1).trim();
            }
        }
        if (useLocalHost) {
            String mapped = hosts.get(server.toLowerCase(Locale.ROOT));
            if (mapped != null && !mapped.isEmpty()) server = mapped;
        }
        Map<String, String> f = new LinkedHashMap<>();
        f.put("address", server);
        f.put("port", port);
        f.put("name", name);
        f.put("privateKey", opts.getOrDefault("private-key", opts.getOrDefault("privatekey", "")));
        f.put(
                "publicKey",
                opts.getOrDefault(
                        "public-key",
                        opts.getOrDefault("peer-public-key", opts.getOrDefault("publickey", ""))));
        String ip =
                opts.getOrDefault(
                        "self-ip",
                        opts.getOrDefault(
                                "ip", opts.getOrDefault("local-address", opts.getOrDefault("address", ""))));
        String ipv6 = opts.getOrDefault("self-ip-v6", opts.getOrDefault("ipv6", ""));
        String local = ip.isEmpty() ? ipv6 : (ipv6.isEmpty() ? ip : ip + "," + ipv6);
        if (!local.isEmpty()) f.put("localAddress", local);
        String psk =
                opts.getOrDefault(
                        "preshared-key",
                        opts.getOrDefault("pre-shared-key", opts.getOrDefault("presharedkey", "")));
        if (!psk.isEmpty()) f.put("presharedKey", psk);
        String mtu = opts.getOrDefault("mtu", "");
        if (!mtu.isEmpty()) f.put("mtu", mtu);
        String reserved = opts.getOrDefault("reserved", "").trim();
        if (!reserved.isEmpty()) f.put("reserved", reserved.replace('/', ','));
        return NodeLinks.fromFields("WireGuard", f);
    }

    private static String shadowrocketProxy(
            String name,
            String kind,
            String server,
            String port,
            Map<String, String> opts,
            boolean useLocalHost,
            Map<String, String> hosts) {
        boolean ssKind = kind.equals("ss") || kind.equals("shadowsocks");
        boolean trojanKind = kind.equals("trojan") || kind.equals("trojan-go");
        String plugin = opts.getOrDefault("plugin", "").trim().toLowerCase(Locale.ROOT);
        if ((!plugin.isEmpty() && !ssKind)
                || !opts.getOrDefault("underlying-proxy", "").isEmpty()
                || !opts.getOrDefault("dialer-proxy", "").isEmpty()) {
            throw new IllegalArgumentException();
        }
        boolean hy2 = kind.equals("hysteria2") || kind.equals("hy2");
        boolean hy1 = kind.equals("hysteria") || kind.equals("hy");
        boolean tuic = kind.equals("tuic");
        boolean juicity = kind.equals("juicity");
        boolean masque = kind.equals("masque");
        boolean brook = kind.equals("brook");
        boolean ssr = kind.equals("ssr") || kind.equals("shadowsocksr");
        boolean relay = kind.equals("relay") || kind.equals("gost-relay");
        boolean snell = kind.equals("snell");
        boolean ssh = kind.equals("ssh");
        boolean trusttunnel = kind.equals("trusttunnel") || kind.equals("tt");
        boolean sudoku = kind.equals("sudoku");
        boolean http3 =
                kind.equals("http3")
                        || ((kind.equals("naive") || kind.equals("naiveproxy"))
                                && (isTruthy(opts.get("quic"))
                                        || "quic".equalsIgnoreCase(opts.getOrDefault("network", ""))));
        boolean naive =
                !http3
                        && (kind.equals("naive")
                                || kind.equals("naiveproxy")
                                || (kind.equals("http2")
                                        && (isTruthy(opts.get("padding"))
                                                || isTruthy(opts.get("naive")))));
        boolean http2 = kind.equals("http2") && !naive;
        String obfsOpt = opts.getOrDefault("obfs", "").trim().toLowerCase(Locale.ROOT);
        boolean ssWsObfs = ssKind && (obfsOpt.equals("websocket") || obfsOpt.equals("ws"));
        if (!hy2 && !ssr && !ssWsObfs && !obfsOpt.isEmpty() && !obfsOpt.equals("none")) {
            throw new IllegalArgumentException();
        }
        String originalServer = server;
        if (useLocalHost) {
            String mapped = hosts.get(server.toLowerCase(Locale.ROOT));
            if (mapped != null && !mapped.isEmpty()) server = mapped;
        }
        boolean tls =
                isTruthy(opts.get("tls"))
                        || kind.equals("https")
                        || http2
                        || http3
                        || naive
                        || kind.equals("socks5-tls")
                        || kind.equals("anytls")
                        || hy2
                        || hy1
                        || tuic
                        || juicity
                        || masque
                        || trusttunnel
                        || (trojanKind && !"false".equalsIgnoreCase(opts.get("tls")));
        boolean insecure =
                isTruthy(opts.get("skip-cert-verify"))
                        || isTruthy(opts.get("allow-insecure"))
                        || isTruthy(opts.get("allow_insecure"))
                        || isTruthy(opts.get("allowinsecure"))
                        || isTruthy(opts.get("insecure"));
        String type;
        switch (kind) {
            case "ss":
            case "shadowsocks":
                type = "Shadowsocks";
                break;
            case "ssr":
            case "shadowsocksr":
                type = "ShadowsocksR";
                break;
            case "vmess":
                type = "VMess";
                break;
            case "vless":
                type = "VLESS";
                break;
            case "trojan":
            case "trojan-go":
                type = "Trojan";
                break;
            case "anytls":
                type = "AnyTLS";
                break;
            case "hysteria2":
            case "hy2":
                type = "Hysteria2";
                break;
            case "hysteria":
            case "hy":
                type = "Hysteria";
                break;
            case "tuic":
                type = "TUIC";
                break;
            case "juicity":
                type = "Juicity";
                break;
            case "masque":
                type = "MASQUE";
                break;
            case "brook":
                type = "Brook";
                break;
            case "relay":
            case "gost-relay":
                type = "Relay";
                break;
            case "snell":
                type = "Snell";
                break;
            case "socks5":
            case "socks5-tls":
                type = tls ? "SOCKS5-TLS" : "SOCKS5";
                break;
            case "http":
            case "https":
                type = tls ? "HTTPS" : "HTTP";
                break;
            case "http2":
                type = naive ? "NaiveProxy" : "HTTP2";
                break;
            case "http3":
                type = "HTTP3";
                break;
            case "naive":
            case "naiveproxy":
                type = http3 ? "HTTP3" : "NaiveProxy";
                break;
            case "ssh":
                type = "SSH";
                break;
            case "trusttunnel":
            case "tt":
                type = "TrustTunnel";
                break;
            case "sudoku":
                type = "Sudoku";
                break;
            default:
                throw new IllegalArgumentException();
        }

        Map<String, String> f = new LinkedHashMap<>();
        f.put("address", server);
        f.put("port", port);
        f.put("name", name);
        f.put("user", opts.getOrDefault("username", ""));
        f.put(
                "password",
                opts.getOrDefault("password", opts.getOrDefault("auth", opts.getOrDefault("psk", ""))));
        f.put("uuid", opts.getOrDefault("uuid", opts.getOrDefault("username", "")));
        f.put("aid", opts.getOrDefault("alterid", "0"));
        f.put(
                "method",
                opts.getOrDefault(
                        "encrypt-method",
                        opts.getOrDefault("method", opts.getOrDefault("cipher", "auto"))));
        String net;
        if (isTruthy(opts.get("ws"))) net = "ws";
        else if (isTruthy(opts.get("grpc"))) net = "grpc";
        else net = NodeLinks.normalizeTransport(opts.getOrDefault("network", "tcp"));
        f.put("network", net);
        f.put("security", tls ? "tls" : "none");
        if (insecure) f.put("insecure", "true");

        String sni = opts.getOrDefault("sni", opts.getOrDefault("peer", ""));
        if (sni.isEmpty() && tls && !server.equals(originalServer)) sni = originalServer;
        if (!sni.isEmpty()) f.put("sni", sni);

        String flow = opts.getOrDefault("flow", "");
        if (!flow.isEmpty()) f.put("flow", flow);
        String fp =
                opts.getOrDefault(
                        "client-fingerprint",
                        opts.getOrDefault("fingerprint", opts.getOrDefault("fp", "")));
        if (!fp.isEmpty()) f.put("fp", fp);
        String alpn = opts.getOrDefault("alpn", "");
        if (!alpn.isEmpty()) f.put("alpn", alpn);

        if (ssKind) {
            String stPass = opts.getOrDefault("shadow-tls-password", "");
            if (!plugin.isEmpty() || ssWsObfs || !stPass.isEmpty()) {
                Map<String, String> pOpts = new LinkedHashMap<>();
                String rawPOpts = opts.getOrDefault("plugin-opts", "").trim();
                if (!rawPOpts.isEmpty()) {
                    for (String tok : NodeLinks.splitSip003(rawPOpts)) {
                        String t = tok.trim();
                        if (t.isEmpty()) continue;
                        int peq = t.indexOf('=');
                        if (peq < 0) pOpts.put(t.toLowerCase(Locale.ROOT), "true");
                        else
                            pOpts.put(
                                    t.substring(0, peq).trim().toLowerCase(Locale.ROOT),
                                    t.substring(peq + 1).trim());
                    }
                }
                if (plugin.equals("v2ray-plugin") || ssWsObfs) {
                    String mode = pOpts.getOrDefault("mode", "websocket").toLowerCase(Locale.ROOT);
                    if (!mode.isEmpty() && !mode.equals("websocket") && !mode.equals("ws")) {
                        throw new IllegalArgumentException();
                    }
                    boolean ptls =
                            tls
                                    || (pOpts.containsKey("tls")
                                            && !"false".equalsIgnoreCase(pOpts.get("tls"))
                                            && !"0".equals(pOpts.get("tls")));
                    boolean pinsecure =
                            insecure
                                    || isTruthy(pOpts.get("skip-cert-verify"))
                                    || isTruthy(pOpts.get("insecure"));
                    f.put("plugin", "v2ray-plugin");
                    f.put("security", ptls ? "tls" : "none");
                    if (pinsecure) f.put("insecure", "true");
                    f.put(
                            "path",
                            pOpts.getOrDefault(
                                    "path",
                                    opts.getOrDefault(
                                            "obfs-uri", opts.getOrDefault("ws-path", "/"))));
                    String pHost =
                            pOpts.getOrDefault(
                                    "host",
                                    opts.getOrDefault("obfs-host", opts.getOrDefault("host", "")));
                    if (!pHost.isEmpty()) f.put("host", pHost);
                    String pSni = pOpts.getOrDefault("sni", sni.isEmpty() ? pHost : sni);
                    if (!pSni.isEmpty()) f.put("sni", pSni);
                    return NodeLinks.fromFields(type, f);
                }
                if (plugin.equals("shadow-tls")
                        || plugin.equals("shadowtls")
                        || !stPass.isEmpty()) {
                    String ver =
                            pOpts.getOrDefault(
                                            "version", opts.getOrDefault("shadow-tls-version", "3"))
                                    .trim();
                    if (!ver.isEmpty() && !ver.equals("3")) throw new IllegalArgumentException();
                    String pass =
                            pOpts.getOrDefault(
                                    "password", pOpts.getOrDefault("passwd", stPass));
                    String stSni =
                            pOpts.getOrDefault(
                                    "host",
                                    pOpts.getOrDefault(
                                            "sni",
                                            opts.getOrDefault("shadow-tls-sni", sni)));
                    f.put("plugin", "shadow-tls");
                    f.put("pluginPassword", pass);
                    if (!stSni.isEmpty()) f.put("sni", stSni);
                    return NodeLinks.fromFields(type, f);
                }
                throw new IllegalArgumentException();
            }
        }

        if (kind.equals("anytls")) {
            return NodeLinks.fromFields(type, f);
        }

        if (hy2) {
            String obfs = opts.getOrDefault("obfs", "");
            if (!obfs.isEmpty()) f.put("obfs", obfs);
            String obfsPass = opts.getOrDefault("obfs-password", "");
            if (!obfsPass.isEmpty()) f.put("obfsPassword", obfsPass);
            String mport = opts.getOrDefault("mport", opts.getOrDefault("ports", ""));
            if (!mport.isEmpty()) f.put("mport", mport);
            String hopInterval =
                    opts.getOrDefault("hop-interval", opts.getOrDefault("hop_interval", ""));
            if (!hopInterval.isEmpty()) f.put("hopInterval", hopInterval);
            return NodeLinks.fromFields(type, f);
        }

        if (tuic) {
            String udpMode =
                    opts.getOrDefault("udp-relay-mode", opts.getOrDefault("udp_relay_mode", ""));
            if (!udpMode.isEmpty()) f.put("udpRelayMode", udpMode);
            String hb =
                    opts.getOrDefault(
                            "heartbeat-interval", opts.getOrDefault("heartbeat_interval", ""));
            if (!hb.isEmpty()) f.put("heartbeatInterval", hb);
            return NodeLinks.fromFields(type, f);
        }

        if (juicity) {
            String pinned =
                    opts.getOrDefault(
                            "pinned-certchain-sha256",
                            opts.getOrDefault("pinned_certchain_sha256", ""));
            if (!pinned.isEmpty()) f.put("pinnedSha256", pinned);
            return NodeLinks.fromFields(type, f);
        }

        if (masque) {
            String path = opts.getOrDefault("uri-path", opts.getOrDefault("path", "/"));
            if (!path.isEmpty()) f.put("path", path);
            String ip = opts.getOrDefault("self-ip", opts.getOrDefault("ip", ""));
            String ipv6 = opts.getOrDefault("self-ip-v6", opts.getOrDefault("ipv6", ""));
            String local = ip.isEmpty() ? ipv6 : (ipv6.isEmpty() ? ip : ip + "," + ipv6);
            if (!local.isEmpty()) f.put("localAddress", local);
            String mtu = opts.getOrDefault("mtu", "");
            if (!mtu.isEmpty()) f.put("mtu", mtu);
            String privKey = opts.getOrDefault("private-key", opts.getOrDefault("private_key", ""));
            if (!privKey.isEmpty()) f.put("privateKey", privKey);
            String token = opts.getOrDefault("token", "");
            if (!token.isEmpty()) f.put("token", token);
            String pinned =
                    opts.getOrDefault("pinned-sha256", opts.getOrDefault("pinned-certchain-sha256", ""));
            if (!pinned.isEmpty()) f.put("pinnedSha256", pinned);
            return NodeLinks.fromFields(type, f);
        }

        if (hy1) {
            String up = opts.getOrDefault("up", opts.getOrDefault("up-mbps", opts.getOrDefault("upmbps", "10")));
            String down = opts.getOrDefault("down", opts.getOrDefault("down-mbps", opts.getOrDefault("downmbps", "50")));
            f.put("upMbps", up);
            f.put("downMbps", down);
            return NodeLinks.fromFields(type, f);
        }

        if (brook) {
            if (!net.equals("tcp") && !net.equals("ws")) throw new IllegalArgumentException();
            if (net.equals("ws")) {
                f.put("path", opts.getOrDefault("ws-path", opts.getOrDefault("path", "/ws")));
                String wsHeaders = opts.getOrDefault("ws-headers", "");
                String wsHost =
                        wsHeaders.isEmpty() ? opts.getOrDefault("host", "") : extractWsHost(wsHeaders);
                if (!wsHost.isEmpty()) f.put("host", wsHost);
            }
            return NodeLinks.fromFields(type, f);
        }

        if (ssr) {
            f.put("protocol", opts.getOrDefault("protocol", "origin"));
            String pp = opts.getOrDefault("protocol-param", opts.getOrDefault("protocol_param", ""));
            if (!pp.isEmpty()) f.put("protocolParam", pp);
            f.put("obfs", opts.getOrDefault("obfs", "plain"));
            String op = opts.getOrDefault("obfs-param", opts.getOrDefault("obfs_param", ""));
            if (!op.isEmpty()) f.put("obfsParam", op);
            return NodeLinks.fromFields(type, f);
        }

        if (relay) {
            if (!net.equals("tcp") && !net.equals("ws")) throw new IllegalArgumentException();
            if (net.equals("ws")) {
                f.put("path", opts.getOrDefault("ws-path", opts.getOrDefault("path", "/")));
                String wsHeaders = opts.getOrDefault("ws-headers", "");
                String wsHost =
                        wsHeaders.isEmpty() ? opts.getOrDefault("host", "") : extractWsHost(wsHeaders);
                if (!wsHost.isEmpty()) f.put("host", wsHost);
            }
            return NodeLinks.fromFields(type, f);
        }

        if (snell) {
            String ver = opts.getOrDefault("version", "3");
            f.put("version", ver);
            String cipher =
                    opts.getOrDefault(
                            "cipher",
                            opts.getOrDefault("encrypt-method", opts.getOrDefault("method", "")));
            f.put(
                    "method",
                    cipher.isEmpty()
                            ? ("1".equals(ver.trim()) ? "chacha20-ietf-poly1305" : "aes-128-gcm")
                            : cipher);
            return NodeLinks.fromFields(type, f);
        }

        if (http2 || http3 || naive) {
            if (http3) {
                String padding =
                        opts.getOrDefault(
                                "padding",
                                (kind.equals("naive") || kind.equals("naiveproxy")) ? "true" : "");
                if (!padding.isEmpty()) f.put("padding", padding);
            } else if (naive) {
                String padding = opts.getOrDefault("padding", "");
                if (!padding.isEmpty()) f.put("padding", padding);
            }
            return NodeLinks.fromFields(type, f);
        }

        if (ssh) {
            String privKey = opts.getOrDefault("private-key", opts.getOrDefault("privatekey", ""));
            if (!privKey.isEmpty()) f.put("sshPrivateKey", privKey);
            String pass =
                    opts.getOrDefault(
                            "private-key-passphrase",
                            opts.getOrDefault("passphrase", ""));
            if (!pass.isEmpty()) f.put("passphrase", pass);
            String hostKey = opts.getOrDefault("host-key", opts.getOrDefault("hostkey", ""));
            if (!hostKey.isEmpty()) f.put("hostKey", hostKey);
            String clientVer =
                    opts.getOrDefault("client-version", opts.getOrDefault("clientversion", ""));
            if (!clientVer.isEmpty()) f.put("clientVersion", clientVer);
            return NodeLinks.fromFields(type, f);
        }

        if (trusttunnel) {
            String ttNet =
                    opts.getOrDefault(
                            "proto",
                            opts.getOrDefault(
                                    "transport",
                                    opts.getOrDefault(
                                            "network",
                                            isTruthy(opts.get("quic")) ? "http3" : "http2")));
            String lower = ttNet.trim().toLowerCase(Locale.ROOT);
            f.put(
                    "network",
                    (lower.equals("h3") || lower.equals("quic") || lower.equals("http3"))
                            ? "http3"
                            : "http2");
            return NodeLinks.fromFields(type, f);
        }

        if (sudoku) {
            f.put(
                    "password",
                    opts.getOrDefault(
                            "key",
                            opts.getOrDefault("password", opts.getOrDefault("psk", ""))));
            f.put(
                    "method",
                    opts.getOrDefault(
                            "aead-method",
                            opts.getOrDefault(
                                    "aead",
                                    opts.getOrDefault(
                                            "cipher",
                                            opts.getOrDefault("method", "chacha20-poly1305")))));
            String tableType =
                    opts.getOrDefault(
                            "table-type",
                            opts.getOrDefault("table", "prefer_entropy"));
            if (!tableType.isEmpty()) f.put("tableType", tableType);
            String pure =
                    opts.getOrDefault(
                            "enable-pure-downlink",
                            opts.getOrDefault("pure-downlink", "true"));
            if (!pure.isEmpty()) f.put("pureDownlink", pure);
            String pMin = opts.getOrDefault("padding-min", "");
            if (!pMin.isEmpty()) f.put("paddingMin", pMin);
            String pMax = opts.getOrDefault("padding-max", "");
            if (!pMax.isEmpty()) f.put("paddingMax", pMax);
            String customTable = opts.getOrDefault("custom-table", "");
            if (!customTable.isEmpty()) f.put("customTable", customTable);
            String mask = opts.getOrDefault("http-mask", "true");
            if (!mask.isEmpty()) f.put("httpMask", mask);
            String maskHost = opts.getOrDefault("http-mask-host", "");
            if (!maskHost.isEmpty()) f.put("httpMaskHost", maskHost);
            String maskPath =
                    opts.getOrDefault(
                            "http-mask-path-root",
                            opts.getOrDefault("http-mask-path", ""));
            if (!maskPath.isEmpty()) f.put("httpMaskPath", maskPath);
            return NodeLinks.fromFields(type, f);
        }

        String pbk = opts.getOrDefault("public-key", opts.getOrDefault("pbk", ""));
        if (!pbk.isEmpty()) {
            if (!kind.equals("vless")) throw new IllegalArgumentException();
            f.put("security", "reality");
            f.put("pbk", pbk);
            f.put("sid", opts.getOrDefault("short-id", opts.getOrDefault("sid", "")));
        }

        boolean plainType =
                ssKind
                        || kind.equals("socks5")
                        || kind.equals("socks5-tls")
                        || kind.equals("http")
                        || kind.equals("https");
        if (!Set.of("tcp", "ws", "httpupgrade", "grpc", "xhttp").contains(net)
                || (plainType && !net.equals("tcp"))
                || (tls && ssKind)) {
            throw new IllegalArgumentException();
        }
        String encryption = opts.getOrDefault("encryption", "none");
        if (kind.equals("vless")) {
            if (!encryption.isEmpty() && !encryption.equalsIgnoreCase("none")) {
                f.put("encryption", encryption);
            }
        } else if (trojanKind) {
            if (!encryption.isEmpty() && !encryption.equalsIgnoreCase("none")) {
                f.put("encryption", encryption);
            } else {
                String ssMethod = opts.getOrDefault("ss-method", "").trim();
                if (!ssMethod.isEmpty()) {
                    f.put("ssMethod", ssMethod);
                    f.put("ssPassword", opts.getOrDefault("ss-password", ""));
                }
            }
            if (isTruthy(opts.get("mux")) || isTruthy(opts.get("h2mux"))) {
                f.put("h2mux", "true");
                if (isTruthy(opts.get("mux-padding")) || isTruthy(opts.get("mux_padding"))) {
                    f.put("muxPadding", "true");
                }
            }
        } else if (!"none".equals(encryption)) {
            throw new IllegalArgumentException();
        }

        if (net.equals("grpc")) {
            String sn =
                    opts.getOrDefault(
                            "grpc-service-name",
                            opts.getOrDefault("service-name", opts.getOrDefault("path", "")));
            if (!sn.isEmpty()) f.put("serviceName", sn);
            String host = opts.getOrDefault("host", opts.getOrDefault("authority", ""));
            if (!host.isEmpty()) f.put("host", host);
            String gmode = opts.getOrDefault("mode", "");
            if (!gmode.isEmpty()) f.put("mode", gmode);
        } else if (!net.equals("tcp")) {
            f.put("path", opts.getOrDefault("ws-path", opts.getOrDefault("path", "/")));
            String wsHeaders = opts.getOrDefault("ws-headers", "");
            String host = wsHeaders.isEmpty() ? opts.getOrDefault("host", "") : extractWsHost(wsHeaders);
            if (!host.isEmpty()) f.put("host", host);
        }
        return NodeLinks.fromFields(type, f);
    }

    private static List<String> splitCsv(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
                cur.append(c);
            } else if (c == ',' && !inQuotes) {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        out.add(cur.toString());
        return out;
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    private static boolean isTruthy(String value) {
        return value != null && ("true".equalsIgnoreCase(value.trim()) || "1".equals(value.trim()));
    }

    private static String extractWsHost(String rawHeaders) {
        String host = "";
        for (String item : rawHeaders.split("\\|")) {
            String h = item.trim();
            if (h.isEmpty()) continue;
            int colon = h.indexOf(':');
            if (colon <= 0) throw new IllegalArgumentException();
            String key = h.substring(0, colon).trim();
            if (!key.equalsIgnoreCase("host")) throw new IllegalArgumentException();
            host = h.substring(colon + 1).trim();
        }
        return host;
    }
}
