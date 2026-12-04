package dev.shadowicbm;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

final class NodeLinks {
    static final String[] SS_METHODS = {
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305"
    };
    static final String[] AEAD_METHODS = {
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305"
    };
    static final String[] SNELL_METHODS = {
        "aes-128-gcm",
        "chacha20-ietf-poly1305",
        "aes-256-gcm"
    };
    static final String[] SSR_METHODS = {
        "aes-256-cfb",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-ctr",
        "aes-128-ctr",
        "aes-192-ctr",
        "chacha20",
        "chacha20-ietf",
        "rc4-md5",
        "none"
    };
    static final String[] SSR_PROTOCOLS = {
        "origin",
        "auth_sha1_v4",
        "auth_aes128_md5",
        "auth_aes128_sha1"
    };
    static final String[] SSR_OBFS = {
        "plain",
        "http_simple",
        "http_post",
        "tls1.2_ticket_auth"
    };
    static final String[] SUDOKU_AEAD_METHODS = {
        "chacha20-poly1305",
        "aes-128-gcm",
        "none"
    };
    static final String[] SUDOKU_TABLE_TYPES = {
        "prefer_entropy",
        "prefer_ascii",
        "up_ascii_down_entropy",
        "up_entropy_down_ascii"
    };
    static final String[] TRANSPORTS = {"tcp", "ws", "httpupgrade", "grpc", "xhttp"};
    static final String[] TYPES = {
        "Subscribe",
        "Shadowsocks",
        "ShadowsocksR",
        "VMess",
        "VLESS",
        "Trojan",
        "AnyTLS",
        "Hysteria2",
        "Hysteria",
        "TUIC",
        "Juicity",
        "MASQUE",
        "Snell",
        "WireGuard",
        "Brook",
        "Relay",
        "SSH",
        "TrustTunnel",
        "Sudoku",
        "SOCKS5",
        "SOCKS5-TLS",
        "HTTP",
        "HTTPS",
        "HTTP2",
        "HTTP3",
        "NaiveProxy"
    };

    static boolean isChinese() {
        return "zh".equalsIgnoreCase(Locale.getDefault().getLanguage());
    }

    static String tr(String en, String zh) {
        return isChinese() ? zh : en;
    }

    static String encode(String text) {
        try {
            return URLEncoder.encode(text, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new AssertionError(e);
        }
    }

    static String decode(String value) {
        try {
            return URLDecoder.decode(value.replace("+", "%2B"), "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new AssertionError(e);
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid percent-encoding in share link", "分享链接的字符编码无效"));
        }
    }

    static String base64(String text) {
        try {
            return new String(
                    Base64.getDecoder().decode(text.trim().replace('-', '+').replace('_', '/')),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid Base64 encoding", "Base64 编码无效"));
        }
    }

    static String unwrapScanLink(String text) {
        if (text == null) return "";
        String t = text.trim();
        if (t.regionMatches(true, 0, "shadowrocket://add/", 0, 19)) {
            String inner = t.substring(19).trim();
            if (inner.regionMatches(true, 0, "sub%3A", 0, 6)
                    || inner.regionMatches(true, 0, "http%3A", 0, 7)
                    || inner.regionMatches(true, 0, "https%3A", 0, 8)) {
                return decode(inner);
            }
            return inner;
        }
        return t;
    }

    static String extractObfsHost(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        if (trimmed.startsWith("{")) {
            try {
                JsonObject obj = com.google.gson.JsonParser.parseString(trimmed).getAsJsonObject();
                if (obj.has("Host") && obj.get("Host").isJsonPrimitive()) {
                    return obj.get("Host").getAsString().trim();
                }
                if (obj.has("host") && obj.get("host").isJsonPrimitive()) {
                    return obj.get("host").getAsString().trim();
                }
            } catch (RuntimeException ignored) {
            }
        }
        return trimmed;
    }

    static IllegalArgumentException invalid(String message) {
        return new IllegalArgumentException(message);
    }

    static String host(String value) {
        String h = value.trim();
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        if (h.isEmpty() || h.matches(".*[\\s/@?#%\\[\\]].*"))
            throw invalid(tr("Enter a valid server address", "请填写有效的服务器地址"));
        try {
            String authority = h.contains(":") ? "[" + h + "]" : java.net.IDN.toASCII(h);
            if (URI.create("tcp://" + authority).getHost() == null) throw invalid("");
            return authority;
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Enter a valid server address", "请填写有效的服务器地址"));
        }
    }

    static int port(String value) {
        try {
            int p = Integer.parseInt(value.trim());
            if (p >= 1 && p <= 65535) return p;
        } catch (NumberFormatException ignored) {
        }
        throw invalid(tr("Port must be between 1 and 65535", "端口必须在 1 到 65535 之间"));
    }

    static String normalizeTransport(String raw) {
        String net = raw == null ? "tcp" : raw.trim().toLowerCase(Locale.ROOT);
        if (net.isEmpty() || net.equals("none") || net.equals("raw") || net.equals("original"))
            return "tcp";
        if (net.equals("websocket")) return "ws";
        if (net.equals("splithttp")) return "xhttp";
        return net;
    }

    private static void checkWgKey(String key, String labelEn, String labelZh) {
        String trimmed = key == null ? "" : key.trim();
        if (trimmed.isEmpty())
            throw invalid(tr("Enter WireGuard " + labelEn, "请填写 WireGuard " + labelZh));
        try {
            byte[] decoded = Base64.getDecoder().decode(trimmed.replace('-', '+').replace('_', '/'));
            if (decoded.length != 32)
                throw invalid(
                        tr(
                                "WireGuard " + labelEn + " must be 32-byte Base64",
                                "WireGuard " + labelZh + " 须为 32 字节 Base64"));
        } catch (IllegalArgumentException e) {
            throw invalid(
                    tr(
                            "Invalid WireGuard " + labelEn + " format",
                            "WireGuard " + labelZh + " 格式无效"));
        }
    }

    private static void checkSs2022Password(String method, String password) {
        if (!method.startsWith("2022-blake3-")) return;
        int expected = method.equals("2022-blake3-aes-128-gcm") ? 16 : 32;
        for (String part : password.split(":", -1)) {
            try {
                byte[] bytes = Base64.getDecoder().decode(part.trim());
                if (bytes.length != expected) {
                    throw invalid(
                            tr(
                                    method + " key must be " + expected + "-byte Base64",
                                    method + " 密钥长度须为 " + expected + " 字节 Base64"));
                }
            } catch (IllegalArgumentException e) {
                throw invalid(
                        tr(
                                method + " key must be valid Base64",
                                method + " 密钥须为有效 Base64"));
            }
        }
    }

    private static JsonArray parseReserved(String raw) {
        String text = raw == null ? "" : raw.trim();
        if (text.isEmpty()) return null;
        JsonArray arr = new JsonArray();
        if (text.contains(",")) {
            String[] parts = text.split(",", -1);
            if (parts.length != 3)
                throw invalid(
                        tr(
                                "WireGuard Reserved must be 3 integers from 0 to 255",
                                "WireGuard Reserved 须为 3 个 0-255 的整数"));
            for (String p : parts) {
                try {
                    int b = Integer.parseInt(p.trim());
                    if (b < 0 || b > 255) throw new NumberFormatException();
                    arr.add(b);
                } catch (NumberFormatException e) {
                    throw invalid(
                            tr(
                                    "WireGuard Reserved must be 3 integers from 0 to 255",
                                    "WireGuard Reserved 须为 3 个 0-255 的整数"));
                }
            }
            return arr;
        }
        try {
            byte[] bytes = Base64.getDecoder().decode(text.replace('-', '+').replace('_', '/'));
            if (bytes.length != 3)
                throw invalid(
                        tr(
                                "WireGuard Reserved Base64 must be 3 bytes",
                                "WireGuard Reserved Base64 须为 3 字节"));
            for (byte b : bytes) arr.add(b & 0xff);
            return arr;
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid WireGuard Reserved format", "WireGuard Reserved 格式无效"));
        }
    }

    static boolean isTruthyFlag(String raw) {
        if (raw == null) return false;
        String v = raw.trim().toLowerCase(Locale.ROOT);
        return v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("是");
    }

    static boolean parseInsecure(Map<String, String> query) {
        boolean insecure = false;
        for (Map.Entry<String, String> entry : query.entrySet()) {
            String k = entry.getKey().toLowerCase(Locale.ROOT);
            if (k.equals("insecure")
                    || k.equals("allowinsecure")
                    || k.equals("allow_insecure")
                    || k.equals("allow-insecure")
                    || k.equals("skip-cert-verify")) {
                String v = entry.getValue().trim().toLowerCase(Locale.ROOT);
                if (v.equals("1") || v.equals("true")) {
                    insecure = true;
                } else if (!v.isEmpty() && !v.equals("0") && !v.equals("false")) {
                    throw invalid(
                            tr(
                                    "Certificate verification flag must be 0/1 or true/false",
                                    "跳过证书验证参数须为 0/1 或 true/false"));
                }
            }
        }
        return insecure;
    }

    static String normalizeHoppingPorts(String raw) {
        String text = raw == null ? "" : raw.trim().replace('/', ',');
        if (text.isEmpty()) return "";
        String[] parts = text.split(",", -1);
        StringBuilder out = new StringBuilder();
        for (String part : parts) {
            String item = part.trim();
            if (item.isEmpty()) {
                throw invalid(
                        tr(
                                "Invalid Hysteria2 port hopping range",
                                "Hysteria2 端口跳跃范围格式无效"));
            }
            int dash = item.indexOf('-');
            try {
                if (dash < 0) {
                    int p = Integer.parseInt(item);
                    if (p < 1 || p > 65535) throw new NumberFormatException();
                    if (out.length() > 0) out.append(',');
                    out.append(p);
                } else {
                    if (item.indexOf('-', dash + 1) >= 0) throw new NumberFormatException();
                    int start = Integer.parseInt(item.substring(0, dash).trim());
                    int end = Integer.parseInt(item.substring(dash + 1).trim());
                    if (start < 1 || end > 65535 || end < start) throw new NumberFormatException();
                    if (out.length() > 0) out.append(',');
                    out.append(start).append('-').append(end);
                }
            } catch (NumberFormatException e) {
                throw invalid(
                        tr(
                                "Hysteria2 port hopping must use ports or start-end ranges in 1-65535",
                                "Hysteria2 端口跳跃须为 1-65535 的端口或起始-结束范围"));
            }
        }
        return out.toString();
    }

    static Long parseHopInterval(String raw) {
        String text = raw == null ? "" : raw.trim();
        if (text.isEmpty()) return null;
        if (text.endsWith("s") || text.endsWith("S")) {
            text = text.substring(0, text.length() - 1).trim();
        }
        try {
            long secs = Long.parseLong(text);
            if (secs < 5 || secs > 86400) throw new NumberFormatException();
            return secs;
        } catch (NumberFormatException e) {
            throw invalid(
                    tr(
                            "Hysteria2 hop interval must be at least 5 seconds",
                            "Hysteria2 端口跳跃间隔须不少于 5 秒"));
        }
    }

    static String normalizeVlessEncryption(String raw) {
        String text = raw == null ? "" : raw.trim();
        if (text.isEmpty() || text.equalsIgnoreCase("none")) return "";
        if (text.chars().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c))) {
            throw invalid(tr("Unsupported VLESS encryption method", "暂不支持此 VLESS 加密方式"));
        }
        String[] parts = text.split("\\.", -1);
        if (parts.length < 4
                || !parts[0].equals("mlkem768x25519plus")
                || !Set.of("native", "xorpub", "random").contains(parts[1])) {
            throw invalid(tr("Unsupported VLESS encryption method", "暂不支持此 VLESS 加密方式"));
        }
        for (String p : parts) {
            if (p.isEmpty()) {
                throw invalid(tr("Unsupported VLESS encryption method", "暂不支持此 VLESS 加密方式"));
            }
        }
        return text;
    }

    static String escapeSip003(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == ';') sb.append('\\');
            sb.append(c);
        }
        return sb.toString();
    }

    static java.util.List<String> splitSip003(String raw) {
        java.util.List<String> parts = new java.util.ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean escaped = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (escaped) {
                cur.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == ';') {
                parts.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        if (escaped) cur.append('\\');
        parts.add(cur.toString());
        return parts;
    }

    static JsonObject parseTrojanShadowsocks(String raw) {
        String text = raw == null ? "" : raw.trim();
        if (text.isEmpty() || text.equalsIgnoreCase("none")) return null;
        if (!text.regionMatches(true, 0, "ss;", 0, 3)) {
            throw invalid(
                    tr(
                            "Unsupported Trojan encryption format (expected ss;<cipher>:<password>)",
                            "不支持此 Trojan 加密格式（应为 ss;<加密方式>:<密码>）"));
        }
        String rest = text.substring(3);
        int sep = rest.indexOf(':');
        if (sep < 0) sep = rest.indexOf(';');
        if (sep <= 0 || sep == rest.length() - 1) {
            throw invalid(
                    tr(
                            "Trojan-Go Shadowsocks encryption requires cipher and password",
                            "Trojan-Go Shadowsocks 加密须包含加密方式和密码"));
        }
        String cipher = rest.substring(0, sep).trim().toLowerCase(Locale.ROOT);
        String pass = rest.substring(sep + 1);
        if (!java.util.Arrays.asList(AEAD_METHODS).contains(cipher)) {
            throw invalid(
                    tr(
                            "Trojan-Go Shadowsocks only supports AEAD ciphers (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)",
                            "Trojan-Go Shadowsocks 仅支持 AEAD 加密（aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305）"));
        }
        if (pass.isEmpty()) {
            throw invalid(
                    tr(
                            "Enter Trojan-Go Shadowsocks password",
                            "请填写 Trojan-Go Shadowsocks 密码"));
        }
        JsonObject ss = new JsonObject();
        ss.addProperty("cipher", cipher);
        ss.addProperty("password", pass);
        return ss;
    }

    private static boolean parseOptionalBool(Map<String, String> q, String... keys) {
        for (String key : keys) {
            if (!q.containsKey(key)) continue;
            String v = q.get(key).trim().toLowerCase(Locale.ROOT);
            if (v.isEmpty() || v.equals("0") || v.equals("false")) return false;
            if (v.equals("1") || v.equals("true")) return true;
            throw invalid(
                    tr(
                            "Parameter " + key + " must be 0/1 or true/false",
                            key + " 参数须为 0/1 或 true/false"));
        }
        return false;
    }

    static String fromFields(String type, Map<String, String> fields) {
        String server = host(fields.getOrDefault("address", ""));
        int port = port(fields.getOrDefault("port", ""));
        String name = fields.getOrDefault("name", "");
        String user = fields.getOrDefault("user", ""),
                password = fields.getOrDefault("password", "");
        boolean insecure = isTruthyFlag(fields.get("insecure"));
        String mode =
                fields.getOrDefault(
                        "security",
                        Set.of(
                                        "VLESS",
                                        "Trojan",
                                        "AnyTLS",
                                        "HTTPS",
                                        "HTTP2",
                                        "HTTP3",
                                        "NaiveProxy",
                                        "SOCKS5-TLS",
                                        "Hysteria2",
                                        "Hysteria",
                                        "TUIC",
                                        "Juicity",
                                        "MASQUE",
                                        "TrustTunnel")
                                        .contains(type)
                                ? "tls"
                                : "none");
        String net = normalizeTransport(fields.getOrDefault("network", "tcp"));
        if (type.equals("VMess")) {
            JsonObject data = new JsonObject();
            data.addProperty("add", server.replace("[", "").replace("]", ""));
            data.addProperty("port", port);
            data.addProperty("ps", name);
            data.addProperty("id", fields.getOrDefault("uuid", ""));
            data.addProperty("net", net);
            data.addProperty("tls", mode);
            data.addProperty("scy", fields.getOrDefault("method", "auto"));
            if (net.equals("grpc")) {
                String sn = fields.getOrDefault("serviceName", fields.getOrDefault("path", ""));
                if (!sn.isEmpty()) data.addProperty("path", sn);
                String gmode = fields.getOrDefault("mode", "").trim().toLowerCase(Locale.ROOT);
                if (gmode.equals("multi")) data.addProperty("type", "multi");
            } else if (!fields.getOrDefault("path", "").isEmpty()) {
                data.addProperty("path", fields.get("path"));
            }
            for (String key : new String[] {"host", "sni", "fp", "alpn", "aid"})
                if (!fields.getOrDefault(key, "").isEmpty()) data.addProperty(key, fields.get(key));
            if (mode.equals("tls") && insecure) data.addProperty("allowInsecure", 1);
            return VmessNode.share(data);
        }
        if (type.equals("ShadowsocksR")) {
            String method = fields.getOrDefault("method", SSR_METHODS[0]).trim().toLowerCase(Locale.ROOT);
            String ssrProto = normalizeSsrOption(fields.getOrDefault("protocol", "origin"));
            String ssrObfs = normalizeSsrOption(fields.getOrDefault("obfs", "plain"));
            if (!java.util.Arrays.asList(SSR_METHODS).contains(method)) {
                throw invalid(tr("Unsupported SSR cipher", "暂不支持此 SSR 加密方式"));
            }
            if (!java.util.Arrays.asList(SSR_PROTOCOLS).contains(ssrProto)) {
                throw invalid(tr("Unsupported SSR protocol", "暂不支持此 SSR 协议"));
            }
            if (!java.util.Arrays.asList(SSR_OBFS).contains(ssrObfs)) {
                throw invalid(tr("Unsupported SSR obfs", "暂不支持此 SSR 混淆"));
            }
            if (password.isEmpty()) {
                throw invalid(tr("Enter SSR password", "请填写 SSR 密码"));
            }
            String passB64 = b64Url(password);
            StringBuilder raw =
                    new StringBuilder()
                            .append(server.replace("[", "").replace("]", ""))
                            .append(':')
                            .append(port)
                            .append(':')
                            .append(ssrProto)
                            .append(':')
                            .append(method)
                            .append(':')
                            .append(ssrObfs)
                            .append(':')
                            .append(passB64)
                            .append("/?");
            boolean firstParam = true;
            String obfsParam = fields.getOrDefault("obfsParam", "").trim();
            if (!obfsParam.isEmpty()) {
                raw.append("obfsparam=").append(b64Url(obfsParam));
                firstParam = false;
            }
            String protoParam = fields.getOrDefault("protocolParam", "").trim();
            if (!protoParam.isEmpty()) {
                if (!firstParam) raw.append('&');
                raw.append("protoparam=").append(b64Url(protoParam));
                firstParam = false;
            }
            if (!name.isEmpty()) {
                if (!firstParam) raw.append('&');
                raw.append("remarks=").append(b64Url(name));
            }
            return "ssr://" + b64Url(raw.toString());
        }
        String scheme = type.toLowerCase(Locale.ROOT);
        String auth;
        Map<String, String> query = new LinkedHashMap<>();
        if (type.equals("Shadowsocks")) {
            scheme = "ss";
            String credentials = fields.getOrDefault("method", SS_METHODS[0]) + ":" + password;
            auth =
                    Base64.getUrlEncoder()
                                    .withoutPadding()
                                    .encodeToString(credentials.getBytes(StandardCharsets.UTF_8))
                            + "@";
            String plugin = fields.getOrDefault("plugin", "none").trim().toLowerCase(Locale.ROOT);
            if (plugin.equals("v2ray-plugin")) {
                StringBuilder spec = new StringBuilder("v2ray-plugin;mode=websocket");
                if (mode.equals("tls")) spec.append(";tls");
                String path = fields.getOrDefault("path", "/").trim();
                if (!path.isEmpty() && !path.equals("/")) {
                    spec.append(";path=").append(escapeSip003(path));
                }
                String host = fields.getOrDefault("host", "").trim();
                if (!host.isEmpty()) spec.append(";host=").append(escapeSip003(host));
                if (mode.equals("tls")) {
                    String sni = fields.getOrDefault("sni", "").trim();
                    if (!sni.isEmpty() && !sni.equals(host)) {
                        spec.append(";sni=").append(escapeSip003(sni));
                    }
                    if (insecure) spec.append(";skip-cert-verify=true");
                }
                query.put("plugin", spec.toString());
            } else if (plugin.equals("shadow-tls") || plugin.equals("shadowtls")) {
                String pluginPass = fields.getOrDefault("pluginPassword", "").trim();
                if (pluginPass.isEmpty()) {
                    throw invalid(tr("Enter ShadowTLS password", "请填写 ShadowTLS 密码"));
                }
                StringBuilder spec = new StringBuilder("shadow-tls");
                String sni = fields.getOrDefault("sni", "").trim();
                if (!sni.isEmpty()) spec.append(";host=").append(escapeSip003(sni));
                spec.append(";password=").append(escapeSip003(pluginPass));
                spec.append(";version=3");
                query.put("plugin", spec.toString());
            } else if (!plugin.isEmpty() && !plugin.equals("none")) {
                throw invalid(
                        tr(
                                "Unsupported Shadowsocks plugin: " + plugin,
                                "暂不支持此 Shadowsocks 插件：" + plugin));
            }
        } else if (type.equals("VLESS") || type.equals("Trojan")) {
            auth = encode(type.equals("VLESS") ? fields.getOrDefault("uuid", "") : password) + "@";
            query.put("security", mode);
            query.put("type", net);
            if (type.equals("VLESS")) {
                String enc = normalizeVlessEncryption(fields.get("encryption"));
                if (!enc.isEmpty()) query.put("encryption", enc);
            } else {
                String ssMethod =
                        fields.getOrDefault("ssMethod", "none").trim().toLowerCase(Locale.ROOT);
                if (!ssMethod.isEmpty() && !ssMethod.equals("none")) {
                    String ssPass = fields.getOrDefault("ssPassword", "");
                    String enc = "ss;" + ssMethod + ":" + ssPass;
                    parseTrojanShadowsocks(enc);
                    query.put("encryption", enc);
                } else {
                    String rawEnc = fields.getOrDefault("encryption", "").trim();
                    if (!rawEnc.isEmpty() && !rawEnc.equalsIgnoreCase("none")) {
                        parseTrojanShadowsocks(rawEnc);
                        query.put("encryption", rawEnc);
                    }
                }
                if (isTruthyFlag(fields.get("h2mux"))) {
                    query.put("mux", "1");
                    if (isTruthyFlag(fields.get("muxPadding"))) query.put("mux-padding", "1");
                }
            }
            for (String key :
                    new String[] {
                        "sni", "fp", "pbk", "sid", "flow", "alpn", "path", "host", "serviceName", "mode"
                    }) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()
                        && !(key.equals("flow") && (value.equals("无") || value.equals("none")))
                        && !(key.equals("mode") && net.equals("grpc") && value.equals("gun")))
                    query.put(key, value);
            }
            if (mode.equals("tls") && insecure) query.put("insecure", "1");
        } else if (type.equals("AnyTLS")) {
            scheme = "anytls";
            auth = encode(password) + "@";
            for (String key : new String[] {"sni", "fp", "alpn"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("Hysteria2")) {
            scheme = "hysteria2";
            auth = encode(password) + "@";
            String sni = fields.getOrDefault("sni", "");
            if (!sni.isEmpty()) query.put("sni", sni);
            String obfs = fields.getOrDefault("obfs", "none").trim();
            if (obfs.equalsIgnoreCase("salamander")) {
                query.put("obfs", "salamander");
                String obfsPass = fields.getOrDefault("obfsPassword", "");
                if (!obfsPass.isEmpty()) query.put("obfs-password", obfsPass);
            }
            String mport = normalizeHoppingPorts(fields.get("mport"));
            if (!mport.isEmpty()) {
                query.put("mport", mport);
                Long hopInterval = parseHopInterval(fields.get("hopInterval"));
                if (hopInterval != null) query.put("hop-interval", String.valueOf(hopInterval));
            }
            for (String key : new String[] {"fp", "alpn"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("TUIC")) {
            scheme = "tuic";
            String uuid = fields.getOrDefault("uuid", "").trim();
            auth = encode(uuid) + ":" + encode(password) + "@";
            String sni = fields.getOrDefault("sni", "");
            if (!sni.isEmpty()) query.put("sni", sni);
            String alpn = fields.getOrDefault("alpn", "");
            if (!alpn.isEmpty()) query.put("alpn", alpn);
            String udpMode = fields.getOrDefault("udpRelayMode", "native").trim().toLowerCase(Locale.ROOT);
            if (!udpMode.isEmpty() && !udpMode.equals("native")) {
                query.put("udp_relay_mode", udpMode);
            }
            String hb = fields.getOrDefault("heartbeatInterval", "").trim();
            if (!hb.isEmpty() && !hb.equals("10")) query.put("heartbeat_interval", hb);
            String fp = fields.getOrDefault("fp", "");
            if (!fp.isEmpty()) query.put("fp", fp);
            if (insecure) query.put("allow_insecure", "1");
        } else if (type.equals("Juicity")) {
            scheme = "juicity";
            String uuid = fields.getOrDefault("uuid", "").trim();
            auth = encode(uuid) + ":" + encode(password) + "@";
            String sni = fields.getOrDefault("sni", "");
            if (!sni.isEmpty()) query.put("sni", sni);
            String alpn = fields.getOrDefault("alpn", "");
            if (!alpn.isEmpty()) query.put("alpn", alpn);
            String pinned = normalizePinnedSha256(fields.get("pinnedSha256"));
            if (!pinned.isEmpty()) query.put("pinned_certchain_sha256", pinned);
            if (insecure) query.put("allow_insecure", "1");
        } else if (type.equals("MASQUE")) {
            scheme = "masque";
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            String path = fields.getOrDefault("path", "/").trim();
            if (!path.isEmpty() && !path.equals("/")) query.put("path", path);
            String sni = fields.getOrDefault("sni", "").trim();
            if (!sni.isEmpty()) query.put("sni", sni);
            String alpn = fields.getOrDefault("alpn", "").trim();
            if (!alpn.isEmpty()) query.put("alpn", alpn);
            String localAddr = fields.getOrDefault("localAddress", "172.16.0.2/32").trim();
            if (!localAddr.isEmpty()) query.put("address", localAddr);
            String mtu = fields.getOrDefault("mtu", "1280").trim();
            if (!mtu.isEmpty() && !mtu.equals("1280")) query.put("mtu", mtu);
            String token = fields.getOrDefault("token", "").trim();
            if (!token.isEmpty()) query.put("token", token);
            String clientKey = fields.getOrDefault("privateKey", "").trim();
            if (!clientKey.isEmpty()) query.put("private_key", clientKey);
            String pinned = normalizePinnedSha256(fields.get("pinnedSha256"));
            if (!pinned.isEmpty()) query.put("pinned_sha256", pinned);
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("Hysteria")) {
            scheme = "hysteria";
            auth = "";
            if (!password.isEmpty()) query.put("auth", password);
            String up = fields.getOrDefault("upMbps", "10").trim();
            if (!up.isEmpty()) query.put("upmbps", up);
            String down = fields.getOrDefault("downMbps", "50").trim();
            if (!down.isEmpty()) query.put("downmbps", down);
            String sni = fields.getOrDefault("sni", "").trim();
            if (!sni.isEmpty()) query.put("peer", sni);
            String alpn = fields.getOrDefault("alpn", "").trim();
            if (!alpn.isEmpty()) query.put("alpn", alpn);
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("Brook")) {
            boolean useWs = net.equals("ws");
            boolean useTls = mode.equals("tls");
            if (!net.equals("tcp") && !useWs) {
                throw invalid(
                        tr(
                                "Brook only supports TCP and WebSocket transports",
                                "Brook 仅支持 TCP 和 WebSocket 传输方式"));
            }
            if (!useWs && useTls) {
                throw invalid(
                        tr(
                                "Brook TLS requires WebSocket transport",
                                "Brook 的 TLS 传输需要配合 WebSocket 使用"));
            }
            if (password.isEmpty()) {
                throw invalid(tr("Enter Brook password", "请填写 Brook 密码"));
            }
            scheme = useWs ? (useTls ? "brook+wss" : "brook+ws") : "brook";
            auth = encode(password) + "@";
            if (useWs) {
                String path = fields.getOrDefault("path", "/ws").trim();
                if (!path.isEmpty()) query.put("path", path);
                String host = fields.getOrDefault("host", "").trim();
                if (!host.isEmpty()) query.put("host", host);
            }
            if (useTls) {
                String sni = fields.getOrDefault("sni", "").trim();
                if (!sni.isEmpty()) query.put("sni", sni);
                if (insecure) query.put("insecure", "1");
            }
        } else if (type.equals("Relay")) {
            boolean useWs = net.equals("ws");
            boolean useTls = mode.equals("tls");
            if (!net.equals("tcp") && !useWs) {
                throw invalid(
                        tr(
                                "Relay only supports TCP and WebSocket transports",
                                "Relay 仅支持 TCP 和 WebSocket 传输方式"));
            }
            scheme = useWs ? (useTls ? "relay+wss" : "relay+ws") : (useTls ? "relay+tls" : "relay");
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            if (useWs) {
                String path = fields.getOrDefault("path", "/").trim();
                if (!path.isEmpty() && !path.equals("/")) query.put("path", path);
                String host = fields.getOrDefault("host", "").trim();
                if (!host.isEmpty()) query.put("host", host);
            }
            if (useTls) {
                String sni = fields.getOrDefault("sni", "").trim();
                if (!sni.isEmpty()) query.put("sni", sni);
                String alpn = fields.getOrDefault("alpn", "").trim();
                if (!alpn.isEmpty()) query.put("alpn", alpn);
                if (insecure) query.put("insecure", "1");
            }
        } else if (type.equals("Snell")) {
            scheme = "snell";
            auth = encode(password) + "@";
            String cipher = fields.getOrDefault("method", SNELL_METHODS[0]).trim();
            if (cipher.isEmpty() || cipher.equalsIgnoreCase("auto")) cipher = SNELL_METHODS[0];
            query.put("cipher", cipher);
            String ver = fields.getOrDefault("version", "3").trim();
            query.put("version", ver.isEmpty() ? "3" : ver);
        } else if (type.equals("HTTP2")) {
            scheme = "http2";
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            for (String key : new String[] {"sni", "alpn", "fp"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("HTTP3")) {
            scheme = "http3";
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            for (String key : new String[] {"sni", "alpn", "fp"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            if (isTruthyFlag(fields.get("padding"))) query.put("padding", "1");
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("NaiveProxy")) {
            scheme = "naive+https";
            if (user.isEmpty() || password.isEmpty())
                throw invalid(
                        tr(
                                "NaiveProxy requires username and password",
                                "NaiveProxy 需要填写用户名和密码"));
            auth = encode(user) + ":" + encode(password) + "@";
            for (String key : new String[] {"sni", "alpn", "fp"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            String pad = fields.getOrDefault("padding", "true").trim().toLowerCase(Locale.ROOT);
            if (pad.equals("false") || pad.equals("0") || pad.equals("no") || pad.equals("否")) {
                query.put("padding", "0");
            }
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("WireGuard")) {
            scheme = "wireguard";
            auth = encode(fields.getOrDefault("privateKey", "").trim()) + "@";
            if (!fields.getOrDefault("publicKey", "").trim().isEmpty())
                query.put("publickey", fields.get("publicKey").trim());
            String localAddr = fields.getOrDefault("localAddress", "172.16.0.2/32").trim();
            if (!localAddr.isEmpty()) query.put("address", localAddr);
            String psk = fields.getOrDefault("presharedKey", "").trim();
            if (!psk.isEmpty()) query.put("presharedkey", psk);
            String reserved = fields.getOrDefault("reserved", "").trim();
            if (!reserved.isEmpty()) query.put("reserved", reserved);
            String mtu = fields.getOrDefault("mtu", "1280").trim();
            if (!mtu.isEmpty()) query.put("mtu", mtu);
        } else if (type.equals("SSH")) {
            scheme = "ssh";
            if (user.isEmpty()) throw invalid(tr("Enter SSH username", "请填写 SSH 用户名"));
            String sshKey = fields.getOrDefault("sshPrivateKey", "").trim();
            if (password.isEmpty() && sshKey.isEmpty()) {
                throw invalid(
                        tr(
                                "Enter SSH password or private key",
                                "请填写 SSH 密码或私钥"));
            }
            auth = password.isEmpty() ? encode(user) + "@" : encode(user) + ":" + encode(password) + "@";
            if (!sshKey.isEmpty()) query.put("private_key", sshKey);
            String pass = fields.getOrDefault("passphrase", "");
            if (!pass.isEmpty()) query.put("passphrase", pass);
            String hostKey = fields.getOrDefault("hostKey", "").trim();
            if (!hostKey.isEmpty()) query.put("host_key", hostKey);
            String clientVer = fields.getOrDefault("clientVersion", "").trim();
            if (!clientVer.isEmpty()) query.put("client_version", clientVer);
        } else if (type.equals("TrustTunnel")) {
            scheme = "trusttunnel";
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            String ttNet = fields.getOrDefault("network", "http2").trim().toLowerCase(Locale.ROOT);
            if (ttNet.equals("h3") || ttNet.equals("quic") || ttNet.equals("http3")) {
                query.put("proto", "http3");
            }
            for (String key : new String[] {"sni", "alpn", "fp"}) {
                String value = fields.getOrDefault(key, "");
                if (!value.isEmpty()) query.put(key, value);
            }
            if (insecure) query.put("insecure", "1");
        } else if (type.equals("Sudoku")) {
            scheme = "sudoku";
            String key = fields.getOrDefault("password", fields.getOrDefault("key", "")).trim();
            if (key.isEmpty()) throw invalid(tr("Enter Sudoku key", "请填写 Sudoku 密钥"));
            auth = encode(key) + "@";
            String aead = normalizeSudokuAead(fields.getOrDefault("method", SUDOKU_AEAD_METHODS[0]));
            query.put("aead", aead);
            String tableType = normalizeSudokuTableType(fields.getOrDefault("tableType", SUDOKU_TABLE_TYPES[0]));
            query.put("table_type", tableType);
            String pureRaw = fields.getOrDefault("pureDownlink", "true").trim();
            boolean pure = !pureRaw.equalsIgnoreCase("false")
                    && !pureRaw.equals("0")
                    && !pureRaw.equals("否");
            query.put("pure_downlink", pure ? "1" : "0");
            String maskRaw = fields.getOrDefault("httpMask", "true").trim();
            boolean mask = !maskRaw.equalsIgnoreCase("false")
                    && !maskRaw.equals("0")
                    && !maskRaw.equals("否");
            query.put("http_mask", mask ? "1" : "0");
            String pMin = fields.getOrDefault("paddingMin", "5").trim();
            if (!pMin.isEmpty() && !pMin.equals("5")) query.put("padding_min", pMin);
            String pMax = fields.getOrDefault("paddingMax", "15").trim();
            if (!pMax.isEmpty() && !pMax.equals("15")) query.put("padding_max", pMax);
            String customTable = fields.getOrDefault("customTable", "").trim();
            if (!customTable.isEmpty()) query.put("custom_table", customTable);
            String maskHost = fields.getOrDefault("httpMaskHost", "").trim();
            if (!maskHost.isEmpty()) query.put("http_mask_host", maskHost);
            String maskPath = fields.getOrDefault("httpMaskPath", "").trim();
            if (!maskPath.isEmpty()) query.put("http_mask_path", maskPath);
        } else if (type.equals("SOCKS5")
                || type.equals("SOCKS5-TLS")
                || type.equals("HTTP")
                || type.equals("HTTPS")) {
            if (type.equals("SOCKS5-TLS")) scheme = "socks5+tls";
            if (user.isEmpty() && !password.isEmpty())
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            auth = user.isEmpty() ? "" : encode(user) + ":" + encode(password) + "@";
            if (type.equals("HTTPS") || type.equals("SOCKS5-TLS")) {
                if (!fields.getOrDefault("sni", "").isEmpty()) {
                    query.put("sni", fields.get("sni"));
                }
                if (insecure) query.put("insecure", "1");
            }
        } else throw invalid(tr("Unsupported node type", "不支持的节点类型"));
        StringBuilder link =
                new StringBuilder(scheme)
                        .append("://")
                        .append(auth)
                        .append(server)
                        .append(':')
                        .append(port);
        boolean first = true;
        for (Map.Entry<String, String> q : query.entrySet()) {
            link.append(first ? '?' : '&')
                    .append(q.getKey())
                    .append('=')
                    .append(encode(q.getValue()));
            first = false;
        }
        if (!name.isEmpty()) link.append('#').append(encode(name));
        return link.toString();
    }

    static ProxyNode parse(String text) {
        text = unwrapScanLink(text).trim();
        int sep = text.indexOf("://");
        if (sep <= 0) throw invalid(tr("Enter a node share link", "请输入节点分享链接"));
        String scheme = text.substring(0, sep).toLowerCase(Locale.ROOT);
        if (!Set.of(
                        "ss",
                        "ssr",
                        "vless",
                        "trojan",
                        "trojan-go",
                        "anytls",
                        "hysteria2",
                        "hy2",
                        "hysteria",
                        "hy",
                        "tuic",
                        "juicity",
                        "masque",
                        "snell",
                        "wireguard",
                        "wg",
                        "brook",
                        "brook+ws",
                        "brook+wss",
                        "relay",
                        "relay+tls",
                        "relay+ws",
                        "relay+wss",
                        "ssh",
                        "trusttunnel",
                        "tt",
                        "sudoku",
                        "socks",
                        "socks5",
                        "socks5+tls",
                        "socks+tls",
                        "http",
                        "https",
                        "http2",
                        "http3",
                        "naive",
                        "naive+https",
                        "naive+quic")
                .contains(scheme)) throw invalid(tr("Unsupported node protocol", "不支持此节点协议"));
        if (scheme.equals("ssr")) {
            return parseSsr(text);
        }
        if (scheme.equals("sudoku")) {
            String withoutScheme = text.substring(sep + 3);
            int hash = withoutScheme.indexOf('#');
            String body = hash >= 0 ? withoutScheme.substring(0, hash) : withoutScheme;
            if (!body.contains("@") && !body.contains(":")) {
                return parseSudokuShortLink(text);
            }
        }
        if (scheme.equals("brook")
                && (text.regionMatches(true, 8, "server?", 0, 7)
                        || text.regionMatches(true, 8, "wsserver?", 0, 9)
                        || text.regionMatches(true, 8, "wssserver?", 0, 10))) {
            return parseOfficialBrook(text);
        }
        URI uri;
        boolean shadowrocketBase64 = false;
        try {
            String normalized = text;
            if (scheme.equals("ss")) {
                String[] parts = text.substring(sep + 3).split("#", 2);
                if (!parts[0].contains("@")) {
                    String legacy = base64(parts[0]);
                    int at = legacy.lastIndexOf('@');
                    if (at < 1) throw invalid("");
                    String credentials =
                            Base64.getUrlEncoder()
                                    .withoutPadding()
                                    .encodeToString(
                                            legacy.substring(0, at)
                                                    .getBytes(StandardCharsets.UTF_8));
                    normalized =
                            "ss://"
                                    + credentials
                                    + legacy.substring(at)
                                    + (parts.length == 2 ? "#" + parts[1] : "");
                }
            } else if (scheme.equals("vless")) {
                String rest = text.substring(sep + 3);
                int qIdx = rest.indexOf('?');
                int hIdx = rest.indexOf('#');
                int cut =
                        qIdx >= 0 && hIdx >= 0
                                ? Math.min(qIdx, hIdx)
                                : (qIdx >= 0 ? qIdx : hIdx);
                String authorityPart = cut >= 0 ? rest.substring(0, cut) : rest;
                String suffix = cut >= 0 ? rest.substring(cut) : "";
                if (!authorityPart.contains("@")) {
                    String decoded = base64(authorityPart);
                    int at = decoded.lastIndexOf('@');
                    if (at >= 1) {
                        String userPart = decoded.substring(0, at);
                        int colon = userPart.indexOf(':');
                        String uuid = colon >= 0 ? userPart.substring(colon + 1) : userPart;
                        normalized = "vless://" + uuid + decoded.substring(at) + suffix;
                        shadowrocketBase64 = true;
                    }
                }
            } else if (scheme.equals("socks")
                    || scheme.equals("socks5")
                    || scheme.equals("http")
                    || scheme.equals("https")) {
                String rest = text.substring(sep + 3);
                int qIdx = rest.indexOf('?');
                int hIdx = rest.indexOf('#');
                int cut =
                        qIdx >= 0 && hIdx >= 0
                                ? Math.min(qIdx, hIdx)
                                : (qIdx >= 0 ? qIdx : hIdx);
                String authorityPart = cut >= 0 ? rest.substring(0, cut) : rest;
                String suffix = cut >= 0 ? rest.substring(cut) : "";
                if (!authorityPart.contains("@")
                        && !authorityPart.contains(":")
                        && !authorityPart.contains(".")) {
                    try {
                        String decoded = base64(authorityPart);
                        if (decoded.contains(":")) {
                            normalized = scheme + "://" + decoded + suffix;
                            shadowrocketBase64 = true;
                        }
                    } catch (IllegalArgumentException ignored) {
                    }
                }
            }
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid node link format", "节点链接格式无效"));
        }
        if (uri.getHost() == null) throw invalid(tr("Invalid server address", "服务器地址无效"));
        String address = host(uri.getHost()).replace("[", "").replace("]", "");
        int endpointPort = uri.getPort();
        if (endpointPort == -1 && scheme.equals("http")) endpointPort = 80;
        if (endpointPort == -1
                && (scheme.equals("https")
                        || scheme.equals("http2")
                        || scheme.equals("http3")
                        || scheme.equals("naive")
                        || scheme.equals("naive+https")
                        || scheme.equals("naive+quic")
                        || scheme.equals("trojan-go")
                        || scheme.equals("anytls")
                        || scheme.equals("hysteria2")
                        || scheme.equals("hy2")
                        || scheme.equals("hysteria")
                        || scheme.equals("hy")
                        || scheme.equals("tuic")
                        || scheme.equals("juicity")
                        || scheme.equals("masque")
                        || scheme.equals("brook+wss")
                        || scheme.equals("relay+tls")
                        || scheme.equals("relay+wss")
                        || scheme.equals("trusttunnel")
                        || scheme.equals("tt")
                        || scheme.equals("sudoku")))
            endpointPort = 443;
        if (endpointPort == -1 && scheme.equals("ssh")) endpointPort = 22;
        if (endpointPort == -1 && (scheme.equals("wireguard") || scheme.equals("wg")))
            endpointPort = 51820;
        int port = port(String.valueOf(endpointPort));
        if (!uri.getRawPath().isEmpty() && !uri.getRawPath().equals("/"))
            throw invalid(
                    tr(
                            "Node address cannot contain a web path; use Subscribe for subscriptions",
                            "节点地址不能包含网页路径，订阅请使用订阅类型"));
        String name = uri.getRawFragment() == null ? address : decode(uri.getRawFragment());
        if (name.isEmpty()) name = address;
        if (name.chars().anyMatch(Character::isISOControl))
            throw invalid(tr("Remarks contain invalid characters", "备注含无效字符"));
        Map<String, String> q = new LinkedHashMap<>();
        if (uri.getRawQuery() != null)
            for (String pair : uri.getRawQuery().split("&")) {
                if (pair.isEmpty()) continue;
                String[] kv = pair.split("=", 2);
                q.put(decode(kv[0]), kv.length == 2 ? decode(kv[1]) : "");
            }
        if (uri.getRawFragment() == null && !q.getOrDefault("remarks", "").isEmpty()) {
            name = q.get("remarks");
            if (name.chars().anyMatch(Character::isISOControl))
                throw invalid(tr("Remarks contain invalid characters", "备注含无效字符"));
        }
        if (!q.containsKey("host") && q.containsKey("obfsParam")) {
            String obfsHost = extractObfsHost(q.get("obfsParam"));
            if (!obfsHost.isEmpty()) q.put("host", obfsHost);
        }
        String rawAuth = uri.getRawUserInfo() == null ? "" : uri.getRawUserInfo();

        if (scheme.equals("ss")) {
            return parseShadowsocks(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("anytls")) {
            return parseAnyTls(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("hysteria2") || scheme.equals("hy2")) {
            return parseHysteria2(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("hysteria") || scheme.equals("hy")) {
            return parseHysteria1(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("tuic")) {
            return parseTuic(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("juicity")) {
            return parseJuicity(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("masque")) {
            return parseMasque(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("brook") || scheme.equals("brook+ws") || scheme.equals("brook+wss")) {
            return parseBrook(text, scheme, name, address, port, rawAuth, q);
        }
        if (scheme.equals("relay")
                || scheme.equals("relay+tls")
                || scheme.equals("relay+ws")
                || scheme.equals("relay+wss")) {
            return parseRelay(text, scheme, name, address, port, rawAuth, q);
        }
        if (scheme.equals("snell")) {
            return parseSnell(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("http2")) {
            return parseHttp2(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("http3") || scheme.equals("naive+quic")) {
            return parseHttp3(text, scheme, name, address, port, rawAuth, q);
        }
        if (scheme.equals("naive") || scheme.equals("naive+https")) {
            return parseNaiveProxy(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("wireguard") || scheme.equals("wg")) {
            return parseWireGuard(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("ssh")) {
            return parseSsh(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("trusttunnel") || scheme.equals("tt")) {
            return parseTrustTunnel(text, name, address, port, rawAuth, q);
        }
        if (scheme.equals("sudoku")) {
            return parseSudokuUri(text, name, address, port, rawAuth, q);
        }

        if (scheme.equals("http")
                && !shadowrocketBase64
                && !Set.of("security").containsAll(q.keySet()))
            throw invalid(
                    tr(
                            "Proxy URL has unknown parameters; use Subscribe for subscriptions",
                            "代理地址含未知参数，订阅请使用订阅类型"));
        if (scheme.equals("https")
                && !shadowrocketBase64
                && !Set.of(
                                "sni",
                                "security",
                                "peer",
                                "insecure",
                                "allowInsecure",
                                "allow_insecure",
                                "allow-insecure",
                                "skip-cert-verify")
                        .containsAll(q.keySet()))
            throw invalid(
                    tr(
                            "Proxy URL has unknown parameters; use Subscribe for subscriptions",
                            "代理地址含未知参数，订阅请使用订阅类型"));
        if (shadowrocketBase64 && scheme.equals("http") && parseOptionalBool(q, "tls")) {
            scheme = "https";
        }
        String headerType = q.getOrDefault("headerType", "none");
        if (!headerType.equals("none") && !headerType.equals("gun") && !headerType.equals("multi"))
            throw invalid(tr("Unsupported transport camouflage type", "暂不支持此传输伪装类型"));
        boolean trojanScheme = scheme.equals("trojan") || scheme.equals("trojan-go");
        String vlessEncryption =
                scheme.equals("vless")
                        ? normalizeVlessEncryption(q.getOrDefault("encryption", "none"))
                        : "";
        JsonObject trojanSs =
                trojanScheme ? parseTrojanShadowsocks(q.getOrDefault("encryption", "none")) : null;
        if (!scheme.equals("vless")
                && !trojanScheme
                && !"none".equals(q.getOrDefault("encryption", "none")))
            throw invalid(tr("Unsupported VLESS encryption method", "暂不支持此 VLESS 加密方式"));
        boolean nativeVlessEnc = !vlessEncryption.isEmpty();
        boolean insecure = parseInsecure(q);

        boolean tunnel = scheme.equals("vless") || trojanScheme;
        boolean socksTlsScheme = scheme.equals("socks5+tls") || scheme.equals("socks+tls");
        boolean socksScheme = scheme.equals("socks") || scheme.equals("socks5") || socksTlsScheme;
        String net = normalizeTransport(q.getOrDefault("type", q.getOrDefault("obfs", "tcp")));
        if (!net.equals("tcp")
                && !(tunnel && Set.of("ws", "httpupgrade", "grpc", "xhttp").contains(net)))
            throw invalid(tr("Unsupported transport type", "不支持此传输方式"));
        String defaultSecurity =
                (scheme.equals("https") || trojanScheme || socksTlsScheme)
                        ? "tls"
                        : "none";
        String security = q.get("security");
        if (security == null || security.isEmpty()) {
            if (scheme.equals("vless") && !q.getOrDefault("pbk", "").trim().isEmpty()) {
                security = "reality";
            } else if (parseOptionalBool(q, "tls")) {
                security = "tls";
            } else {
                security = defaultSecurity;
            }
        } else {
            security = security.toLowerCase(Locale.ROOT);
        }
        if (!Set.of("none", "tls", "reality").contains(security)
                || ((scheme.equals("https") || socksTlsScheme) && !security.equals("tls"))
                || (socksScheme && security.equals("reality"))
                || (!tunnel && !scheme.equals("https") && !socksScheme && !security.equals("none")))
            throw invalid(tr("Selected security mode is not supported for this type", "此类型不支持所选安全方式"));
        String flow = q.getOrDefault("flow", "");
        if (flow.isEmpty()
                && scheme.equals("vless")
                && ("1".equals(q.get("xtls")) || "2".equals(q.get("xtls")))) {
            flow = "xtls-rprx-vision";
        }
        if (!flow.isEmpty()
                && !(scheme.equals("vless")
                        && flow.equals("xtls-rprx-vision")
                        && net.equals("tcp")
                        && (!security.equals("none") || nativeVlessEnc)))
            throw invalid(
                    tr(
                            "Vision requires VLESS, TCP, and TLS, REALITY, or native encryption",
                            "Vision 需要 VLESS、TCP 及 TLS、REALITY 或原生加密"));

        JsonObject proto = new JsonObject();
        String label;
        if (scheme.equals("vless")) {
            String id = decode(rawAuth).toLowerCase(Locale.ROOT);
            try {
                if (!UUID.fromString(id).toString().equals(id)) throw invalid("");
            } catch (IllegalArgumentException e) {
                throw invalid(tr("Invalid UUID format", "UUID 格式无效"));
            }
            proto.addProperty("type", "vless");
            proto.addProperty("user_id", id);
            if (nativeVlessEnc) {
                proto.addProperty("encryption", vlessEncryption);
                if (flow.equals("xtls-rprx-vision")) proto.addProperty("vision", true);
            }
            label = "VLESS";
        } else if (trojanScheme) {
            if (rawAuth.isEmpty()) throw invalid(tr("Enter Trojan password", "请填写 Trojan 密码"));
            proto.addProperty("type", "trojan");
            proto.addProperty("password", decode(rawAuth));
            if (trojanSs != null) proto.add("shadowsocks", trojanSs);
            boolean h2mux = parseOptionalBool(q, "mux", "h2mux");
            boolean muxPadding = parseOptionalBool(q, "mux-padding", "mux_padding", "muxPadding");
            if (h2mux) {
                JsonObject muxObj = new JsonObject();
                if (muxPadding) muxObj.addProperty("padding", true);
                proto.add("h2mux", muxObj);
            }
            label = "Trojan";
        } else {
            proto.addProperty("type", socksScheme ? "socks" : "http");
            if (!rawAuth.isEmpty()) {
                String[] parts = rawAuth.split(":", 2);
                proto.addProperty("username", decode(parts[0]));
                proto.addProperty("password", parts.length == 2 ? decode(parts[1]) : "");
            }
            label =
                    socksScheme
                            ? (security.equals("tls") ? "SOCKS5-TLS" : "SOCKS5")
                            : scheme.toUpperCase(Locale.ROOT);
        }

        if (net.equals("ws")) {
            String path = q.getOrDefault("path", "/");
            if (path.isEmpty()) path = "/";
            else if (!path.startsWith("/")) path = "/" + path;
            JsonObject ws = new JsonObject();
            ws.addProperty("type", "websocket");
            ws.addProperty("matching_path", path);
            if (!q.getOrDefault("host", "").isEmpty()) {
                JsonObject headers = new JsonObject();
                headers.addProperty("Host", q.get("host"));
                ws.add("matching_headers", headers);
            }
            ws.add("protocol", proto);
            proto = ws;
        } else if (net.equals("httpupgrade")) {
            String path = q.getOrDefault("path", "/");
            if (path.isEmpty()) path = "/";
            else if (!path.startsWith("/")) path = "/" + path;
            JsonObject hu = new JsonObject();
            hu.addProperty("type", "httpupgrade");
            hu.addProperty("path", path);
            if (!q.getOrDefault("host", "").isEmpty()) hu.addProperty("host", q.get("host"));
            hu.add("protocol", proto);
            proto = hu;
        } else if (net.equals("grpc")) {
            String sn =
                    q.getOrDefault(
                                    "serviceName",
                                    q.getOrDefault("service_name", q.getOrDefault("path", "")))
                            .trim();
            while (sn.startsWith("/")) sn = sn.substring(1);
            if (sn.isEmpty())
                throw invalid(tr("Enter gRPC serviceName", "请填写 gRPC 服务名（serviceName）"));
            String gmode = q.getOrDefault("mode", "").trim().toLowerCase(Locale.ROOT);
            if (!gmode.isEmpty() && !gmode.equals("gun") && !gmode.equals("multi"))
                throw invalid(tr("gRPC mode must be gun or multi", "gRPC 模式须为 gun 或 multi"));
            JsonObject grpc = new JsonObject();
            grpc.addProperty("type", "grpc");
            grpc.addProperty("service_name", sn);
            String authority = q.getOrDefault("authority", q.getOrDefault("host", "")).trim();
            if (!authority.isEmpty()) grpc.addProperty("authority", authority);
            if (gmode.equals("multi")) grpc.addProperty("mode", "multi");
            grpc.add("protocol", proto);
            proto = grpc;
        } else if (net.equals("xhttp")) {
            String path = q.getOrDefault("path", "/");
            if (path.isEmpty()) path = "/";
            else if (!path.startsWith("/")) path = "/" + path;
            JsonObject xh = new JsonObject();
            xh.addProperty("type", "xhttp");
            xh.addProperty("path", path);
            if (!q.getOrDefault("host", "").isEmpty()) xh.addProperty("host", q.get("host"));
            if (!q.getOrDefault("mode", "").isEmpty()) xh.addProperty("mode", q.get("mode"));
            xh.add("protocol", proto);
            proto = xh;
        }

        if (!security.equals("none")) {
            String sni =
                    q.getOrDefault("sni", q.getOrDefault("peer", q.getOrDefault("host", address)));
            if (security.equals("reality")) {
                if (!scheme.equals("vless") || !Set.of("tcp", "grpc", "xhttp").contains(net))
                    throw invalid(
                            tr(
                                    "REALITY requires VLESS with TCP, gRPC, or XHTTP",
                                    "REALITY 需要 VLESS 及 TCP / gRPC / XHTTP"));
                String pbk =
                        q.getOrDefault("pbk", "").trim().replace('+', '-').replace('/', '_');
                while (pbk.endsWith("=")) pbk = pbk.substring(0, pbk.length() - 1);
                String sid = q.getOrDefault("sid", "").trim();
                if (!pbk.matches("[A-Za-z0-9_-]{43}") || !sid.matches("(?:[a-fA-F0-9]{2}){0,8}"))
                    throw invalid(tr("Check REALITY public key and Short ID", "请检查 REALITY 公钥和 Short ID"));
                JsonObject reality = new JsonObject();
                reality.addProperty("type", "reality");
                reality.addProperty("public_key", pbk);
                reality.addProperty("short_id", sid);
                if (!sni.isEmpty()) reality.addProperty("sni_hostname", sni);
                if (flow.equals("xtls-rprx-vision") && !nativeVlessEnc)
                    reality.addProperty("vision", true);
                reality.add("protocol", proto);
                proto = reality;
            } else {
                JsonObject tls = new JsonObject();
                tls.addProperty("type", "tls");
                if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
                if (q.containsKey("alpn") && !q.get("alpn").isEmpty()) {
                    JsonArray alpn = new JsonArray();
                    for (String value : q.get("alpn").split(",")) alpn.add(value.trim());
                    tls.add("alpn_protocols", alpn);
                } else if (net.equals("grpc")) {
                    JsonArray alpn = new JsonArray();
                    alpn.add("h2");
                    tls.add("alpn_protocols", alpn);
                }
                if (flow.equals("xtls-rprx-vision") && !nativeVlessEnc)
                    tls.addProperty("vision", true);
                if (insecure) tls.addProperty("verify", false);
                tls.add("protocol", proto);
                proto = tls;
            }
        }

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode(label, name, address, port, net, outbound, text);
    }

    private static ProxyNode parseShadowsocks(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String[] credentials =
                rawAuth.contains(":")
                        ? rawAuth.split(":", 2)
                        : base64(decode(rawAuth)).split(":", 2);
        if (credentials.length != 2)
            throw invalid(
                    tr(
                            "Shadowsocks requires encryption method and password",
                            "Shadowsocks 需要加密方式和密码"));
        String method = rawAuth.contains(":") ? decode(credentials[0]) : credentials[0];
        String password = rawAuth.contains(":") ? decode(credentials[1]) : credentials[1];
        if (!java.util.Arrays.asList(SS_METHODS).contains(method))
            throw invalid(tr("Unsupported Shadowsocks encryption method", "暂不支持此 Shadowsocks 加密方式"));
        if (password.isEmpty()) throw invalid(tr("Enter a password", "请填写密码"));
        checkSs2022Password(method, password);

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "shadowsocks");
        proto.addProperty("cipher", method);
        proto.addProperty("password", password);

        String net = "tcp";
        String pluginSpec = q.getOrDefault("plugin", "").trim();
        if (!pluginSpec.isEmpty()) {
            java.util.List<String> parts = splitSip003(pluginSpec);
            String pluginName = parts.get(0).trim().toLowerCase(Locale.ROOT);
            Map<String, String> opts = new LinkedHashMap<>();
            for (int i = 1; i < parts.size(); i++) {
                String token = parts.get(i).trim();
                if (token.isEmpty()) continue;
                int eq = token.indexOf('=');
                if (eq < 0) {
                    opts.put(token.toLowerCase(Locale.ROOT), "true");
                } else {
                    opts.put(
                            token.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                            token.substring(eq + 1).trim());
                }
            }
            if (pluginName.equals("v2ray-plugin")) {
                String mode = opts.getOrDefault("mode", "websocket").trim().toLowerCase(Locale.ROOT);
                if (!mode.isEmpty() && !mode.equals("websocket") && !mode.equals("ws")) {
                    throw invalid(
                            tr(
                                    "v2ray-plugin only supports websocket mode",
                                    "v2ray-plugin 仅支持 websocket 模式"));
                }
                String path = opts.getOrDefault("path", "/");
                if (path.isEmpty()) path = "/";
                if (!path.startsWith("/")) {
                    throw invalid(
                            tr("WebSocket path must start with /", "WebSocket 路径必须以 / 开头"));
                }
                String host = opts.getOrDefault("host", "");
                JsonObject ws = new JsonObject();
                ws.addProperty("type", "websocket");
                ws.addProperty("matching_path", path);
                if (!host.isEmpty()) {
                    JsonObject headers = new JsonObject();
                    headers.addProperty("Host", host);
                    ws.add("matching_headers", headers);
                }
                ws.add("protocol", proto);
                proto = ws;
                net = "ws";

                boolean tls = false;
                if (opts.containsKey("tls")) {
                    String tv = opts.get("tls").trim().toLowerCase(Locale.ROOT);
                    tls = !tv.equals("0") && !tv.equals("false");
                }
                if (tls) {
                    boolean insecure = parseInsecure(q) || parseInsecure(opts);
                    String sni =
                            opts.getOrDefault(
                                    "sni",
                                    q.getOrDefault(
                                            "sni", !host.isEmpty() ? host : address));
                    JsonObject tlsObj = new JsonObject();
                    tlsObj.addProperty("type", "tls");
                    if (!sni.isEmpty()) tlsObj.addProperty("sni_hostname", sni);
                    if (insecure) tlsObj.addProperty("verify", false);
                    tlsObj.add("protocol", proto);
                    proto = tlsObj;
                }
            } else if (pluginName.equals("shadow-tls") || pluginName.equals("shadowtls")) {
                String version = opts.getOrDefault("version", "3").trim();
                if (!version.isEmpty() && !version.equals("3")) {
                    throw invalid(
                            tr(
                                    "ShadowTLS only supports v3 (v" + version + " is not supported)",
                                    "ShadowTLS 仅支持 v3（不支持 v" + version + "）"));
                }
                String stPass = opts.getOrDefault("password", opts.getOrDefault("passwd", ""));
                if (stPass.isEmpty()) {
                    throw invalid(tr("Enter ShadowTLS password", "请填写 ShadowTLS 密码"));
                }
                String sni =
                        opts.getOrDefault(
                                "host", opts.getOrDefault("sni", q.getOrDefault("sni", address)));
                JsonObject st = new JsonObject();
                st.addProperty("type", "shadowtls");
                st.addProperty("password", stPass);
                if (!sni.isEmpty()) st.addProperty("sni_hostname", sni);
                st.add("protocol", proto);
                proto = st;
            } else {
                throw invalid(
                        tr(
                                "Unsupported Shadowsocks plugin: " + pluginName,
                                "暂不支持此 Shadowsocks 插件：" + pluginName));
            }
        }

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("Shadowsocks", name, address, port, net, outbound, text);
    }

    private static ProxyNode parseAnyTls(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String password = decode(rawAuth);
        if (password.isEmpty()) throw invalid(tr("Enter AnyTLS password", "请填写 AnyTLS 密码"));
        boolean insecure = parseInsecure(q);

        JsonObject inner = new JsonObject();
        inner.addProperty("type", "anytls");
        inner.addProperty("password", password);

        JsonObject tls = new JsonObject();
        tls.addProperty("type", "tls");
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
        if (q.containsKey("alpn") && !q.get("alpn").isEmpty()) {
            JsonArray alpn = new JsonArray();
            for (String value : q.get("alpn").split(",")) {
                if (!value.trim().isEmpty()) alpn.add(value.trim());
            }
            if (alpn.size() > 0) tls.add("alpn_protocols", alpn);
        }
        if (insecure) tls.addProperty("verify", false);
        tls.add("protocol", inner);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", tls);
        return new ProxyNode("AnyTLS", name, address, port, "tcp", outbound, text);
    }

    private static ProxyNode parseHysteria2(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String auth = decode(rawAuth);
        if (auth.isEmpty()) throw invalid(tr("Enter Hysteria2 auth password", "请填写 Hysteria2 认证密码"));
        String obfs = q.getOrDefault("obfs", "").trim().toLowerCase(Locale.ROOT);
        if (!obfs.isEmpty() && !obfs.equals("none") && !obfs.equals("salamander")) {
            throw invalid(
                    tr(
                            "Unsupported Hysteria2 obfuscation type " + obfs,
                            "不支持此 Hysteria2 混淆类型 " + obfs));
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "hysteria2");
        proto.addProperty("password", auth);
        if (obfs.equals("salamander")) {
            String obfsPass = q.getOrDefault("obfs-password", q.getOrDefault("obfsParam", ""));
            if (obfsPass.getBytes(StandardCharsets.UTF_8).length < 4) {
                throw invalid(
                        tr(
                                "Salamander obfs password must be at least 4 characters",
                                "Salamander 混淆密码至少需要 4 个字符"));
            }
            JsonObject obfsObj = new JsonObject();
            obfsObj.addProperty("type", "salamander");
            obfsObj.addProperty("password", obfsPass);
            proto.add("obfs", obfsObj);
        }
        String mport = normalizeHoppingPorts(q.getOrDefault("mport", q.getOrDefault("ports", "")));
        Long hopInterval =
                parseHopInterval(
                        q.getOrDefault(
                                "hop-interval",
                                q.getOrDefault("hop_interval", q.getOrDefault("interval", ""))));
        if (!mport.isEmpty()) {
            JsonObject hopping = new JsonObject();
            hopping.addProperty("ports", mport);
            if (hopInterval != null) hopping.addProperty("interval_secs", hopInterval);
            proto.add("hopping", hopping);
        }

        JsonObject quic = new JsonObject();
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h3").trim();
        for (String p : (alpnRaw.isEmpty() ? "h3" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("Hysteria2", name, address, port, "hysteria", outbound, text);
    }

    private static ProxyNode parseTuic(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String[] parts = rawAuth.split(":", 2);
        if (parts.length != 2)
            throw invalid(tr("TUIC requires UUID and password", "TUIC 需要填写 UUID 和密码"));
        String id = decode(parts[0]).trim().toLowerCase(Locale.ROOT);
        try {
            if (!UUID.fromString(id).toString().equals(id)) throw invalid("");
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid TUIC UUID format", "TUIC UUID 格式无效"));
        }
        String password = decode(parts[1]);
        if (password.isEmpty()) throw invalid(tr("Enter TUIC password", "请填写 TUIC 密码"));

        String udpMode =
                q.getOrDefault("udp_relay_mode", q.getOrDefault("udp-relay-mode", "native"))
                        .trim()
                        .toLowerCase(Locale.ROOT);
        if (udpMode.isEmpty()) udpMode = "native";
        if (!udpMode.equals("native") && !udpMode.equals("quic")) {
            throw invalid(
                    tr(
                            "TUIC UDP relay mode must be native or quic",
                            "TUIC 的 UDP 转发模式须为 native 或 quic"));
        }

        Integer heartbeat = null;
        String hbRaw =
                q.getOrDefault(
                                "heartbeat_interval",
                                q.getOrDefault(
                                        "heartbeat-interval",
                                        q.getOrDefault("heartbeat_interval_secs", "")))
                        .trim();
        if (!hbRaw.isEmpty()) {
            if (hbRaw.endsWith("s") || hbRaw.endsWith("S")) {
                hbRaw = hbRaw.substring(0, hbRaw.length() - 1).trim();
            }
            try {
                int v = Integer.parseInt(hbRaw);
                if (v < 1 || v > 30) throw new NumberFormatException();
                if (v != 10) heartbeat = v;
            } catch (NumberFormatException e) {
                throw invalid(
                        tr(
                                "TUIC heartbeat interval must be between 1 and 30 seconds",
                                "TUIC 心跳间隔须在 1 到 30 秒之间"));
            }
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "tuic");
        proto.addProperty("uuid", id);
        proto.addProperty("password", password);
        proto.addProperty("udp_relay_mode", udpMode);
        if (heartbeat != null) proto.addProperty("heartbeat_interval_secs", heartbeat);

        JsonObject quic = new JsonObject();
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h3").trim();
        for (String p : (alpnRaw.isEmpty() ? "h3" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("TUIC", name, address, port, "tuic", outbound, text);
    }

    static String normalizePinnedSha256(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return "";
        String hexCandidate = trimmed.replace(":", "").replace("-", "").replace(" ", "");
        if (hexCandidate.matches("[0-9a-fA-F]{64}")) {
            return hexCandidate.toLowerCase(Locale.ROOT);
        }
        try {
            String padded = trimmed.replace('-', '+').replace('_', '/');
            while (padded.length() % 4 != 0) padded += "=";
            byte[] decoded = Base64.getDecoder().decode(padded);
            if (decoded.length == 32) {
                StringBuilder sb = new StringBuilder(64);
                for (byte b : decoded) {
                    sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
                }
                return sb.toString();
            }
        } catch (IllegalArgumentException ignored) {
        }
        throw invalid(
                tr(
                        "Pinned certificate SHA-256 must be 64 hex characters or 32-byte Base64",
                        "固定的证书 SHA-256 须为 64 位十六进制或 32 字节 Base64"));
    }

    private static ProxyNode parseJuicity(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String[] parts = rawAuth.split(":", 2);
        if (parts.length != 2)
            throw invalid(tr("Juicity requires UUID and password", "Juicity 需要填写 UUID 和密码"));
        String id = decode(parts[0]).trim().toLowerCase(Locale.ROOT);
        try {
            if (!UUID.fromString(id).toString().equals(id)) throw invalid("");
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid Juicity UUID format", "Juicity UUID 格式无效"));
        }
        String password = decode(parts[1]);
        if (password.isEmpty()) throw invalid(tr("Enter Juicity password", "请填写 Juicity 密码"));

        String pinned =
                normalizePinnedSha256(
                        q.getOrDefault(
                                "pinned_certchain_sha256",
                                q.getOrDefault("pinned-certchain-sha256", "")));

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "juicity");
        proto.addProperty("uuid", id);
        proto.addProperty("password", password);

        JsonObject quic = new JsonObject();
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h3").trim();
        for (String p : (alpnRaw.isEmpty() ? "h3" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        if (!pinned.isEmpty()) {
            JsonArray fps = new JsonArray();
            fps.add(pinned);
            quic.add("server_fingerprints", fps);
        }
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("Juicity", name, address, port, "juicity", outbound, text);
    }

    private static ProxyNode parseRelay(
            String text,
            String scheme,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean useTls =
                scheme.equals("relay+tls")
                        || scheme.equals("relay+wss")
                        || "tls".equalsIgnoreCase(q.getOrDefault("security", "").trim())
                        || parseOptionalBool(q, "tls");
        String rawNet = q.getOrDefault("type", q.getOrDefault("network", "")).trim();
        boolean useWs =
                scheme.equals("relay+ws")
                        || scheme.equals("relay+wss")
                        || "ws".equalsIgnoreCase(rawNet)
                        || "websocket".equalsIgnoreCase(rawNet);
        if (!rawNet.isEmpty()
                && !rawNet.equalsIgnoreCase("tcp")
                && !rawNet.equalsIgnoreCase("ws")
                && !rawNet.equalsIgnoreCase("websocket")) {
            throw invalid(
                    tr(
                            "Relay only supports TCP and WebSocket transports",
                            "Relay 仅支持 TCP 和 WebSocket 传输方式"));
        }
        boolean insecure = parseInsecure(q);

        JsonObject inner = new JsonObject();
        inner.addProperty("type", "relay");
        if (!rawAuth.isEmpty()) {
            String[] parts = rawAuth.split(":", 2);
            String u = decode(parts[0]);
            String p = parts.length == 2 ? decode(parts[1]) : "";
            if (u.isEmpty() && !p.isEmpty()) {
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            }
            if (!u.isEmpty()) {
                inner.addProperty("username", u);
                inner.addProperty("password", p);
            }
        }

        JsonObject chain = inner;
        if (useWs) {
            JsonObject ws = new JsonObject();
            ws.addProperty("type", "websocket");
            String path = q.getOrDefault("path", "/").trim();
            ws.addProperty("matching_path", path.isEmpty() ? "/" : path);
            String host = q.getOrDefault("host", "").trim();
            if (!host.isEmpty()) {
                JsonObject headers = new JsonObject();
                headers.addProperty("Host", host);
                ws.add("matching_headers", headers);
            }
            ws.add("protocol", chain);
            chain = ws;
        }
        if (useTls) {
            JsonObject tls = new JsonObject();
            tls.addProperty("type", "tls");
            String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
            if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
            String alpnRaw = q.getOrDefault("alpn", "").trim();
            if (!alpnRaw.isEmpty()) {
                JsonArray alpn = new JsonArray();
                for (String value : alpnRaw.split(",")) {
                    if (!value.trim().isEmpty()) alpn.add(value.trim());
                }
                if (alpn.size() > 0) tls.add("alpn_protocols", alpn);
            }
            if (insecure) tls.addProperty("verify", false);
            tls.add("protocol", chain);
            chain = tls;
        }

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", chain);
        return new ProxyNode("Relay", name, address, port, useWs ? "ws" : "tcp", outbound, text);
    }

    private static ProxyNode parseHttp3(
            String text,
            String scheme,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        boolean defaultPadding = scheme.equals("naive+quic");
        boolean padding = defaultPadding;
        String padRaw = q.getOrDefault("padding", "").trim().toLowerCase(Locale.ROOT);
        if (!padRaw.isEmpty()) {
            if (padRaw.equals("0") || padRaw.equals("false")) padding = false;
            else if (padRaw.equals("1") || padRaw.equals("true")) padding = true;
            else {
                throw invalid(
                        tr(
                                "HTTP3 padding flag must be 0/1 or true/false",
                                "HTTP3 填充参数须为 0/1 或 true/false"));
            }
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "http3");
        if (!rawAuth.isEmpty()) {
            String[] parts = rawAuth.split(":", 2);
            String u = decode(parts[0]);
            String p = parts.length == 2 ? decode(parts[1]) : "";
            if (u.isEmpty() && !p.isEmpty()) {
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            }
            if (!u.isEmpty()) {
                proto.addProperty("username", u);
                proto.addProperty("password", p);
            }
        }
        if (padding) proto.addProperty("padding", true);

        JsonObject quic = new JsonObject();
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h3").trim();
        for (String p : (alpnRaw.isEmpty() ? "h3" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("HTTP3", name, address, port, "http3", outbound, text);
    }

    private static ProxyNode parseSnell(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String psk = decode(rawAuth);
        if (psk.isEmpty()) psk = q.getOrDefault("psk", q.getOrDefault("password", ""));
        if (psk.isEmpty()) throw invalid(tr("Enter Snell PSK", "请填写 Snell 预共享密钥（PSK）"));

        String obfs = q.getOrDefault("obfs", "").trim().toLowerCase(Locale.ROOT);
        if (!obfs.isEmpty() && !obfs.equals("none")) {
            throw invalid(tr("Snell obfs is not supported yet", "暂不支持 Snell 混淆插件"));
        }

        String version = q.getOrDefault("version", "3").trim();
        if (version.isEmpty()) version = "3";
        if (!version.equals("1") && !version.equals("3")) {
            throw invalid(
                    tr(
                            "Snell only supports v3 (and v1 compatible); v"
                                    + version
                                    + " is not supported",
                            "Snell 当前仅支持 v3（及 v1 兼容），不支持 v" + version));
        }

        String defaultCipher = version.equals("1") ? "chacha20-ietf-poly1305" : "aes-128-gcm";
        String cipher =
                q.getOrDefault(
                                "cipher",
                                q.getOrDefault(
                                        "method", q.getOrDefault("encrypt-method", defaultCipher)))
                        .trim();
        if (cipher.isEmpty() || cipher.equalsIgnoreCase("auto")) cipher = defaultCipher;
        if (!java.util.Arrays.asList(SNELL_METHODS).contains(cipher)) {
            throw invalid(tr("Unsupported Snell encryption method", "暂不支持此 Snell 加密方式"));
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "snell");
        proto.addProperty("cipher", cipher);
        proto.addProperty("password", psk);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("Snell", name, address, port, "tcp", outbound, text);
    }

    private static ProxyNode parseHttp2(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        JsonObject inner = new JsonObject();
        inner.addProperty("type", "http");
        inner.addProperty("http_version", "h2");
        if (!rawAuth.isEmpty()) {
            String[] parts = rawAuth.split(":", 2);
            inner.addProperty("username", decode(parts[0]));
            inner.addProperty("password", parts.length == 2 ? decode(parts[1]) : "");
        }

        JsonObject tls = new JsonObject();
        tls.addProperty("type", "tls");
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h2").trim();
        for (String value : (alpnRaw.isEmpty() ? "h2" : alpnRaw).split(",")) {
            if (!value.trim().isEmpty()) alpn.add(value.trim());
        }
        tls.add("alpn_protocols", alpn);
        if (insecure) tls.addProperty("verify", false);
        tls.add("protocol", inner);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", tls);
        return new ProxyNode("HTTP2", name, address, port, "tcp", outbound, text);
    }

    private static ProxyNode parseNaiveProxy(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String[] parts = rawAuth.split(":", 2);
        if (parts.length != 2)
            throw invalid(
                    tr("NaiveProxy requires username and password", "NaiveProxy 需要填写用户名和密码"));
        String username = decode(parts[0]);
        String password = decode(parts[1]);
        if (username.isEmpty() || password.isEmpty())
            throw invalid(
                    tr("NaiveProxy requires username and password", "NaiveProxy 需要填写用户名和密码"));

        boolean padding = true;
        String padRaw = q.getOrDefault("padding", "").trim().toLowerCase(Locale.ROOT);
        if (!padRaw.isEmpty()) {
            if (padRaw.equals("0") || padRaw.equals("false")) padding = false;
            else if (!padRaw.equals("1") && !padRaw.equals("true")) {
                throw invalid(
                        tr(
                                "NaiveProxy padding flag must be 0/1 or true/false",
                                "NaiveProxy 填充参数须为 0/1 或 true/false"));
            }
        }

        JsonObject inner = new JsonObject();
        inner.addProperty("type", "naiveproxy");
        inner.addProperty("username", username);
        inner.addProperty("password", password);
        if (!padding) inner.addProperty("padding", false);

        JsonObject tls = new JsonObject();
        tls.addProperty("type", "tls");
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address));
        if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h2").trim();
        for (String value : (alpnRaw.isEmpty() ? "h2" : alpnRaw).split(",")) {
            if (!value.trim().isEmpty()) alpn.add(value.trim());
        }
        tls.add("alpn_protocols", alpn);
        if (insecure) tls.addProperty("verify", false);
        tls.add("protocol", inner);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", tls);
        return new ProxyNode("NaiveProxy", name, address, port, "tcp", outbound, text);
    }

    private static ProxyNode parseWireGuard(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String secretKey = decode(rawAuth).trim();
        checkWgKey(secretKey, "private key", "私钥");
        String publicKey = q.getOrDefault("publickey", q.getOrDefault("publicKey", "")).trim();
        checkWgKey(publicKey, "peer public key", "对端公钥");
        String psk = q.getOrDefault("presharedkey", q.getOrDefault("presharedKey", "")).trim();
        if (!psk.isEmpty()) checkWgKey(psk, "pre-shared key", "预共享密钥");

        String localRaw = q.getOrDefault("address", q.getOrDefault("ip", "172.16.0.2/32")).trim();
        JsonArray localAddrs = new JsonArray();
        for (String item : localRaw.split(",")) {
            String a = item.trim();
            if (a.isEmpty()) continue;
            if (!a.contains("/")) a = a + (a.contains(":") ? "/128" : "/32");
            localAddrs.add(a);
        }
        if (localAddrs.size() == 0) localAddrs.add("172.16.0.2/32");

        int mtu = 1280;
        String mtuRaw = q.getOrDefault("mtu", "").trim();
        if (!mtuRaw.isEmpty()) {
            try {
                mtu = Integer.parseInt(mtuRaw);
                if (mtu < 576 || mtu > 1500) throw new NumberFormatException();
            } catch (NumberFormatException e) {
                throw invalid(tr("WireGuard MTU must be between 576 and 1500", "WireGuard MTU 须在 576 到 1500 之间"));
            }
        }
        // Validate reserved format if present (shoes GotaTun does not use reserved bytes).
        parseReserved(q.getOrDefault("reserved", ""));

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "wireguard");
        proto.addProperty("private_key", secretKey);
        proto.addProperty("public_key", publicKey);
        if (!psk.isEmpty()) proto.addProperty("pre_shared_key", psk);
        proto.add("addresses", localAddrs);
        JsonArray allowed = new JsonArray();
        allowed.add("0.0.0.0/0");
        allowed.add("::/0");
        proto.add("allowed_ips", allowed);
        proto.addProperty("mtu", mtu);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "udp");
        outbound.add("protocol", proto);
        return new ProxyNode("WireGuard", name, address, port, "udp", outbound, text);
    }

    static String b64Url(String text) {
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    static String normalizeSsrOption(String raw) {
        if (raw == null) return "";
        String v = raw.trim().toLowerCase(Locale.ROOT);
        if (v.endsWith("_compatible")) {
            v = v.substring(0, v.length() - "_compatible".length());
        }
        return v;
    }

    private static ProxyNode parseMasque(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String path = q.getOrDefault("path", q.getOrDefault("uri_path", "/")).trim();
        if (path.isEmpty()) path = "/";
        if (!path.startsWith("/")) {
            throw invalid(tr("MASQUE URI path must start with '/'", "MASQUE URI 路径须以 / 开头"));
        }

        String localRaw = q.getOrDefault("address", q.getOrDefault("ip", "172.16.0.2/32")).trim();
        JsonArray localAddrs = new JsonArray();
        for (String item : localRaw.split(",")) {
            String a = item.trim();
            if (a.isEmpty()) continue;
            if (!a.contains("/")) a = a + (a.contains(":") ? "/128" : "/32");
            localAddrs.add(a);
        }
        if (localAddrs.size() == 0) localAddrs.add("172.16.0.2/32");

        int mtu = 1280;
        String mtuRaw = q.getOrDefault("mtu", "").trim();
        if (!mtuRaw.isEmpty()) {
            try {
                mtu = Integer.parseInt(mtuRaw);
                if (mtu < 576 || mtu > 1500) throw new NumberFormatException();
            } catch (NumberFormatException e) {
                throw invalid(
                        tr(
                                "MASQUE MTU must be between 576 and 1500",
                                "MASQUE MTU 须在 576 到 1500 之间"));
            }
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "masque");
        proto.addProperty("uri_path", path);
        String sni = q.getOrDefault("sni", q.getOrDefault("peer", address)).trim();
        String authority = q.getOrDefault("authority", sni.isEmpty() ? address : sni).trim();
        if (!authority.isEmpty()) proto.addProperty("authority", authority);
        proto.add("addresses", localAddrs);
        proto.addProperty("mtu", mtu);

        String token = q.getOrDefault("token", "").trim();
        if (!token.isEmpty()) proto.addProperty("token", token);
        if (!rawAuth.isEmpty()) {
            String[] parts = rawAuth.split(":", 2);
            String u = decode(parts[0]);
            String p = parts.length == 2 ? decode(parts[1]) : "";
            if (u.isEmpty() && !p.isEmpty()) {
                throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
            }
            if (!u.isEmpty()) {
                proto.addProperty("username", u);
                proto.addProperty("password", p);
            }
        }

        JsonObject quic = new JsonObject();
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "h3").trim();
        for (String p : (alpnRaw.isEmpty() ? "h3" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        String clientKey = q.getOrDefault("private_key", q.getOrDefault("privateKey", "")).trim();
        if (!clientKey.isEmpty()) quic.addProperty("key", clientKey);
        String pinned =
                normalizePinnedSha256(
                        q.getOrDefault("pinned_sha256", q.getOrDefault("pinned_certchain_sha256", "")));
        if (!pinned.isEmpty()) {
            JsonArray fps = new JsonArray();
            fps.add(pinned);
            quic.add("server_fingerprints", fps);
        }
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("MASQUE", name, address, port, "masque", outbound, text);
    }

    private static long parseMbps(String raw, long defaultVal) {
        if (raw == null || raw.trim().isEmpty()) return defaultVal;
        String cleaned = raw.trim().toLowerCase(Locale.ROOT).replace("mbps", "").trim();
        try {
            long v = Long.parseLong(cleaned);
            if (v < 1 || v > 100000) throw new NumberFormatException();
            return v;
        } catch (NumberFormatException e) {
            throw invalid(tr("Invalid Hysteria bandwidth (Mbps)", "Hysteria 带宽参数（Mbps）无效"));
        }
    }

    private static ProxyNode parseHysteria1(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        boolean insecure = parseInsecure(q);
        String auth = q.getOrDefault("auth", q.getOrDefault("auth_str", ""));
        if (auth.isEmpty() && !rawAuth.isEmpty()) auth = decode(rawAuth);
        long up = parseMbps(q.getOrDefault("upmbps", q.getOrDefault("up", "10")), 10);
        long down = parseMbps(q.getOrDefault("downmbps", q.getOrDefault("down", "50")), 50);

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "hysteria1");
        proto.addProperty("auth", auth);
        proto.addProperty("up_mbps", up);
        proto.addProperty("down_mbps", down);

        JsonObject quic = new JsonObject();
        String sni = q.getOrDefault("peer", q.getOrDefault("sni", address)).trim();
        quic.addProperty("sni_hostname", sni.isEmpty() ? address : sni);
        JsonArray alpn = new JsonArray();
        String alpnRaw = q.getOrDefault("alpn", "hysteria").trim();
        for (String p : (alpnRaw.isEmpty() ? "hysteria" : alpnRaw).split(",")) {
            if (!p.trim().isEmpty()) alpn.add(p.trim());
        }
        quic.add("alpn_protocols", alpn);
        if (insecure) quic.addProperty("verify", false);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.addProperty("transport", "quic");
        outbound.add("quic_settings", quic);
        outbound.add("protocol", proto);
        return new ProxyNode("Hysteria", name, address, port, "hysteria1", outbound, text);
    }

    private static ProxyNode parseOfficialBrook(String text) {
        URI uri;
        try {
            uri = URI.create(text);
        } catch (IllegalArgumentException e) {
            throw invalid(tr("Invalid Brook link format", "Brook 链接格式无效"));
        }
        String cmd = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        Map<String, String> q = new LinkedHashMap<>();
        if (uri.getRawQuery() != null) {
            for (String pair : uri.getRawQuery().split("&")) {
                if (pair.isEmpty()) continue;
                String[] kv = pair.split("=", 2);
                q.put(decode(kv[0]), kv.length == 2 ? decode(kv[1]) : "");
            }
        }
        String password = q.getOrDefault("password", "");
        String name =
                uri.getRawFragment() != null && !uri.getRawFragment().isEmpty()
                        ? decode(uri.getRawFragment())
                        : q.getOrDefault("name", "");
        Map<String, String> f = new LinkedHashMap<>();
        f.put("password", password);
        if (!name.isEmpty()) f.put("name", name);

        if (cmd.equals("server")) {
            String srv = q.getOrDefault("server", "").trim();
            URI ep;
            try {
                ep = URI.create("tcp://" + srv);
            } catch (IllegalArgumentException e) {
                throw invalid(tr("Invalid Brook server address", "Brook 服务器地址无效"));
            }
            if (ep.getHost() == null || ep.getPort() <= 0) {
                throw invalid(tr("Invalid Brook server address", "Brook 服务器地址无效"));
            }
            f.put("address", ep.getHost().replace("[", "").replace("]", ""));
            f.put("port", String.valueOf(ep.getPort()));
            f.put("network", "tcp");
            f.put("security", "none");
        } else {
            boolean wss = cmd.equals("wssserver");
            String wsUrl = q.getOrDefault(wss ? "wssserver" : "wsserver", "").trim();
            URI ep;
            try {
                ep = URI.create(wsUrl);
            } catch (IllegalArgumentException e) {
                throw invalid(tr("Invalid Brook WebSocket address", "Brook WebSocket 地址无效"));
            }
            if (ep.getHost() == null) {
                throw invalid(tr("Invalid Brook WebSocket address", "Brook WebSocket 地址无效"));
            }
            int p = ep.getPort() > 0 ? ep.getPort() : (wss ? 443 : 80);
            f.put("address", ep.getHost().replace("[", "").replace("]", ""));
            f.put("port", String.valueOf(p));
            f.put("network", "ws");
            f.put("security", wss ? "tls" : "none");
            String path = ep.getRawPath();
            f.put("path", (path == null || path.isEmpty()) ? "/ws" : path);
            if (wss) {
                f.put("sni", ep.getHost().replace("[", "").replace("]", ""));
                if (parseInsecure(q)) f.put("insecure", "true");
            }
        }
        return parse(fromFields("Brook", f));
    }

    private static ProxyNode parseBrook(
            String text,
            String scheme,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String password = decode(rawAuth);
        if (password.isEmpty()) password = q.getOrDefault("password", "");
        if (password.isEmpty()) throw invalid(tr("Enter Brook password", "请填写 Brook 密码"));

        boolean useTls =
                scheme.equals("brook+wss")
                        || "tls".equalsIgnoreCase(q.getOrDefault("security", "").trim())
                        || parseOptionalBool(q, "tls");
        String rawNet = q.getOrDefault("type", q.getOrDefault("network", "")).trim();
        boolean useWs =
                scheme.equals("brook+ws")
                        || scheme.equals("brook+wss")
                        || "ws".equalsIgnoreCase(rawNet)
                        || "websocket".equalsIgnoreCase(rawNet);
        if (!useWs && useTls) {
            throw invalid(
                    tr(
                            "Brook TLS requires WebSocket transport",
                            "Brook 的 TLS 传输需要配合 WebSocket 使用"));
        }
        boolean insecure = parseInsecure(q);

        JsonObject inner = new JsonObject();
        inner.addProperty("type", "brook");
        inner.addProperty("password", password);

        JsonObject chain = inner;
        if (useWs) {
            JsonObject ws = new JsonObject();
            ws.addProperty("type", "websocket");
            String path = q.getOrDefault("path", "/ws").trim();
            ws.addProperty("matching_path", path.isEmpty() ? "/ws" : path);
            String host = q.getOrDefault("host", "").trim();
            if (!host.isEmpty()) {
                JsonObject headers = new JsonObject();
                headers.addProperty("Host", host);
                ws.add("matching_headers", headers);
            }
            ws.add("protocol", chain);
            chain = ws;
        }
        if (useTls) {
            JsonObject tls = new JsonObject();
            tls.addProperty("type", "tls");
            String sni = q.getOrDefault("sni", q.getOrDefault("peer", address)).trim();
            if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
            if (insecure) tls.addProperty("verify", false);
            tls.add("protocol", chain);
            chain = tls;
        }

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", chain);
        return new ProxyNode("Brook", name, address, port, useWs ? "ws" : "tcp", outbound, text);
    }

    private static ProxyNode parseSsr(String text) {
        String encoded = text.substring(6).trim();
        int hash = encoded.indexOf('#');
        String fragName = "";
        if (hash >= 0) {
            fragName = decode(encoded.substring(hash + 1));
            encoded = encoded.substring(0, hash);
        }
        String decoded = base64(encoded);
        String mainPart = decoded;
        String queryPart = "";
        int qIdx = decoded.indexOf("/?");
        if (qIdx >= 0) {
            mainPart = decoded.substring(0, qIdx);
            queryPart = decoded.substring(qIdx + 2);
        } else {
            int altQ = decoded.indexOf('?');
            if (altQ >= 0) {
                mainPart = decoded.substring(0, altQ);
                queryPart = decoded.substring(altQ + 1);
            }
        }
        // Parse from right to handle IPv6 addresses containing colons.
        String[] tail = new String[5];
        int cursor = mainPart.length();
        for (int i = 4; i >= 0; i--) {
            int colon = mainPart.lastIndexOf(':', cursor - 1);
            if (colon <= 0) {
                throw invalid(tr("Invalid SSR share link format", "SSR 分享链接格式无效"));
            }
            tail[i] = mainPart.substring(colon + 1, cursor);
            cursor = colon;
        }
        String address = host(mainPart.substring(0, cursor)).replace("[", "").replace("]", "");
        int port = port(tail[0]);
        String ssrProto = normalizeSsrOption(tail[1]);
        String method = tail[2].trim().toLowerCase(Locale.ROOT);
        String ssrObfs = normalizeSsrOption(tail[3]);
        String password = base64(tail[4]);

        if (!java.util.Arrays.asList(SSR_METHODS).contains(method)) {
            throw invalid(tr("Unsupported SSR cipher: " + method, "暂不支持此 SSR 加密方式：" + method));
        }
        if (!java.util.Arrays.asList(SSR_PROTOCOLS).contains(ssrProto)) {
            throw invalid(tr("Unsupported SSR protocol: " + ssrProto, "暂不支持此 SSR 协议：" + ssrProto));
        }
        if (!java.util.Arrays.asList(SSR_OBFS).contains(ssrObfs)) {
            throw invalid(tr("Unsupported SSR obfs: " + ssrObfs, "暂不支持此 SSR 混淆：" + ssrObfs));
        }
        if (password.isEmpty()) {
            throw invalid(tr("Enter SSR password", "请填写 SSR 密码"));
        }

        String obfsParam = "";
        String protoParam = "";
        String remarks = fragName;
        if (!queryPart.isEmpty()) {
            for (String pair : queryPart.split("&")) {
                if (pair.isEmpty()) continue;
                String[] kv = pair.split("=", 2);
                String k = kv[0].trim().toLowerCase(Locale.ROOT);
                String v = kv.length == 2 && !kv[1].isEmpty() ? base64(kv[1]) : "";
                if (k.equals("obfsparam")) obfsParam = v;
                else if (k.equals("protoparam")) protoParam = v;
                else if (k.equals("remarks") && !v.isEmpty()) remarks = v;
            }
        }
        String name = remarks.isEmpty() ? address : remarks;
        if (name.chars().anyMatch(Character::isISOControl)) {
            throw invalid(tr("Remarks contain invalid characters", "备注含无效字符"));
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "ssr");
        proto.addProperty("method", method);
        proto.addProperty("password", password);
        proto.addProperty("protocol", ssrProto);
        if (!protoParam.isEmpty()) proto.addProperty("protocol_param", protoParam);
        proto.addProperty("obfs", ssrObfs);
        if (!obfsParam.isEmpty()) proto.addProperty("obfs_param", obfsParam);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("ShadowsocksR", name, address, port, "tcp", outbound, text);
    }

    private static String firstNonEmpty(String... values) {
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) return value;
        }
        return "";
    }

    private static boolean parseOptionalBoolDefault(
            Map<String, String> q, boolean defaultValue, String... keys) {
        for (String key : keys) {
            if (!q.containsKey(key)) continue;
            String v = q.get(key).trim().toLowerCase(Locale.ROOT);
            if (v.isEmpty()) continue;
            if (v.equals("0") || v.equals("false") || v.equals("no") || v.equals("否")) {
                return false;
            }
            if (v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("是")) {
                return true;
            }
            throw invalid(
                    tr(
                            "Parameter " + key + " must be 0/1 or true/false",
                            key + " 参数须为 0/1 或 true/false"));
        }
        return defaultValue;
    }

    private static String[] splitCredentials(String rawAuth, Map<String, String> q) {
        String user = "";
        String password = "";
        if (rawAuth != null && !rawAuth.isEmpty()) {
            int colon = rawAuth.indexOf(':');
            if (colon >= 0) {
                user = decode(rawAuth.substring(0, colon));
                password = decode(rawAuth.substring(colon + 1));
            } else {
                user = decode(rawAuth);
            }
        }
        if (user.isEmpty()) {
            user = q.getOrDefault("username", q.getOrDefault("user", ""));
        }
        if (password.isEmpty()) {
            password = q.getOrDefault("password", q.getOrDefault("pass", ""));
        }
        return new String[] {user, password};
    }

    private static ProxyNode parseSsh(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String[] creds = splitCredentials(rawAuth, q);
        String user = creds[0].trim();
        String password = creds[1];
        String privateKey =
                q.getOrDefault("private_key", q.getOrDefault("privateKey", q.getOrDefault("pk", "")))
                        .trim();
        String passphrase =
                q.getOrDefault("passphrase", q.getOrDefault("private_key_passphrase", ""));
        String hostKeyRaw =
                q.getOrDefault("host_key", q.getOrDefault("hostKey", "")).trim();
        String clientVersion =
                q.getOrDefault("client_version", q.getOrDefault("clientVersion", "")).trim();

        if (user.isEmpty()) throw invalid(tr("Enter SSH username", "请填写 SSH 用户名"));
        if (password.isEmpty() && privateKey.isEmpty()) {
            throw invalid(
                    tr(
                            "Enter SSH password or private key",
                            "请填写 SSH 密码或私钥"));
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "ssh");
        proto.addProperty("username", user);
        if (!password.isEmpty()) proto.addProperty("password", password);
        if (!privateKey.isEmpty()) proto.addProperty("private_key", privateKey);
        if (!passphrase.isEmpty()) proto.addProperty("private_key_passphrase", passphrase);
        if (!hostKeyRaw.isEmpty()) {
            JsonArray keys = new JsonArray();
            for (String item : hostKeyRaw.split("[,;\n]+")) {
                String k = item.trim();
                if (!k.isEmpty()) keys.add(k);
            }
            if (keys.size() > 0) proto.add("host_key", keys);
        }
        if (!clientVersion.isEmpty()) proto.addProperty("client_version", clientVersion);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("SSH", name, address, port, "tcp", outbound, text);
    }

    private static ProxyNode parseTrustTunnel(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String[] creds = splitCredentials(rawAuth, q);
        String user = creds[0];
        String password = creds[1];
        if (user.isEmpty() && !password.isEmpty()) {
            throw invalid(tr("Username is required when a password is set", "填写密码时也需要填写用户名"));
        }

        String rawProto =
                firstNonEmpty(
                                q.get("proto"),
                                q.get("transport"),
                                q.get("type"),
                                q.get("net"),
                                q.get("mode"),
                                "http2")
                        .trim()
                        .toLowerCase(Locale.ROOT);
        boolean useH3 =
                rawProto.equals("h3") || rawProto.equals("http3") || rawProto.equals("quic");
        if (!useH3 && !rawProto.equals("h2") && !rawProto.equals("http2") && !rawProto.isEmpty()) {
            throw invalid(
                    tr(
                            "Unsupported TrustTunnel transport: " + rawProto,
                            "暂不支持此 TrustTunnel 传输方式：" + rawProto));
        }

        String sni = firstNonEmpty(q.get("sni"), q.get("peer"), q.get("servername"), address).trim();
        boolean insecure = parseInsecure(q);
        String defaultAlpn = useH3 ? "h3" : "h2";
        String alpnRaw = q.getOrDefault("alpn", defaultAlpn).trim();
        JsonArray alpn = new JsonArray();
        for (String value : (alpnRaw.isEmpty() ? defaultAlpn : alpnRaw).split(",")) {
            String trimmed = value.trim();
            if (!trimmed.isEmpty()) alpn.add(trimmed);
        }
        if (alpn.size() == 0) alpn.add(defaultAlpn);

        JsonObject inner = new JsonObject();
        inner.addProperty("type", useH3 ? "trusttunnel_h3" : "trusttunnel");
        if (!user.isEmpty()) inner.addProperty("username", user);
        if (!password.isEmpty()) inner.addProperty("password", password);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        if (useH3) {
            outbound.addProperty("transport", "quic");
            JsonObject quicSettings = new JsonObject();
            if (!sni.isEmpty()) quicSettings.addProperty("sni_hostname", sni);
            quicSettings.add("alpn_protocols", alpn);
            if (insecure) quicSettings.addProperty("verify", false);
            outbound.add("quic_settings", quicSettings);
            outbound.add("protocol", inner);
            return new ProxyNode("TrustTunnel", name, address, port, "quic", outbound, text);
        }

        JsonObject tls = new JsonObject();
        tls.addProperty("type", "tls");
        if (!sni.isEmpty()) tls.addProperty("sni_hostname", sni);
        tls.add("alpn_protocols", alpn);
        if (insecure) tls.addProperty("verify", false);
        tls.add("protocol", inner);
        outbound.add("protocol", tls);
        return new ProxyNode("TrustTunnel", name, address, port, "http2", outbound, text);
    }

    static String normalizeSudokuAead(String raw) {
        String v = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (v.isEmpty()) return SUDOKU_AEAD_METHODS[0];
        for (String method : SUDOKU_AEAD_METHODS) {
            if (method.equals(v)) return method;
        }
        throw invalid(tr("Unsupported Sudoku AEAD method: " + raw, "暂不支持此 Sudoku 加密方式：" + raw));
    }

    static String normalizeSudokuTableType(String raw) {
        String v = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (v.isEmpty() || v.equals("entropy")) return "prefer_entropy";
        if (v.equals("ascii")) return "prefer_ascii";
        for (String tableType : SUDOKU_TABLE_TYPES) {
            if (tableType.equals(v)) return tableType;
        }
        throw invalid(tr("Unsupported Sudoku table type: " + raw, "暂不支持此 Sudoku 编码表类型：" + raw));
    }

    private static ProxyNode parseSudokuUri(
            String text,
            String name,
            String address,
            int port,
            String rawAuth,
            Map<String, String> q) {
        String key = decode(rawAuth).trim();
        if (key.isEmpty()) {
            key = q.getOrDefault("key", q.getOrDefault("password", q.getOrDefault("psk", ""))).trim();
        }
        if (key.isEmpty()) throw invalid(tr("Enter Sudoku key", "请填写 Sudoku 密钥"));

        String aead = normalizeSudokuAead(q.getOrDefault("aead", q.getOrDefault("method", SUDOKU_AEAD_METHODS[0])));
        String tableType =
                normalizeSudokuTableType(
                        q.getOrDefault("table_type", q.getOrDefault("table", SUDOKU_TABLE_TYPES[0])));
        boolean pureDownlink = parseOptionalBoolDefault(q, true, "pure_downlink", "pureDownlink");
        boolean httpMask = parseOptionalBoolDefault(q, true, "http_mask", "httpMask");

        int paddingMin = parseSudokuPadding(q.getOrDefault("padding_min", q.getOrDefault("paddingMin", "5")), 5);
        int paddingMax = parseSudokuPadding(q.getOrDefault("padding_max", q.getOrDefault("paddingMax", "15")), 15);
        String customTable = q.getOrDefault("custom_table", q.getOrDefault("customTable", "")).trim();
        String httpMaskHost = q.getOrDefault("http_mask_host", q.getOrDefault("httpMaskHost", "")).trim();
        String httpMaskPath =
                q.getOrDefault("http_mask_path", q.getOrDefault("http_mask_path_root", q.getOrDefault("httpMaskPath", ""))).trim();

        return buildSudokuNode(
                text,
                name,
                address,
                port,
                key,
                aead,
                tableType,
                pureDownlink,
                paddingMin,
                paddingMax,
                customTable,
                httpMask,
                httpMaskHost,
                httpMaskPath);
    }

    private static ProxyNode parseSudokuShortLink(String text) {
        String rawBody = text.substring(text.indexOf("://") + 3);
        int hash = rawBody.indexOf('#');
        String encoded = (hash >= 0 ? rawBody.substring(0, hash) : rawBody).trim();
        String fragName = hash >= 0 ? decode(rawBody.substring(hash + 1)) : "";
        String jsonText = base64(encoded);
        com.google.gson.JsonObject obj;
        try {
            obj = com.google.gson.JsonParser.parseString(jsonText).getAsJsonObject();
        } catch (Exception e) {
            throw invalid(tr("Invalid Sudoku short link", "Sudoku 短链格式无效"));
        }

        String address = obj.has("h") ? host(obj.get("h").getAsString()).replace("[", "").replace("]", "") : "";
        if (address.isEmpty()) throw invalid(tr("Invalid Sudoku server address", "Sudoku 服务器地址无效"));
        int port = obj.has("p") ? port(obj.get("p").getAsString()) : 443;
        String key = obj.has("k") ? obj.get("k").getAsString().trim() : "";
        if (key.isEmpty()) throw invalid(tr("Enter Sudoku key", "请填写 Sudoku 密钥"));

        // saba-futai/sudoku BuildConfigFromShortLink defaults empty `e` to "none".
        String aead =
                (!obj.has("e") || obj.get("e").getAsString().trim().isEmpty())
                        ? "none"
                        : normalizeSudokuAead(obj.get("e").getAsString());
        String tableType =
                obj.has("a")
                        ? normalizeSudokuTableType(obj.get("a").getAsString())
                        : "prefer_entropy";
        String customTable = obj.has("t") ? obj.get("t").getAsString().trim() : "";
        boolean pureDownlink = !obj.has("x") || obj.get("x").getAsBoolean();
        boolean httpMask = true;
        if (obj.has("http_mask")) {
            httpMask = obj.get("http_mask").getAsBoolean();
        } else if (obj.has("hm")) {
            httpMask = obj.get("hm").getAsBoolean();
        } else if (obj.has("hd")) {
            httpMask = !obj.get("hd").getAsBoolean();
        } else if (obj.has("m") && obj.get("m").isJsonPrimitive() && obj.get("m").getAsJsonPrimitive().isBoolean()) {
            httpMask = !obj.get("m").getAsBoolean();
        }
        int paddingMin = obj.has("pm") ? parseSudokuPadding(obj.get("pm").getAsString(), 5) : 5;
        int paddingMax = obj.has("px") ? parseSudokuPadding(obj.get("px").getAsString(), 15) : 15;
        String maskHost = obj.has("mh") ? obj.get("mh").getAsString().trim() : "";
        String maskPath = obj.has("mpr") ? obj.get("mpr").getAsString().trim() : "";

        String name = fragName.isEmpty() ? address : fragName;
        if (name.chars().anyMatch(Character::isISOControl)) {
            throw invalid(tr("Remarks contain invalid characters", "备注含无效字符"));
        }
        return buildSudokuNode(
                text,
                name,
                address,
                port,
                key,
                aead,
                tableType,
                pureDownlink,
                paddingMin,
                paddingMax,
                customTable,
                httpMask,
                maskHost,
                maskPath);
    }

    private static int parseSudokuPadding(String raw, int fallback) {
        String v = raw == null ? "" : raw.trim();
        if (v.isEmpty()) return fallback;
        try {
            int n = Integer.parseInt(v);
            if (n < 0 || n > 100) throw new NumberFormatException();
            return n;
        } catch (NumberFormatException e) {
            throw invalid(tr("Sudoku padding must be between 0 and 100", "Sudoku 填充比例须在 0 到 100 之间"));
        }
    }

    private static ProxyNode buildSudokuNode(
            String text,
            String name,
            String address,
            int port,
            String key,
            String aead,
            String tableType,
            boolean pureDownlink,
            int paddingMin,
            int paddingMax,
            String customTable,
            boolean httpMask,
            String httpMaskHost,
            String httpMaskPath) {
        if (paddingMin > paddingMax) {
            throw invalid(
                    tr(
                            "Sudoku min padding cannot exceed max padding",
                            "Sudoku 最小填充不能大于最大填充"));
        }
        JsonObject proto = new JsonObject();
        proto.addProperty("type", "sudoku");
        proto.addProperty("key", key);
        proto.addProperty("aead_method", aead);
        proto.addProperty("table_type", tableType);
        proto.addProperty("padding_min", paddingMin);
        proto.addProperty("padding_max", paddingMax);
        proto.addProperty("enable_pure_downlink", pureDownlink);
        if (!customTable.isEmpty()) proto.addProperty("custom_table", customTable);
        proto.addProperty("http_mask", httpMask);
        if (!httpMaskHost.isEmpty()) proto.addProperty("http_mask_host", httpMaskHost);
        if (!httpMaskPath.isEmpty()) proto.addProperty("http_mask_path_root", httpMaskPath);

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("Sudoku", name, address, port, pureDownlink ? "pure" : "packed", outbound, text);
    }
}
