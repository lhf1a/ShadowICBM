package dev.shadowicbm;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** VMess JSON and Shadowrocket authority codecs. Keep outbound field order stable for existing keys. */
final class VmessNode {
    static String share(JsonObject data) {
        return "vmess://" + Base64.getEncoder().encodeToString(data.toString().getBytes(StandardCharsets.UTF_8));
    }

    static String rename(String link, String name) {
        JsonObject data = decode(link);
        data.addProperty("ps", name);
        return share(data);
    }

    static ProxyNode parse(String link) {
        JsonObject data = decode(link);
        String address = field(data, "add", "");
        if (address.isEmpty() || address.matches(".*[\\s/@?#].*")) {
            throw invalid(NodeLinks.tr("Check server address", "请检查服务器地址"));
        }
        String portErr = NodeLinks.tr("Port must be between 1 and 65535", "端口必须在 1 到 65535 之间");
        int port = number(field(data, "port", ""), portErr);
        if (port < 1 || port > 65535) throw invalid(portErr);
        String name = field(data, "ps", address);
        String id = field(data, "id", "").toLowerCase(Locale.ROOT);
        try {
            if (!UUID.fromString(id).toString().equals(id)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException e) {
            throw invalid(NodeLinks.tr("Invalid node UUID format", "节点 UUID 格式有误"));
        }
        if (number(
                        field(data, "aid", "0"),
                        NodeLinks.tr("Invalid alterId format", "alterId 格式有误"))
                != 0) {
            throw invalid(
                    NodeLinks.tr(
                            "Only VMess AEAD nodes with alterId 0 are supported",
                            "仅支持 alterId 为 0 的 VMess AEAD 节点"));
        }
        String net = field(data, "net", "tcp").toLowerCase(Locale.ROOT);
        String transport = NodeLinks.normalizeTransport(net);
        if (!Set.of("tcp", "ws", "httpupgrade", "grpc", "xhttp").contains(transport))
            throw invalid(
                    NodeLinks.tr(
                            "Supported transports: TCP, WebSocket, HTTPUpgrade, gRPC, and XHTTP",
                            "当前支持 TCP、WebSocket、HTTPUpgrade、gRPC 和 XHTTP 传输"));
        String headerType = field(data, "type", "none");
        if (!headerType.equals("none")
                && !(transport.equals("grpc")
                        && (headerType.equals("gun") || headerType.equals("multi"))))
            throw invalid(
                    NodeLinks.tr("Unsupported transport camouflage type", "当前不支持此传输伪装类型"));

        String security = field(data, "scy", "auto");
        if (!Set.of("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero").contains(security)) {
            throw invalid(NodeLinks.tr("Unsupported VMess encryption method", "不支持此 VMess 加密方式"));
        }
        String cipher =
                security.equals("auto")
                        ? "aes-128-gcm"
                        : security.equals("zero") ? "none" : security;
        String tlsMode = field(data, "tls", "none");
        if (!Set.of("tls", "none").contains(tlsMode))
            throw invalid(NodeLinks.tr("Unsupported TLS mode", "不支持此 TLS 模式"));
        boolean tls = tlsMode.equals("tls");
        boolean insecure = false;
        for (String key : new String[] {"allowInsecure", "allow-insecure", "insecure", "skip-cert-verify"}) {
            String rawFlag = field(data, key, "");
            if (!rawFlag.isEmpty()) {
                String lower = rawFlag.toLowerCase(Locale.ROOT);
                if (lower.equals("1") || lower.equals("true")) insecure = true;
                else if (!lower.equals("0") && !lower.equals("false")) {
                    throw invalid(
                            NodeLinks.tr(
                                    "Certificate verification flag must be 0/1 or true/false",
                                    "跳过证书验证参数须为 0/1 或 true/false"));
                }
            }
        }

        JsonObject proto = new JsonObject();
        proto.addProperty("type", "vmess");
        proto.addProperty("cipher", cipher);
        proto.addProperty("user_id", id);

        String wsHost = field(data, "host", "");
        if (transport.equals("ws")) {
            JsonObject ws = new JsonObject();
            ws.addProperty("type", "websocket");
            String path = field(data, "path", "/");
            if (!path.startsWith("/"))
                throw invalid(
                        NodeLinks.tr("WebSocket path must start with /", "WebSocket 路径必须以 / 开头"));
            ws.addProperty("matching_path", path);
            if (!wsHost.isEmpty()) {
                JsonObject headers = new JsonObject();
                headers.addProperty("Host", wsHost);
                ws.add("matching_headers", headers);
            }
            ws.add("protocol", proto);
            proto = ws;
        } else if (transport.equals("httpupgrade")) {
            JsonObject hu = new JsonObject();
            hu.addProperty("type", "httpupgrade");
            String path = field(data, "path", "/");
            if (!path.startsWith("/"))
                throw invalid(
                        NodeLinks.tr("HTTPUpgrade path must start with /", "HTTPUpgrade 路径必须以 / 开头"));
            hu.addProperty("path", path);
            if (!wsHost.isEmpty()) hu.addProperty("host", wsHost);
            hu.add("protocol", proto);
            proto = hu;
        } else if (transport.equals("grpc")) {
            String sn = field(data, "path", "");
            while (sn.startsWith("/")) sn = sn.substring(1);
            if (sn.isEmpty())
                throw invalid(
                        NodeLinks.tr("Enter gRPC serviceName", "请填写 gRPC 服务名（serviceName）"));
            JsonObject grpc = new JsonObject();
            grpc.addProperty("type", "grpc");
            grpc.addProperty("service_name", sn);
            if (!wsHost.isEmpty()) grpc.addProperty("authority", wsHost);
            if (headerType.equals("multi")) grpc.addProperty("mode", "multi");
            grpc.add("protocol", proto);
            proto = grpc;
        } else if (transport.equals("xhttp")) {
            JsonObject xh = new JsonObject();
            xh.addProperty("type", "xhttp");
            String path = field(data, "path", "/");
            if (!path.startsWith("/"))
                throw invalid(NodeLinks.tr("XHTTP path must start with /", "XHTTP 路径必须以 / 开头"));
            xh.addProperty("path", path);
            if (!wsHost.isEmpty()) xh.addProperty("host", wsHost);
            xh.add("protocol", proto);
            proto = xh;
        }

        if (tls) {
            JsonObject tlsObj = new JsonObject();
            tlsObj.addProperty("type", "tls");
            String defaultName =
                    (transport.equals("ws")
                                    || transport.equals("httpupgrade")
                                    || transport.equals("grpc")
                                    || transport.equals("xhttp"))
                                    && !wsHost.isEmpty()
                            ? wsHost
                            : address;
            if (defaultName.indexOf(':') == defaultName.lastIndexOf(':') && defaultName.contains(":")) {
                defaultName = defaultName.substring(0, defaultName.indexOf(':'));
            }
            tlsObj.addProperty("sni_hostname", field(data, "sni", defaultName));
            String alpn = field(data, "alpn", "");
            if (!alpn.isEmpty()) {
                JsonArray protocols = new JsonArray();
                for (String p : alpn.split(",", -1)) {
                    if (p.trim().isEmpty())
                        throw invalid(NodeLinks.tr("ALPN list contains an empty entry", "ALPN 列表包含空项"));
                    protocols.add(p.trim());
                }
                tlsObj.add("alpn_protocols", protocols);
            } else if (transport.equals("grpc")) {
                JsonArray protocols = new JsonArray();
                protocols.add("h2");
                tlsObj.add("alpn_protocols", protocols);
            }
            if (insecure) tlsObj.addProperty("verify", false);
            tlsObj.add("protocol", proto);
            proto = tlsObj;
        }

        JsonObject outbound = new JsonObject();
        outbound.addProperty("address", ProxyNode.formatEndpoint(address, port));
        outbound.add("protocol", proto);
        return new ProxyNode("VMess", name, address, port, transport, outbound, link);
    }

    private static JsonObject decode(String link) {
        String text = link.trim();
        if (!text.regionMatches(true, 0, "vmess://", 0, 8))
            throw invalid(NodeLinks.tr("Paste a vmess:// share link", "请粘贴 vmess:// 分享链接"));
        if (text.length() > 16384)
            throw invalid(NodeLinks.tr("Share link exceeds 16 KiB", "单条分享链接超过 16 KiB"));
        String body = text.substring(8);
        int hash = body.indexOf('#');
        String name = hash < 0 ? "" : unescape(body.substring(hash + 1));
        if (hash >= 0) body = body.substring(0, hash);
        int queryStart = body.indexOf('?');
        String raw = queryStart < 0 ? body : body.substring(0, queryStart);
        String decoded;
        try {
            byte[] bytes = Base64.getDecoder().decode(raw.replace('-', '+').replace('_', '/'));
            decoded = new String(bytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw invalid(
                    NodeLinks.tr(
                            "Invalid Base64 in share link. Copy the full link and try again",
                            "链接中的 Base64 格式有误，请重新复制完整链接"));
        }
        JsonObject data;
        if (decoded.contains("@") && !decoded.trim().startsWith("{")) {
            data = shadowrocket(decoded, queryStart < 0 ? "" : body.substring(queryStart + 1));
        } else {
            try {
                data = JsonParser.parseString(decoded).getAsJsonObject();
            } catch (RuntimeException e) {
                throw invalid(NodeLinks.tr("Invalid node JSON in share link", "链接中的节点 JSON 格式有误"));
            }
        }
        if (!name.isEmpty() && !data.has("ps")) data.addProperty("ps", name);
        return data;
    }

    // Shadowrocket encodes cipher:uuid@host:port, with transport settings outside Base64.
    private static JsonObject shadowrocket(String authority, String query) {
        URI endpoint;
        try {
            endpoint = URI.create("vmess://" + authority);
        } catch (IllegalArgumentException e) {
            throw invalid(NodeLinks.tr("Invalid server address in share link", "分享链接中的服务器地址格式有误"));
        }
        String info = endpoint.getUserInfo();
        if (info == null || !info.contains(":") || endpoint.getHost() == null
                || !endpoint.getRawPath().isEmpty() || endpoint.getRawQuery() != null || endpoint.getRawFragment() != null) {
            throw invalid(
                    NodeLinks.tr(
                            "Share link must contain encryption method, UUID, server, and port",
                            "分享链接须包含加密方式、UUID、服务器和端口"));
        }
        Map<String, String> options = new HashMap<>();
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int equals = pair.indexOf('=');
            if (equals < 1)
                throw invalid(NodeLinks.tr("Invalid query parameters in share link", "分享链接的查询参数格式有误"));
            options.put(unescape(pair.substring(0, equals)), unescape(pair.substring(equals + 1)));
        }
        String[] auth = info.split(":", 2);
        JsonObject data = new JsonObject();
        data.addProperty("scy", auth[0]);
        data.addProperty("id", auth[1]);
        data.addProperty("add", endpoint.getHost());
        data.addProperty("port", endpoint.getPort());
        data.addProperty("aid", options.getOrDefault("alterId", "0"));
        if (options.containsKey("remarks")) data.addProperty("ps", options.get("remarks"));
        String transport = options.getOrDefault("obfs", "none").toLowerCase(Locale.ROOT);
        if (transport.equals("websocket")) transport = "ws";
        if (transport.equals("none")) transport = "tcp";
        data.addProperty("net", transport);
        data.addProperty("host", NodeLinks.extractObfsHost(options.getOrDefault("obfsParam", "")));
        data.addProperty("path", options.getOrDefault("path", "/"));
        data.addProperty("sni", options.getOrDefault("peer", options.getOrDefault("sni", "")));
        data.addProperty("tls", flag(options.getOrDefault("tls", "0")) ? "tls" : "none");
        String rawInsecure =
                options.getOrDefault(
                        "allowInsecure",
                        options.getOrDefault(
                                "allow-insecure",
                                options.getOrDefault(
                                        "insecure", options.getOrDefault("skip-cert-verify", "0"))));
        data.addProperty("allowInsecure", flag(rawInsecure));
        if (!flag(options.getOrDefault("udp", "1")))
            throw invalid(
                    NodeLinks.tr(
                            "Nodes with UDP forwarding disabled are not supported",
                            "当前不支持禁用 UDP 转发的节点"));
        return data;
    }

    private static boolean flag(String value) {
        if (value.equals("1") || value.equalsIgnoreCase("true")) return true;
        if (value.equals("0") || value.equalsIgnoreCase("false")) return false;
        throw invalid(NodeLinks.tr("Flag parameter in link must be 0 or 1", "链接中的开关参数须为 0 或 1"));
    }

    private static String unescape(String value) {
        try {
            return URLDecoder.decode(value.replace("+", "%2B"), "UTF-8");
        } catch (IllegalArgumentException e) {
            throw invalid(
                    NodeLinks.tr(
                            "Link parameter contains invalid percent-encoding",
                            "链接参数含有无效的百分号编码"));
        } catch (UnsupportedEncodingException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static String field(JsonObject data, String name, String fallback) {
        JsonElement value = data.get(name);
        if (value == null || value.isJsonNull()) return fallback;
        if (!(value instanceof JsonPrimitive))
            throw invalid(NodeLinks.tr("Invalid format for field " + name, name + " 字段格式有误"));
        String text = value.getAsString().trim();
        if (text.chars().anyMatch(Character::isISOControl))
            throw invalid(
                    NodeLinks.tr("Field " + name + " contains control characters", name + " 字段含控制字符"));
        return text.isEmpty() ? fallback : text;
    }

    private static int number(String value, String message) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw invalid(message);
        }
    }

    private static IllegalArgumentException invalid(String message) {
        return new IllegalArgumentException(message);
    }
}
