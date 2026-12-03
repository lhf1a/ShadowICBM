package dev.shadowicbm;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;

/** Also runnable on a build host with a matching xray executable. Uses synthetic node identities. */
public final class VmessChecks {
    private static final String UUID = "30896551-9f15-483c-888d-b510df0a5d32";

    private static JsonObject fixture() {
        JsonObject node = new JsonObject();
        node.addProperty("add", "node.example");
        node.addProperty("port", 443);
        node.addProperty("id", UUID);
        node.addProperty("ps", "测试节点🚇");
        return node;
    }

    private static String share(JsonObject data, boolean urlSafe) {
        Base64.Encoder encoder = urlSafe ? Base64.getUrlEncoder().withoutPadding() : Base64.getEncoder();
        return "vmess://" + encoder.encodeToString(data.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
    }

    private static void rejects(String link, String reasonEn, String reasonZh) {
        try {
            VmessNode.parse(link);
            throw new AssertionError("accepted invalid link, expected " + reasonEn + " / " + reasonZh);
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage().toLowerCase(java.util.Locale.ROOT);
            check(
                    msg.contains(reasonEn.toLowerCase(java.util.Locale.ROOT))
                            || e.getMessage().contains(reasonZh),
                    e.getMessage());
        }
    }

    private static void invalidField(String key, String value, String reasonEn, String reasonZh) {
        JsonObject input = fixture();
        input.addProperty(key, value);
        rejects(share(input, true), reasonEn, reasonZh);
    }

    static void run(Path configs) throws Exception {
        String[] transports = {"tcp", "ws"};
        for (String transport : transports) {
            for (boolean tls : new boolean[]{false, true}) {
                JsonObject source = fixture();
                source.addProperty("net", transport);
                source.addProperty("tls", tls ? "tls" : "");
                source.addProperty("host", "front.example");
                source.addProperty("path", "/vmess?ed=2048");
                source.addProperty("sni", "tls.example");
                source.addProperty("alpn", "http/1.1");
                source.addProperty("fp", "chrome");
                ProxyNode node = VmessNode.parse(share(source, true));
                check(node.key.equals(VmessNode.parse(share(source, false)).key), "base64 variants");
                check(node.name.equals("测试节点🚇"), "Unicode name");
                com.google.gson.JsonArray root = JsonParser.parseString(node.config()).getAsJsonArray();
                JsonObject proxyGroup = root.get(0).getAsJsonObject();
                JsonObject out =
                        proxyGroup
                                .getAsJsonArray("client_chains")
                                .get(0)
                                .getAsJsonArray()
                                .get(0)
                                .getAsJsonObject();
                JsonObject tun = root.get(2).getAsJsonObject();
                check(tun.has("device_fd"), "TUN");
                JsonObject proto = out.getAsJsonObject("protocol");
                check(node.transport.equals(transport), "transport");
                check(tls == proto.get("type").getAsString().equals("tls"), "TLS enabled");
                if (tls) {
                    check(proto.get("sni_hostname").getAsString().equals("tls.example"), "SNI");
                    check(proto.getAsJsonArray("alpn_protocols").get(0).getAsString().equals("http/1.1"), "ALPN");
                    proto = proto.getAsJsonObject("protocol");
                }
                if (transport.equals("ws")) {
                    check(proto.get("type").getAsString().equals("websocket"), "WS type");
                    check(proto.getAsJsonObject("matching_headers").get("Host").getAsString().equals("front.example"), "Host");
                    check(proto.get("matching_path").getAsString().equals("/vmess?ed=2048"), "path");
                    proto = proto.getAsJsonObject("protocol");
                }
                check(proto.get("type").getAsString().equals("vmess"), "VMess outbound");
                check(proto.get("user_id").getAsString().equals(UUID), "UUID");
                source.addProperty("ps", "renamed");
                check(node.key.equals(VmessNode.parse(share(source, false)).key), "duplicate identity");
                source.addProperty("port", "8443");
                check(!node.key.equals(VmessNode.parse(share(source, false)).key), "different endpoint identity");
                if (configs != null) {
                    Path path = configs.resolve(transport + (tls ? "-tls" : "") + ".json");
                    Files.write(path, node.config().getBytes(StandardCharsets.UTF_8));
                }
            }
        }
        String identity = Base64.getEncoder().withoutPadding().encodeToString(
                ("auto:" + UUID + "@node.example:443").getBytes(StandardCharsets.UTF_8));
        String rocket = "vmess://" + identity + "?path=%2Fexample&obfsParam=front.example&obfs=websocket&tls=1&udp=1&alterId=0";
        ProxyNode imported = VmessNode.parse(rocket);
        JsonObject equivalent = fixture();
        equivalent.addProperty("net", "ws");
        equivalent.addProperty("host", "front.example");
        equivalent.addProperty("path", "/example");
        equivalent.addProperty("tls", "tls");
        check(imported.key.equals(VmessNode.parse(share(equivalent, false)).key), "Shadowrocket WS, SNI fallback and TLS");
        check(imported.name.equals("node.example"), "Shadowrocket fallback name");
        check(VmessNode.parse(rocket + "#Test%20node").name.equals("Test node"), "escaped name");
        rejects(rocket.replace("websocket", "quic"), "transport", "传输");
        rejects(rocket.replace("alterId=0", "alterId=32"), "alterId", "alterId");
        rejects(rocket + "&path=%XX", "percent", "百分号");
        rejects("https://example.org", "vmess://", "vmess://");
        rejects("vmess://!!", "Base64", "Base64");
        rejects("vmess://W10", "JSON", "JSON");
        invalidField("id", "1-2-3-4-5", "UUID", "UUID");
        invalidField("port", "65536", "port", "端口");
        invalidField("port", "1.5", "port", "端口");
        invalidField("aid", "64", "alterId", "alterId");
        invalidField("net", "quic", "transport", "传输");
        invalidField("tls", "reality", "TLS", "TLS");
        invalidField("type", "http", "camouflage", "伪装");
        invalidField("scy", "invalid", "encryption", "加密");
        invalidField("allowInsecure", "maybe", "certificate", "证书");
        invalidField("add", "proxy.example/path", "address", "地址");

        JsonObject insecure = fixture();
        insecure.addProperty("tls", "tls");
        insecure.addProperty("allowInsecure", "1");
        JsonObject insecureTls =
                JsonParser.parseString(VmessNode.parse(share(insecure, true)).config())
                        .getAsJsonArray()
                        .get(0)
                        .getAsJsonObject()
                        .getAsJsonArray("client_chains")
                        .get(0)
                        .getAsJsonArray()
                        .get(0)
                        .getAsJsonObject()
                        .getAsJsonObject("protocol");
        check(!insecureTls.get("verify").getAsBoolean(), "VMess allowInsecure sets verify=false");
    }

    public static void main(String[] args) throws Exception {
        run(Paths.get(args[0]));
        System.out.println("VMess import and outbound configuration checks passed.");
    }
}
