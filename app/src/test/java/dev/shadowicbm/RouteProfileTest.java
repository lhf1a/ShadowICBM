package dev.shadowicbm;

import static org.junit.Assert.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

public final class RouteProfileTest {
    private final RouteProfile profile =
            RouteProfile.parse(
                    "[Rule]\nDOMAIN,mail.example.org,PROXY\n"
                            + "DOMAIN-SUFFIX,example.org,DIRECT\nDOMAIN-KEYWORD,blocked,REJECT\n"
                            + "IP-CIDR,192.0.2.128/25,DIRECT,no-resolve\nIP-CIDR6,2001:db8::/32,REJECT\nFINAL,PROXY");
    private final String base =
            "[{\"client_group\":\"PROXY\",\"client_chains\":[[{\"address\":\"example.org:443\",\"protocol\":{\"type\":\"vmess\",\"cipher\":\"aes-128-gcm\",\"user_id\":\"30896551-9f15-483c-888d-b510df0a5d32\"}}]]},"
                    + "{\"client_group\":\"DIRECT\",\"client_chains\":[[{\"protocol\":{\"type\":\"direct\"}}]]},"
                    + "{\"device_fd\":0,\"mtu\":1500,\"tcp_enabled\":true,\"udp_enabled\":true,\"icmp_enabled\":true,\"sniff\":true,\"dns\":{\"servers\":[\"udp://1.1.1.1\"]},\"rules\":[]}]";

    @Test
    public void preservesOrderBoundariesAndFallback() {
        assertEquals("PROXY", profile.policyFor("mail.example.org", RouteProfile.CONFIG));
        assertEquals("DIRECT", profile.policyFor("A.Example.Org.", RouteProfile.CONFIG));
        assertEquals("PROXY", profile.policyFor("notexample.org", RouteProfile.CONFIG));
        assertEquals("REJECT", profile.policyFor("blocked.example", RouteProfile.CONFIG));
        assertEquals("PROXY", profile.policyFor("192.0.2.127", RouteProfile.CONFIG));
        assertEquals("DIRECT", profile.policyFor("192.0.2.128", RouteProfile.CONFIG));
        assertEquals("REJECT", profile.policyFor("2001:db8::45", RouteProfile.CONFIG));
        assertEquals("DIRECT", profile.policyFor("blocked.example", RouteProfile.DIRECT));
    }

    @Test
    public void compilesRulesAndMtuForTheActiveMode() {
        JsonArray cfg =
                JsonParser.parseString(profile.apply(base, RouteProfile.CONFIG, 1400))
                        .getAsJsonArray();
        JsonObject tun = cfg.get(2).getAsJsonObject();
        assertEquals(1400, tun.get("mtu").getAsInt());
        assertTrue(tun.get("sniff").getAsBoolean());
        JsonArray rules = tun.getAsJsonArray("rules");
        // 5 routing rules + 1 FINAL fallback rule
        assertEquals(6, rules.size());
        assertEquals("block", rules.get(2).getAsJsonObject().get("action").getAsString());
        assertEquals("PROXY", rules.get(5).getAsJsonObject().get("client_chain").getAsString());

        JsonArray direct =
                JsonParser.parseString(profile.apply(base, RouteProfile.DIRECT, 1500))
                        .getAsJsonArray();
        JsonObject directTun = direct.get(2).getAsJsonObject();
        assertFalse(directTun.get("sniff").getAsBoolean());
        assertEquals(1, directTun.getAsJsonArray("rules").size());
        assertEquals(
                "DIRECT",
                directTun.getAsJsonArray("rules").get(0).getAsJsonObject().get("client_chain").getAsString());
    }

    @Test
    public void parsesFullShadowrocketConfigWithSectionsGeoipGroupsAndSkips() {
        String sr =
                "\uFEFF#!MANAGED-CONFIG https://example.com/sr.conf\r\n"
                        + "[General]\r\n"
                        + "bypass-system = true\r\n"
                        + "dns-server = 1.1.1.1,8.8.8.8\r\n"
                        + "\r\n"
                        + "[Proxy Group]\r\n"
                        + "Apple = select, DIRECT, PROXY\r\n"
                        + "Media = select, PROXY, DIRECT\r\n"
                        + "\r\n"
                        + "[Rule]\r\n"
                        + "DOMAIN-SUFFIX,.apple.com,Apple\r\n"
                        + "DOMAIN-SUFFIX,ads.example.com,REJECT-TINYGIF // adblock\r\n"
                        + "DOMAIN-KEYWORD,youtube,Media,force-remote-dns # comment\r\n"
                        + "IP-CIDR,2001:b28:f23d::/48,Proxy\r\n"
                        + "USER-AGENT,MicroMessenger*,DIRECT\r\n"
                        + "URL-REGEX,^http://ad\\.example\\.com,REJECT\r\n"
                        + "RULE-SET,https://example.com/list.conf,PROXY\r\n"
                        + "GEOIP,LAN,DIRECT\r\n"
                        + "GEOIP,CN,DIRECT,no-resolve\r\n"
                        + "FINAL,PROXY,dns-failed\r\n"
                        + "\r\n"
                        + "[Host]\r\n"
                        + "localhost = 127.0.0.1\r\n"
                        + "\r\n"
                        + "[URL Rewrite]\r\n"
                        + "^https?://(www.)?g.cn https://www.google.com 302\r\n"
                        + "\r\n"
                        + "[MITM]\r\n"
                        + "enable = true\r\n"
                        + "hostname = *.example.com\r\n";

        RouteProfile parsed = RouteProfile.parse(sr);
        assertEquals(6, parsed.ruleCount());
        assertEquals(3, parsed.skipped);
        assertEquals("DIRECT", parsed.policyFor("www.apple.com", RouteProfile.CONFIG));
        assertEquals("REJECT", parsed.policyFor("ads.example.com", RouteProfile.CONFIG));
        assertEquals("PROXY", parsed.policyFor("m.youtube.com", RouteProfile.CONFIG));
        assertEquals("PROXY", parsed.policyFor("2001:b28:f23d::1", RouteProfile.CONFIG));
        assertEquals("DIRECT", parsed.policyFor("192.168.1.10", RouteProfile.CONFIG));
        assertEquals("DIRECT", parsed.policyFor("fe80::1", RouteProfile.CONFIG));
        assertEquals("PROXY", parsed.policyFor("unmatched.example.net", RouteProfile.CONFIG));

        JsonArray cfg =
                JsonParser.parseString(
                                parsed.apply(
                                        base,
                                        RouteProfile.CONFIG,
                                        1500,
                                        "223.5.5.5",
                                        "/data/geoip-cn.srs",
                                        42))
                        .getAsJsonArray();
        JsonObject rsGroup = cfg.get(0).getAsJsonObject();
        assertEquals("geoip-cn", rsGroup.get("rule_source_group").getAsString());
        assertEquals("/data/geoip-cn.srs", rsGroup.getAsJsonArray("rules").get(0).getAsString());

        JsonObject tun = cfg.get(3).getAsJsonObject();
        assertEquals(42, tun.get("device_fd").getAsInt());
        assertEquals(
                "udp://223.5.5.5",
                tun.getAsJsonObject("dns").getAsJsonArray("servers").get(0).getAsString());
        assertTrue(tun.get("sniff").getAsBoolean());
        JsonArray rules = tun.getAsJsonArray("rules");
        // 3 domain rules + 1 ip_cidr + 2 geoip + 1 FINAL = 7
        assertEquals(7, rules.size());
        assertEquals("block", rules.get(1).getAsJsonObject().get("action").getAsString());
        assertEquals(
                "geoip-cn",
                rules.get(5)
                        .getAsJsonObject()
                        .getAsJsonObject("conditions")
                        .get("rule_source_group")
                        .getAsString());
        assertEquals("PROXY", rules.get(6).getAsJsonObject().get("client_chain").getAsString());
    }

    @Test
    public void suggestsCleanConfFilenamesFromUrls() {
        assertEquals("sr_cnip.conf", RouteProfile.suggestName(URI.create("https://example.com/rules/sr_cnip.conf?raw=1")));
        assertEquals("myrules.conf", RouteProfile.suggestName(URI.create("https://example.com/myrules")));
        assertEquals("remote-default.conf", RouteProfile.suggestName(URI.create("https://example.com/default.conf")));
        assertEquals("example.com.conf", RouteProfile.suggestName(URI.create("https://example.com/")));
        assertEquals(
                "Provider.conf",
                RouteProfile.suggestName(
                        URI.create("https://example.com/sub?token=abc"),
                        "attachment; filename=\"Provider.conf\"; filename*=utf-8''Provider.conf"));
        assertEquals(
                "remote-default.conf",
                RouteProfile.suggestName(
                        URI.create("https://example.com/sub"),
                        "attachment; filename=\"default.conf\""));
    }

    @Test
    public void fetchesAndValidatesRemoteShadowrocketConfigOverHttp() throws Exception {
        String body =
                "[General]\nbypass-system = true\n"
                        + "[Proxy]\nHK 01 = trojan, hk.example.com, 443, password=secret\n"
                        + "[Rule]\nDOMAIN,special.example.com,HK 01\n"
                        + "IP-ASN,132203,DIRECT,no-resolve\n"
                        + "DOMAIN-SUFFIX,cn,DIRECT\nFINAL,PROXY\n";
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            FutureTask<Void> reply =
                    new FutureTask<>(
                            () -> {
                                try (Socket sock = server.accept()) {
                                    BufferedReader reader =
                                            new BufferedReader(
                                                    new InputStreamReader(sock.getInputStream()));
                                    assertTrue(reader.readLine().startsWith("GET /download?id=1 "));
                                    String h;
                                    String ua = "";
                                    while ((h = reader.readLine()) != null && !h.isEmpty()) {
                                        if (h.toLowerCase(java.util.Locale.ROOT).startsWith("user-agent:")) {
                                            ua = h.substring("user-agent:".length()).trim();
                                        }
                                    }
                                    if (!ua.startsWith("Shadowrocket/")) {
                                        sock.getOutputStream()
                                                .write(
                                                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                                                .getBytes(StandardCharsets.US_ASCII));
                                        return null;
                                    }
                                    byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                                    sock.getOutputStream()
                                            .write(
                                                    ("HTTP/1.1 200 OK\r\n"
                                                                    + "Content-Disposition: attachment; filename=\"Provider.conf\"; filename*=utf-8''Provider.conf\r\n"
                                                                    + "Content-Length: "
                                                                    + payload.length
                                                                    + "\r\nConnection: close\r\n\r\n")
                                                            .getBytes(StandardCharsets.US_ASCII));
                                    sock.getOutputStream().write(payload);
                                }
                                return null;
                            });
            new Thread(reply).start();
            String url = "http://127.0.0.1:" + server.getLocalPort() + "/download?id=1";
            RouteProfile.RemoteConfig remote = RouteProfile.fetch(url);
            reply.get(5, TimeUnit.SECONDS);
            assertEquals("Provider.conf", remote.name);
            assertEquals(url, remote.url);
            assertEquals("PROXY", remote.profile.policyFor("special.example.com", RouteProfile.CONFIG));
            assertEquals("DIRECT", remote.profile.policyFor("gov.cn", RouteProfile.CONFIG));
            assertEquals(1, remote.profile.skipped);
        }
    }

    @Test
    public void buildsLoopbackHttpProbeServerConfig() {
        JsonArray cfg =
                JsonParser.parseString(
                                RouteProfile.probeServerConfig(base, "PROXY", 18080, "223.5.5.5"))
                        .getAsJsonArray();
        assertEquals(3, cfg.size());
        for (int i = 0; i < cfg.size(); i++) {
            assertFalse(cfg.get(i).getAsJsonObject().has("device_fd"));
        }
        JsonObject server = cfg.get(2).getAsJsonObject();
        assertEquals("127.0.0.1:18080", server.get("address").getAsString());
        assertEquals("http", server.getAsJsonObject("protocol").get("type").getAsString());
        assertEquals(
                "udp://223.5.5.5",
                server.getAsJsonObject("dns").getAsJsonArray("servers").get(0).getAsString());
        assertEquals(
                "PROXY",
                server.getAsJsonArray("rules")
                        .get(0)
                        .getAsJsonObject()
                        .get("client_chain")
                        .getAsString());
    }

    @Test
    public void parsesClashYamlSubscriptionFallbackAndRelaxedIniConfigs() throws Exception {
        String uuid = "30896551-9f15-483c-888d-b510df0a5d32";
        String pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        String clashYaml =
                "mixed-port: 7890\n"
                        + "proxies:\n"
                        + "  - {name: V1, type: vless, server: v1.example.org, port: 443, uuid: "
                        + uuid
                        + ", tls: true, network: xhttp, servername: sni.example.org, reality-opts: {public-key: "
                        + pbk
                        + ", short-id: a1b2c3}, xhttp-opts: {path: no-leading-slash, mode: auto, headers: {Host: h.example.org, User-Agent: custom}}}\n"
                        + "proxy-groups:\n"
                        + "  - {name: SELECT, type: select, proxies: [V1]}\n"
                        + "rules:\n"
                        + "  - DOMAIN-SUFFIX,google.com,SELECT\n"
                        + "  - DOMAIN-SUFFIX,cn,DIRECT\n"
                        + "  - DOMAIN-KEYWORD,adtrack,REJECT\n"
                        + "  - GEOIP,CN,DIRECT\n"
                        + "  - GEOSITE,category-ads-all,REJECT\n"
                        + "  - MATCH,SELECT\n";
        RouteProfile clashProfile = RouteProfile.parse(clashYaml);
        assertEquals(4, clashProfile.ruleCount());
        assertEquals(1, clashProfile.skipped);
        assertEquals("PROXY", clashProfile.policyFor("play.google.com", RouteProfile.CONFIG));
        assertEquals("DIRECT", clashProfile.policyFor("example.cn", RouteProfile.CONFIG));
        assertEquals("REJECT", clashProfile.policyFor("my-adtrack-host.example", RouteProfile.CONFIG));
        assertEquals("PROXY", clashProfile.policyFor("unknown.example.net", RouteProfile.CONFIG));
        SubscriptionFeed clashNodes = SubscriptionFeed.parseConfigProxies(clashYaml);
        assertNotNull(clashNodes);
        assertEquals(1, clashNodes.links.size());

        // Unknown sections, undeclared custom policies, and trailing rules after FINAL are accepted.
        String relaxedIni =
                "[WireGuard wg0]\n"
                        + "private-key = abc\n"
                        + "[Custom Extra]\n"
                        + "foo = bar\n"
                        + "[Rule]\n"
                        + "DOMAIN-SUFFIX,openai.com,AI_Group\n"
                        + "FINAL,UnknownGroup\n"
                        + "DOMAIN,ignored.example.com,DIRECT\n";
        RouteProfile relaxed = RouteProfile.parse(relaxedIni);
        assertEquals(1, relaxed.ruleCount());
        assertEquals("PROXY", relaxed.policyFor("chat.openai.com", RouteProfile.CONFIG));
        assertEquals("PROXY", relaxed.policyFor("ignored.example.com", RouteProfile.CONFIG));

        // Base64 node subscription (with unslashed xhttp path + padded pbk) parses as valid config + nodes.
        String rawVless =
                "vless://"
                        + uuid
                        + "@v1.example.org:443?type=xhttp&security=reality&path=abc123&mode=auto&sni=sni.example.org&pbk="
                        + pbk
                        + "%3D&sid=a1b2c3#Node1\n";
        String b64 =
                java.util.Base64.getEncoder()
                        .encodeToString(rawVless.getBytes(StandardCharsets.UTF_8));
        RouteProfile b64Profile = RouteProfile.parse(b64);
        assertEquals(0, b64Profile.ruleCount());
        assertEquals("PROXY", b64Profile.policyFor("example.org", RouteProfile.CONFIG));
        SubscriptionFeed b64Nodes = SubscriptionFeed.parseConfigProxies(b64);
        assertNotNull(b64Nodes);
        assertEquals(1, b64Nodes.links.size());

        // Adaptive fetch: Shadowrocket UA returns Base64 nodes; Clash UA returns full Clash YAML with rules.
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            FutureTask<Void> reply =
                    new FutureTask<>(
                            () -> {
                                for (int i = 0; i < 2; i++) {
                                    try (Socket sock = server.accept()) {
                                        BufferedReader reader =
                                                new BufferedReader(
                                                        new InputStreamReader(sock.getInputStream()));
                                        reader.readLine();
                                        String h;
                                        String ua = "";
                                        while ((h = reader.readLine()) != null && !h.isEmpty()) {
                                            if (h.toLowerCase(java.util.Locale.ROOT)
                                                    .startsWith("user-agent:")) {
                                                ua = h.substring("user-agent:".length()).trim();
                                            }
                                        }
                                        String body = ua.startsWith("Shadowrocket/") ? b64 : clashYaml;
                                        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                                        sock.getOutputStream()
                                                .write(
                                                        ("HTTP/1.1 200 OK\r\nContent-Length: "
                                                                        + payload.length
                                                                        + "\r\nConnection: close\r\n\r\n")
                                                                .getBytes(StandardCharsets.US_ASCII));
                                        sock.getOutputStream().write(payload);
                                    }
                                }
                                return null;
                            });
            new Thread(reply).start();
            String longHash = "a".repeat(120) + ".dat";
            String url = "http://127.0.0.1:" + server.getLocalPort() + "/v1/open/bfs/" + longHash;
            RouteProfile.RemoteConfig remote = RouteProfile.fetch(url);
            reply.get(5, TimeUnit.SECONDS);
            assertEquals("127.0.0.1.conf", remote.name);
            assertEquals(4, remote.profile.ruleCount());
            assertEquals("DIRECT", remote.profile.policyFor("gov.cn", RouteProfile.CONFIG));
            SubscriptionFeed synced = SubscriptionFeed.parseConfigProxies(remote.body);
            assertNotNull(synced);
            assertEquals(1, synced.links.size());
        }

        // URL with #fragment remark uses fragment as friendly config name.
        assertEquals(
                "MySub.conf",
                RouteProfile.suggestName(
                        URI.create("https://sub.example.com/v1/" + "x".repeat(90) + ".dat#MySub")));
    }

    @Test
    public void rejectsInvalidSyntaxAndBadCidrsWithLineNumbers() {
        String err =
                assertThrows(
                                IllegalArgumentException.class,
                                () -> RouteProfile.parse("[Rule]\nBOGUS-RULE,foo,DIRECT"))
                        .getMessage();
        assertTrue(err, err.contains("第 2 行") || err.contains("Line 2"));
        assertThrows(
                IllegalArgumentException.class,
                () -> RouteProfile.parse("[Rule]\nIP-CIDR6,192.0.2.2/32,PROXY"));
        assertThrows(
                IllegalArgumentException.class,
                () -> RouteProfile.parse("<html><body>404</body></html>"));
        assertThrows(IllegalArgumentException.class, () -> profile.explain("https://example.org"));
    }
}
