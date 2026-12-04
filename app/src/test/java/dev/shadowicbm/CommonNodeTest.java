package dev.shadowicbm;

import static org.junit.Assert.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

public final class CommonNodeTest {
    private static final String ID = "30896551-9f15-483c-888d-b510df0a5d32";
    private static final String WG_PRIV = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String WG_PUB =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final String SS2022_KEY =
            Base64.getEncoder().encodeToString("0123456789abcdef".getBytes(StandardCharsets.UTF_8));

    private static JsonObject outbound(ProxyNode node) {
        return JsonParser.parseString(node.config())
                .getAsJsonArray()
                .get(0)
                .getAsJsonObject()
                .getAsJsonArray("client_chains")
                .get(0)
                .getAsJsonArray()
                .get(0)
                .getAsJsonObject();
    }

    @Test
    public void manualFieldsRoundTripAndKeepIdentityWhenRenamed() {
        for (String type : NodeLinks.TYPES) {
            if (type.equals("Subscribe")) continue;
            Map<String, String> f = new LinkedHashMap<>();
            f.put("address", "2001:db8::1");
            f.put("port", "443");
            f.put("name", "备注 #一");
            f.put("uuid", ID);
            f.put("user", "user@a");
            f.put("password", "p:/ %#中");
            f.put("privateKey", WG_PRIV);
            f.put("publicKey", WG_PUB);
            f.put("localAddress", "172.16.0.2/32");
            ProxyNode node = ProxyNode.parse(NodeLinks.fromFields(type, f));
            assertEquals(type, node.protocol);
            assertEquals("备注 #一", node.name);
            assertEquals("[2001:db8::1]:443", node.endpoint());
            assertEquals(node.key, ProxyNode.parse(node.shareAs("二")).key);
            assertEquals("二", ProxyNode.parse(node.shareAs("二")).name);
            JsonObject out = outbound(node);
            if (type.equals("HTTP")
                    || type.equals("HTTPS")
                    || type.equals("HTTP2")
                    || type.equals("NaiveProxy")
                    || type.equals("SOCKS5")
                    || type.equals("SOCKS5-TLS")) {
                JsonObject proto = out.getAsJsonObject("protocol");
                if ("tls".equals(proto.get("type").getAsString())) {
                    proto = proto.getAsJsonObject("protocol");
                }
                assertEquals("user@a", proto.get("username").getAsString());
                assertEquals("p:/ %#中", proto.get("password").getAsString());
            }
        }
    }

    @Test
    public void verifiesTransportAndRejectsUnsupportedModes() {
        String base = "vless://" + ID + "@example.org:443";
        ProxyNode n =
                ProxyNode.parse(
                        base
                                + "?type=ws&security=tls&host=ws.example.org&path=%2Fws&sni=sni.example.org");
        JsonObject tls = outbound(n).getAsJsonObject("protocol");
        assertEquals("tls", tls.get("type").getAsString());
        assertEquals("sni.example.org", tls.get("sni_hostname").getAsString());
        JsonObject ws = tls.getAsJsonObject("protocol");
        assertEquals("websocket", ws.get("type").getAsString());
        assertEquals("/ws", ws.get("matching_path").getAsString());
        assertEquals("ws.example.org", ws.getAsJsonObject("matching_headers").get("Host").getAsString());

        ProxyNode xhttp = ProxyNode.parse(base + "?type=splithttp&security=tls&path=%2Fxh&host=xh.example.org");
        JsonObject xh = outbound(xhttp).getAsJsonObject("protocol").getAsJsonObject("protocol");
        assertEquals("xhttp", xh.get("type").getAsString());
        assertEquals("/xh", xh.get("path").getAsString());
        assertEquals("xh.example.org", xh.get("host").getAsString());

        ProxyNode socksTls = ProxyNode.parse("socks5+tls://u:p@example.org:1080?sni=socks.example.org");
        assertEquals("SOCKS5-TLS", socksTls.protocol);
        assertEquals("tls", outbound(socksTls).getAsJsonObject("protocol").get("type").getAsString());
        assertEquals(
                "socks",
                outbound(socksTls)
                        .getAsJsonObject("protocol")
                        .getAsJsonObject("protocol")
                        .get("type")
                        .getAsString());

        ProxyNode anyTls =
                ProxyNode.parse(
                        "anytls://secret@any.example.org:443?sni=sni.example.org&insecure=1&alpn=h2#Any");
        assertEquals("AnyTLS", anyTls.protocol);
        JsonObject anyTlsProto = outbound(anyTls).getAsJsonObject("protocol");
        assertEquals("tls", anyTlsProto.get("type").getAsString());
        assertFalse(anyTlsProto.get("verify").getAsBoolean());
        assertEquals("sni.example.org", anyTlsProto.get("sni_hostname").getAsString());
        assertEquals("anytls", anyTlsProto.getAsJsonObject("protocol").get("type").getAsString());
        assertEquals("secret", anyTlsProto.getAsJsonObject("protocol").get("password").getAsString());
        assertEquals("ANYTLS / TLS / SCV", anyTls.description());
        assertEquals("VLESS / WS / TLS", n.description());

        ProxyNode vlessInsecure =
                ProxyNode.parse(base + "?security=tls&sni=sni.example.org&allowInsecure=1");
        assertFalse(outbound(vlessInsecure).getAsJsonObject("protocol").get("verify").getAsBoolean());
        assertFalse(outbound(n).getAsJsonObject("protocol").has("verify"));

        ProxyNode grpcNode =
                ProxyNode.parse(
                        base + "?type=grpc&security=tls&serviceName=my.svc&host=grpc.example.org&mode=multi");
        assertEquals("VLESS / GRPC / TLS", grpcNode.description());
        JsonObject grpcTls = outbound(grpcNode).getAsJsonObject("protocol");
        assertEquals("h2", grpcTls.getAsJsonArray("alpn_protocols").get(0).getAsString());
        JsonObject grpcObj = grpcTls.getAsJsonObject("protocol");
        assertEquals("grpc", grpcObj.get("type").getAsString());
        assertEquals("my.svc", grpcObj.get("service_name").getAsString());
        assertEquals("grpc.example.org", grpcObj.get("authority").getAsString());
        assertEquals("multi", grpcObj.get("mode").getAsString());
        ProxyNode grpcRebuilt =
                ProxyNode.parse(NodeLinks.fromFields("VLESS", grpcNode.toFields()));
        assertEquals(grpcNode.key, grpcRebuilt.key);

        ProxyNode huNode =
                ProxyNode.parse(
                        base + "?type=httpupgrade&security=tls&path=%2Fup&host=up.example.org");
        assertEquals("VLESS / HTTPUPGRADE / TLS", huNode.description());
        JsonObject huObj = outbound(huNode).getAsJsonObject("protocol").getAsJsonObject("protocol");
        assertEquals("httpupgrade", huObj.get("type").getAsString());
        assertEquals("/up", huObj.get("path").getAsString());
        assertEquals("up.example.org", huObj.get("host").getAsString());
        ProxyNode huRebuilt = ProxyNode.parse(NodeLinks.fromFields("VLESS", huNode.toFields()));
        assertEquals(huNode.key, huRebuilt.key);

        ProxyNode vmessGrpc =
                ProxyNode.parse(
                        VmessNode.share(
                                JsonParser.parseString(
                                                "{\"add\":\"vg.example.org\",\"port\":443,\"id\":\""
                                                        + ID
                                                        + "\",\"scy\":\"aes-128-gcm\",\"net\":\"grpc\",\"type\":\"multi\",\"tls\":\"tls\",\"path\":\"vmess.svc\",\"host\":\"vg.example.org\",\"ps\":\"VMess gRPC\"}")
                                        .getAsJsonObject()));
        assertEquals("VMESS / GRPC / TLS", vmessGrpc.description());
        assertEquals(
                vmessGrpc.key,
                ProxyNode.parse(NodeLinks.fromFields("VMess", vmessGrpc.toFields())).key);

        ProxyNode vmessHu =
                ProxyNode.parse(
                        VmessNode.share(
                                JsonParser.parseString(
                                                "{\"add\":\"vh.example.org\",\"port\":443,\"id\":\""
                                                        + ID
                                                        + "\",\"scy\":\"aes-128-gcm\",\"net\":\"httpupgrade\",\"tls\":\"tls\",\"path\":\"/vh\",\"host\":\"vh.example.org\",\"ps\":\"VMess HU\"}")
                                        .getAsJsonObject()));
        assertEquals("VMESS / HTTPUPGRADE / TLS", vmessHu.description());
        assertEquals(
                vmessHu.key,
                ProxyNode.parse(NodeLinks.fromFields("VMess", vmessHu.toFields())).key);

        SubscriptionFeed transClash =
                SubscriptionFeed.parse(
                        "proxies:\n"
                                + "  - {name: VGrpc, type: vless, server: g.example.org, port: 443, uuid: "
                                + ID
                                + ", tls: true, network: grpc, grpc-opts: {grpc-service-name: gun.svc}}\n"
                                + "  - {name: VHu, type: trojan, server: h.example.org, port: 443, password: sec, network: httpupgrade, httpupgrade-opts: {path: /up, host: h.example.org}}\n");
        assertEquals(2, transClash.links.size());
        assertEquals("VLESS / GRPC / TLS", ProxyNode.parse(transClash.links.get(0)).description());
        assertEquals("TROJAN / HTTPUPGRADE / TLS", ProxyNode.parse(transClash.links.get(1)).description());

        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse(base + "?type=grpc&security=tls"));
        assertThrows(
                IllegalArgumentException.class, () -> ProxyNode.parse(base + "?allowInsecure=maybe"));
        assertThrows(IllegalArgumentException.class, () -> ProxyNode.parse(base + "?type=quic"));
        assertThrows(
                IllegalArgumentException.class, () -> ProxyNode.parse(base + "?headerType=http"));
        assertEquals(443, ProxyNode.parse("https://name:pass@proxy.example").port);
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("https://feed.example?token=subscription"));
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("ss://YWVzLTEyOC1nY206cA@example.org:443?plugin=obfs"));
        String legacy =
                "ss://"
                        + Base64.getEncoder()
                                .encodeToString(
                                        "aes-128-gcm:p@ss@host.example:8388"
                                                .getBytes(StandardCharsets.UTF_8));
        assertEquals(
                "p@ss",
                outbound(ProxyNode.parse(legacy))
                        .getAsJsonObject("protocol")
                        .get("password")
                        .getAsString());
    }

    @Test
    public void parsesTuicSnellHttp2NaiveHy2HoppingAndVlessNativeEncryption() {
        String vlessEnc =
                "mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I";

        ProxyNode tuic =
                ProxyNode.parse(
                        "tuic://"
                                + ID
                                + ":tuicpass@tuic.example.org:8443?sni=sni.tuic.example.org&alpn=h3&udp_relay_mode=quic&heartbeat_interval=15&allow_insecure=1#TUIC");
        assertEquals("TUIC", tuic.protocol);
        assertEquals("TUIC / QUIC / TLS / SCV", tuic.description());
        JsonObject tuicOut = outbound(tuic);
        assertEquals("quic", tuicOut.get("transport").getAsString());
        assertFalse(tuicOut.getAsJsonObject("quic_settings").get("verify").getAsBoolean());
        JsonObject tuicProto = tuicOut.getAsJsonObject("protocol");
        assertEquals("tuic", tuicProto.get("type").getAsString());
        assertEquals(ID, tuicProto.get("uuid").getAsString());
        assertEquals("tuicpass", tuicProto.get("password").getAsString());
        assertEquals("quic", tuicProto.get("udp_relay_mode").getAsString());
        assertEquals(15, tuicProto.get("heartbeat_interval_secs").getAsInt());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("tuic://" + ID + ":p@tuic.example.org:443?heartbeat_interval=0"));
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("tuic://" + ID + ":p@tuic.example.org:443?udp_relay_mode=bad"));

        ProxyNode snell =
                ProxyNode.parse("snell://snellpsk@snell.example.org:6160?version=3&cipher=aes-256-gcm#Snell");
        assertEquals("Snell", snell.protocol);
        assertEquals("SNELL / TCP", snell.description());
        JsonObject snellProto = outbound(snell).getAsJsonObject("protocol");
        assertEquals("snell", snellProto.get("type").getAsString());
        assertEquals("aes-256-gcm", snellProto.get("cipher").getAsString());
        assertEquals("snellpsk", snellProto.get("password").getAsString());
        assertEquals(
                "chacha20-ietf-poly1305",
                outbound(ProxyNode.parse("snell://psk@snell.example.org:6160?version=1"))
                        .getAsJsonObject("protocol")
                        .get("cipher")
                        .getAsString());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("snell://psk@snell.example.org:6160?version=4"));
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("snell://psk@snell.example.org:6160?obfs=http"));

        ProxyNode http2 =
                ProxyNode.parse("http2://alice:bob@h2.example.org:443?sni=h2.example.org&insecure=1#H2");
        assertEquals("HTTP2", http2.protocol);
        assertEquals("HTTP2 / TLS / SCV", http2.description());
        JsonObject h2Tls = outbound(http2).getAsJsonObject("protocol");
        assertEquals("tls", h2Tls.get("type").getAsString());
        assertEquals("h2", h2Tls.getAsJsonArray("alpn_protocols").get(0).getAsString());
        assertFalse(h2Tls.get("verify").getAsBoolean());
        JsonObject h2Inner = h2Tls.getAsJsonObject("protocol");
        assertEquals("http", h2Inner.get("type").getAsString());
        assertEquals("h2", h2Inner.get("http_version").getAsString());

        ProxyNode naive =
                ProxyNode.parse("naive+https://alice:bob@naive.example.org:443?sni=naive.example.org&padding=0#Naive");
        assertEquals("NaiveProxy", naive.protocol);
        assertEquals("NAIVE / H2 / TLS", naive.description());
        JsonObject naiveTls = outbound(naive).getAsJsonObject("protocol");
        assertEquals("h2", naiveTls.getAsJsonArray("alpn_protocols").get(0).getAsString());
        JsonObject naiveInner = naiveTls.getAsJsonObject("protocol");
        assertEquals("naiveproxy", naiveInner.get("type").getAsString());
        assertEquals("alice", naiveInner.get("username").getAsString());
        assertEquals("bob", naiveInner.get("password").getAsString());
        assertFalse(naiveInner.get("padding").getAsBoolean());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("naive+https://naive.example.org:443"));

        ProxyNode hy2Hop =
                ProxyNode.parse(
                        "hysteria2://secret@hy.example.org:443?mport=443,20000-30000&hop-interval=25&sni=hy.example.org#Hy2Hop");
        assertEquals("HY2 / QUIC / TLS / HOP", hy2Hop.description());
        JsonObject hopping =
                outbound(hy2Hop).getAsJsonObject("protocol").getAsJsonObject("hopping");
        assertEquals("443,20000-30000", hopping.get("ports").getAsString());
        assertEquals(25L, hopping.get("interval_secs").getAsLong());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("hysteria2://secret@hy.example.org:443?mport=30000-20000"));
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("hysteria2://secret@hy.example.org:443?mport=20000-30000&hop-interval=4"));

        ProxyNode vlessPlainEnc =
                ProxyNode.parse(
                        "vless://"
                                + ID
                                + "@enc.example.org:443?security=none&type=tcp&encryption="
                                + vlessEnc
                                + "&flow=xtls-rprx-vision#VlessEnc");
        assertEquals("VLESS / TCP / ENC", vlessPlainEnc.description());
        JsonObject vlessProto = outbound(vlessPlainEnc).getAsJsonObject("protocol");
        assertEquals("vless", vlessProto.get("type").getAsString());
        assertEquals(vlessEnc, vlessProto.get("encryption").getAsString());
        assertTrue(vlessProto.get("vision").getAsBoolean());

        ProxyNode vlessTlsEnc =
                ProxyNode.parse(
                        "vless://"
                                + ID
                                + "@enc.example.org:443?security=tls&type=tcp&sni=enc.example.org&encryption="
                                + vlessEnc
                                + "&flow=xtls-rprx-vision#VlessTlsEnc");
        JsonObject vlessOuterTls = outbound(vlessTlsEnc).getAsJsonObject("protocol");
        assertFalse(vlessOuterTls.has("vision"));
        assertTrue(vlessOuterTls.getAsJsonObject("protocol").get("vision").getAsBoolean());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("vless://" + ID + "@enc.example.org:443?encryption=aes-128-gcm"));
    }

    @Test
    public void parsesShadowsocksPluginsTrojanGoAndWireGuardConf() {
        String ssAuth =
                Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString("aes-256-gcm:sspass".getBytes(StandardCharsets.UTF_8));
        ProxyNode ssWss =
                ProxyNode.parse(
                        "ss://"
                                + ssAuth
                                + "@ss.example.org:443?plugin="
                                + NodeLinks.encode(
                                        "v2ray-plugin;mode=websocket;tls;host=cdn.example.org;path=/ws;skip-cert-verify=true")
                                + "#SS%20WSS");
        assertEquals("Shadowsocks", ssWss.protocol);
        assertEquals("ws", ssWss.transport);
        assertEquals("SS / WS / TLS / SCV", ssWss.description());
        JsonObject wssTls = outbound(ssWss).getAsJsonObject("protocol");
        assertEquals("tls", wssTls.get("type").getAsString());
        assertEquals("cdn.example.org", wssTls.get("sni_hostname").getAsString());
        assertFalse(wssTls.get("verify").getAsBoolean());
        JsonObject wssWs = wssTls.getAsJsonObject("protocol");
        assertEquals("websocket", wssWs.get("type").getAsString());
        assertEquals("/ws", wssWs.get("matching_path").getAsString());
        assertEquals("shadowsocks", wssWs.getAsJsonObject("protocol").get("type").getAsString());

        ProxyNode ssShadowTls =
                ProxyNode.parse(
                        "ss://"
                                + ssAuth
                                + "@st.example.org:443?plugin="
                                + NodeLinks.encode(
                                        "shadow-tls;host=www.microsoft.com;password=stsecret;version=3")
                                + "#SS%20ST");
        assertEquals("Shadowsocks", ssShadowTls.protocol);
        assertEquals("SS / SHADOWTLS", ssShadowTls.description());
        JsonObject stProto = outbound(ssShadowTls).getAsJsonObject("protocol");
        assertEquals("shadowtls", stProto.get("type").getAsString());
        assertEquals("stsecret", stProto.get("password").getAsString());
        assertEquals("www.microsoft.com", stProto.get("sni_hostname").getAsString());
        assertEquals("shadowsocks", stProto.getAsJsonObject("protocol").get("type").getAsString());
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        ProxyNode.parse(
                                "ss://"
                                        + ssAuth
                                        + "@st.example.org:443?plugin="
                                        + NodeLinks.encode(
                                                "shadow-tls;host=www.microsoft.com;password=stsecret;version=2")));

        ProxyNode trojanGo =
                ProxyNode.parse(
                        "trojan-go://trpass@tg.example.org:443?sni=tg.example.org&type=original&encryption="
                                + NodeLinks.encode("ss;aes-256-gcm:innerpass")
                                + "&mux=1&mux-padding=1#TrojanGo");
        assertEquals("Trojan", trojanGo.protocol);
        assertEquals("tcp", trojanGo.transport);
        assertEquals("TROJAN / TCP / TLS / SS / MUX", trojanGo.description());
        JsonObject tgInner =
                outbound(trojanGo).getAsJsonObject("protocol").getAsJsonObject("protocol");
        assertEquals("trojan", tgInner.get("type").getAsString());
        assertEquals("aes-256-gcm", tgInner.getAsJsonObject("shadowsocks").get("cipher").getAsString());
        assertEquals("innerpass", tgInner.getAsJsonObject("shadowsocks").get("password").getAsString());
        assertTrue(tgInner.getAsJsonObject("h2mux").get("padding").getAsBoolean());
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        ProxyNode.parse(
                                "trojan-go://trpass@tg.example.org:443?encryption="
                                        + NodeLinks.encode("ss;2022-blake3-aes-128-gcm:" + SS2022_KEY)));

        for (ProxyNode node : new ProxyNode[] {ssWss, ssShadowTls, trojanGo}) {
            Map<String, String> fields = node.toFields();
            ProxyNode rebuilt = ProxyNode.parse(NodeLinks.fromFields(node.protocol, fields));
            assertEquals(node.key, rebuilt.key);
            assertEquals(fields, rebuilt.toFields());
        }

        SubscriptionFeed clashFeed =
                SubscriptionFeed.parse(
                        "proxies:\n"
                                + "  - {name: SSWs, type: ss, server: ss.example.org, port: 443, cipher: aes-256-gcm, password: sspass, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: cdn.example.org, path: /ws, skip-cert-verify: true}}\n"
                                + "  - {name: SSST, type: ss, server: st.example.org, port: 443, cipher: aes-256-gcm, password: sspass, plugin: shadow-tls, plugin-opts: {host: www.microsoft.com, password: stsecret, version: 3}}\n"
                                + "  - {name: TGo, type: trojan, server: tg.example.org, port: 443, password: trpass, sni: tg.example.org, ss-opts: {enabled: true, method: aes-128-gcm, password: inner}, smux: {enabled: true, protocol: h2mux, padding: true}}\n");
        assertEquals(3, clashFeed.links.size());
        assertEquals(0, clashFeed.skipped);
        assertEquals("SS / WS / TLS / SCV", ProxyNode.parse(clashFeed.links.get(0)).description());
        assertEquals("SS / SHADOWTLS", ProxyNode.parse(clashFeed.links.get(1)).description());
        assertEquals("TROJAN / TCP / TLS / SS / MUX", ProxyNode.parse(clashFeed.links.get(2)).description());

        String conf =
                "[General]\n"
                        + "use-local-host-item-for-proxy=true\n\n"
                        + "[Proxy]\n"
                        + "WG Inline = wireguard, alias.example.com, 51820, self-ip=172.16.0.2, self-ip-v6=fd00::2, private-key="
                        + WG_PRIV
                        + ", public-key="
                        + WG_PUB
                        + ", preshared-key="
                        + WG_PUB
                        + ", mtu=1280, reserved=1/2/3\n"
                        + "WG Section = wireguard, section-name=MyWG\n"
                        + "SS WS = ss, ss.example.org, 443, encrypt-method=aes-256-gcm, password=sspass, plugin=v2ray-plugin, plugin-opts=\"mode=websocket;tls;host=cdn.example.org;path=/ws\"\n"
                        + "SS ST = ss, st.example.org, 443, encrypt-method=aes-256-gcm, password=sspass, shadow-tls-password=stsecret, shadow-tls-sni=www.microsoft.com, shadow-tls-version=3\n"
                        + "TG = trojan-go, tg.example.org, 443, password=trpass, sni=tg.example.org, encryption=\"ss;aes-128-gcm:inner\", mux=true, mux-padding=true\n\n"
                        + "[WireGuard MyWG]\n"
                        + "private-key = "
                        + WG_PRIV
                        + "\n"
                        + "self-ip = 172.16.0.3/32\n"
                        + "mtu = 1320\n"
                        + "peer = (public-key = "
                        + WG_PUB
                        + ", endpoint = wg2.example.com:51820, preshared-key = "
                        + WG_PUB
                        + ", reserved = 4/5/6)\n\n"
                        + "[Host]\n"
                        + "alias.example.com = real-wg.example.com\n\n"
                        + "[Rule]\n"
                        + "FINAL,PROXY\n";
        SubscriptionFeed confFeed = SubscriptionFeed.parse(conf);
        assertEquals(5, confFeed.links.size());
        assertEquals(0, confFeed.skipped);
        ProxyNode wgInline = ProxyNode.parse(confFeed.links.get(0));
        assertEquals("WireGuard", wgInline.protocol);
        assertEquals("real-wg.example.com", wgInline.address);
        assertEquals("172.16.0.2/32,fd00::2/128", wgInline.toFields().get("localAddress"));
        ProxyNode wgSec = ProxyNode.parse(confFeed.links.get(1));
        assertEquals("WireGuard", wgSec.protocol);
        assertEquals("wg2.example.com", wgSec.address);
        assertEquals("1320", wgSec.toFields().get("mtu"));
        assertEquals("SS / WS / TLS", ProxyNode.parse(confFeed.links.get(2)).description());
        assertEquals("SS / SHADOWTLS", ProxyNode.parse(confFeed.links.get(3)).description());
        assertEquals("TROJAN / TCP / TLS / SS / MUX", ProxyNode.parse(confFeed.links.get(4)).description());
    }

    @Test
    public void decodesBase64AndClashIncludingHysteria2WireGuardAndGrpc() {
        String plain = "socks5://server.example:1080#A\nunsupported://example.org:1234";
        SubscriptionFeed feed =
                SubscriptionFeed.parse(
                        Base64.getEncoder().encodeToString(plain.getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, feed.links.size());
        assertEquals(1, feed.skipped);
        String vlessEnc =
                "mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I";
        feed =
                SubscriptionFeed.parse(
                        "proxies:\n"
                                + "  - {name: Alpha, type: http, server: proxy.example, port: 443, tls: true}\n"
                                + "  - {name: Any, type: anytls, server: any.example, port: 443, password: secret, sni: any.example, skip-cert-verify: true}\n"
                                + "  - {name: Hy2, type: hysteria2, server: hy.example, port: 443, password: secret, sni: hy.example, obfs: salamander, obfs-password: obfspass, ports: 20000-20010/30000-30010, hop-interval: 20}\n"
                                + "  - {name: Tuic, type: tuic, server: tuic.example, port: 443, uuid: "
                                + ID
                                + ", password: secret, sni: tuic.example, udp-relay-mode: quic, skip-cert-verify: true}\n"
                                + "  - {name: Snell, type: snell, server: snell.example, port: 6160, psk: snellpsk, version: 3}\n"
                                + "  - {name: H2, type: http2, server: h2.example, port: 443, username: u, password: p, sni: h2.example}\n"
                                + "  - {name: Naive, type: naive, server: naive.example, port: 443, username: u, password: p, sni: naive.example, padding: false}\n"
                                + "  - {name: VlessEnc, type: vless, server: vl.example, port: 443, uuid: "
                                + ID
                                + ", encryption: "
                                + vlessEnc
                                + ", flow: xtls-rprx-vision}\n"
                                + "  - {name: WG, type: wireguard, server: wg.example, port: 51820, ip: 172.16.0.2/32, private-key: \""
                                + WG_PRIV
                                + "\", public-key: \""
                                + WG_PUB
                                + "\", reserved: [1, 2, 3], mtu: 1280}\n"
                                + "  - {name: PlainSocks, type: socks5, server: s.example, port: 1080}\n"
                                + "  - {name: Bad, type: unknown}\n");
        assertEquals(10, feed.links.size());
        assertEquals(1, feed.skipped);
        assertEquals("HTTPS", ProxyNode.parse(feed.links.get(0)).protocol);
        ProxyNode clashAny = ProxyNode.parse(feed.links.get(1));
        assertEquals("AnyTLS", clashAny.protocol);
        assertFalse(outbound(clashAny).getAsJsonObject("protocol").get("verify").getAsBoolean());
        ProxyNode clashHy2 = ProxyNode.parse(feed.links.get(2));
        assertEquals("Hysteria2", clashHy2.protocol);
        assertEquals("20000-20010,30000-30010", clashHy2.toFields().get("mport"));
        assertEquals("20", clashHy2.toFields().get("hopInterval"));
        assertEquals("TUIC", ProxyNode.parse(feed.links.get(3)).protocol);
        assertEquals("Snell", ProxyNode.parse(feed.links.get(4)).protocol);
        assertEquals("HTTP2", ProxyNode.parse(feed.links.get(5)).protocol);
        ProxyNode clashNaive = ProxyNode.parse(feed.links.get(6));
        assertEquals("NaiveProxy", clashNaive.protocol);
        assertEquals("false", clashNaive.toFields().get("padding"));
        ProxyNode clashVlessEnc = ProxyNode.parse(feed.links.get(7));
        assertEquals("VLESS", clashVlessEnc.protocol);
        assertEquals(vlessEnc, clashVlessEnc.toFields().get("encryption"));
        assertEquals("WireGuard", ProxyNode.parse(feed.links.get(8)).protocol);
        assertEquals("SOCKS5", ProxyNode.parse(feed.links.get(9)).protocol);
        assertThrows(
                IllegalArgumentException.class, () -> SubscriptionFeed.parse("<html>404</html>"));
        assertThrows(IllegalArgumentException.class, () -> SubscriptionFeed.parse("proxies: []"));
    }

    @Test
    public void parsesShadowrocketConfProxiesHostMappingsAndReportsUnsupportedProtocols() {
        String pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        String conf =
                "[General]\n"
                        + "use-local-host-item-for-proxy=true\n\n"
                        + "[Proxy]\n"
                        + "DIRECT = direct\n"
                        + "HK SS = ss, alias.example.com, 8388, encrypt-method=aes-256-gcm, password=secret\n"
                        + "JP VMess = vmess, jp.example.com, 443, username=" + ID
                        + ", method=auto, ws=true, ws-path=/ws, ws-headers=\"Host:cdn.example.com\", tls=true, sni=sni.example.com\n"
                        + "US VLESS = vless, us.example.com, 443, username=" + ID
                        + ", tls=true, sni=www.example.com, public-key=" + pbk + ", short-id=a1b2, flow=xtls-rprx-vision\n"
                        + "SG Trojan = trojan, alias.example.com, 443, password=trpass\n"
                        + "HK AnyTLS = anytls, alias.example.com, 14095, password=anypass, sni=any.example.com, skip-cert-verify=true\n"
                        + "DE Hy2 = hysteria2, de.example.com, 443, password=hypass, sni=de.example.com, obfs=salamander, obfs-password=salapass, mport=20000-20010, hop-interval=25\n"
                        + "JP TUIC = tuic, tuic.example.com, 14095, uuid=" + ID + ", password=abc, sni=sni.example.com, udp-relay-mode=quic\n"
                        + "SG Snell = snell, snell.example.com, 6160, psk=snellpsk, version=3\n"
                        + "NL H2 = http2, h2.example.com, 443, username=alice, password=bob, sni=h2.example.com\n"
                        + "CA Naive = naive, naive.example.com, 443, username=alice, password=bob, sni=naive.example.com\n"
                        + "UK SOCKS = socks5, uk.example.com, 1080, username=alice, password=bob\n"
                        + "FR HTTPS = https, fr.example.com, 443, username=alice, password=bob, sni=fr.example.com\n"
                        + "JP Juicity = juicity, juicity.example.com, 14095, uuid=" + ID + ", password=jpass, sni=sni.example.com\n"
                        + "SG Relay = relay, relay.example.com, 8443, username=u1, password=p1, tls=true, sni=relay.example.com\n"
                        + "US H3 = http3, h3.example.com, 443, username=u2, password=p2, sni=h3.example.com, padding=true\n"
                        + "CF MASQUE = masque, masque.example.com, 443, self-ip=172.16.0.2/32, mtu=1280, token=tok123, sni=masque.example.com\n"
                        + "JP Hy1 = hysteria, hy1.example.com, 443, auth=hy1pass, up=20, down=100, sni=hy1.example.com\n"
                        + "HK Brook = brook, brook.example.com, 9999, password=bkpass\n"
                        + "TW SSR = ssr, ssr.example.com, 8388, method=aes-256-cfb, password=ssrpass, protocol=auth_aes128_md5, obfs=tls1.2_ticket_auth, obfs-param=cdn.example.com\n"
                        + "Unsupported = openconnect, oc.example.com, 443, username=u, password=p\n\n"
                        + "[Host]\n"
                        + "alias.example.com = real.example.com\n\n"
                        + "[Rule]\n"
                        + "FINAL,PROXY\n";
        SubscriptionFeed feed = SubscriptionFeed.parse(conf);
        assertEquals(19, feed.links.size());
        assertEquals(1, feed.skipped);

        ProxyNode ss = ProxyNode.parse(feed.links.get(0));
        assertEquals("Shadowsocks", ss.protocol);
        assertEquals("real.example.com", ss.address);

        ProxyNode vmess = ProxyNode.parse(feed.links.get(1));
        assertEquals("VMess", vmess.protocol);
        assertEquals("ws", vmess.transport);
        assertEquals("/ws", vmess.toFields().get("path"));
        assertEquals("cdn.example.com", vmess.toFields().get("host"));

        ProxyNode vless = ProxyNode.parse(feed.links.get(2));
        assertEquals("VLESS", vless.protocol);
        assertEquals("reality", vless.toFields().get("security"));

        ProxyNode trojan = ProxyNode.parse(feed.links.get(3));
        assertEquals("Trojan", trojan.protocol);
        assertEquals("real.example.com", trojan.address);
        assertEquals("alias.example.com", trojan.toFields().get("sni"));

        ProxyNode anyTls = ProxyNode.parse(feed.links.get(4));
        assertEquals("AnyTLS", anyTls.protocol);
        assertEquals("real.example.com", anyTls.address);
        assertEquals("any.example.com", anyTls.toFields().get("sni"));
        assertEquals("true", anyTls.toFields().get("insecure"));
        assertFalse(outbound(anyTls).getAsJsonObject("protocol").get("verify").getAsBoolean());

        ProxyNode hy2 = ProxyNode.parse(feed.links.get(5));
        assertEquals("Hysteria2", hy2.protocol);
        assertEquals("20000-20010", hy2.toFields().get("mport"));
        assertEquals("25", hy2.toFields().get("hopInterval"));
        assertEquals("TUIC", ProxyNode.parse(feed.links.get(6)).protocol);
        assertEquals("Snell", ProxyNode.parse(feed.links.get(7)).protocol);
        assertEquals("HTTP2", ProxyNode.parse(feed.links.get(8)).protocol);
        assertEquals("NaiveProxy", ProxyNode.parse(feed.links.get(9)).protocol);
        assertEquals("SOCKS5", ProxyNode.parse(feed.links.get(10)).protocol);
        assertEquals("HTTPS", ProxyNode.parse(feed.links.get(11)).protocol);
        assertEquals("Juicity", ProxyNode.parse(feed.links.get(12)).protocol);
        assertEquals("Relay", ProxyNode.parse(feed.links.get(13)).protocol);
        assertEquals("HTTP3", ProxyNode.parse(feed.links.get(14)).protocol);
        assertEquals("MASQUE", ProxyNode.parse(feed.links.get(15)).protocol);
        assertEquals("Hysteria", ProxyNode.parse(feed.links.get(16)).protocol);
        assertEquals("Brook", ProxyNode.parse(feed.links.get(17)).protocol);
        assertEquals("ShadowsocksR", ProxyNode.parse(feed.links.get(18)).protocol);

        String onlyUnsupported =
                "[General]\nbypass-system = true\n[Proxy]\n"
                        + "HK 01 = openconnect, node.example.com, 443, username=u, password=abc\n"
                        + "[Rule]\nFINAL,PROXY\n";
        IllegalArgumentException unsupportedErr =
                assertThrows(IllegalArgumentException.class, () -> SubscriptionFeed.parse(onlyUnsupported));
        assertTrue(unsupportedErr.getMessage(), unsupportedErr.getMessage().contains("openconnect"));
        assertTrue(
                unsupportedErr.getMessage(),
                unsupportedErr.getMessage().contains("配置") || unsupportedErr.getMessage().contains("Config"));

        assertNull(SubscriptionFeed.parseConfigProxies("[Rule]\nFINAL,PROXY\n"));
        SubscriptionFeed configProxies = SubscriptionFeed.parseConfigProxies(conf);
        assertNotNull(configProxies);
        assertEquals(19, configProxies.links.size());
    }

    @Test
    public void fetchesSubscriptionWithShadowrocketUserAgent() throws Exception {
        String body = "[Proxy]\nHK 01 = trojan, hk.example.com, 443, password=secret, sni=hk.example.com\n";
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            FutureTask<Void> reply =
                    new FutureTask<>(
                            () -> {
                                try (Socket sock = server.accept()) {
                                    BufferedReader reader =
                                            new BufferedReader(
                                                    new InputStreamReader(sock.getInputStream()));
                                    assertTrue(reader.readLine().startsWith("GET /sub.conf "));
                                    String h;
                                    String ua = "";
                                    while ((h = reader.readLine()) != null && !h.isEmpty()) {
                                        if (h.toLowerCase(Locale.ROOT).startsWith("user-agent:")) {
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
                                                    ("HTTP/1.1 200 OK\r\nContent-Length: "
                                                                    + payload.length
                                                                    + "\r\nConnection: close\r\n\r\n")
                                                            .getBytes(StandardCharsets.US_ASCII));
                                    sock.getOutputStream().write(payload);
                                }
                                return null;
                            });
            new Thread(reply).start();
            SubscriptionFeed feed =
                    SubscriptionFeed.fetch("http://127.0.0.1:" + server.getLocalPort() + "/sub.conf");
            reply.get(5, TimeUnit.SECONDS);
            assertEquals(1, feed.links.size());
            assertEquals("Trojan", ProxyNode.parse(feed.links.get(0)).protocol);
        }
    }

    @Test
    public void toFieldsRoundTripsAllProtocolsAndParameters() {
        String pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        String[] samples = {
            "ss://"
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(
                                    ("2022-blake3-aes-128-gcm:" + SS2022_KEY)
                                            .getBytes(StandardCharsets.UTF_8))
                    + "@ss2022.example.org:8388#SS2022",
            "ss://"
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString("chacha20-ietf-poly1305:p@ss#1".getBytes(StandardCharsets.UTF_8))
                    + "@ss.example.org:8388#SS%20Node",
            VmessNode.share(
                    JsonParser.parseString(
                                    "{\"add\":\"vmess.example.org\",\"port\":443,\"id\":\""
                                            + ID
                                            + "\",\"scy\":\"aes-128-gcm\",\"net\":\"ws\",\"tls\":\"tls\",\"path\":\"/vmess\",\"host\":\"ws.example.org\",\"sni\":\"sni.example.org\",\"alpn\":\"h2\",\"ps\":\"VMess WS\"}")
                            .getAsJsonObject()),
            "vless://"
                    + ID
                    + "@vless.example.org:443?security=reality&type=tcp&sni=www.example.org&pbk="
                    + pbk
                    + "&sid=a1b2c3d4&flow=xtls-rprx-vision#VLESS%20Reality",
            "vless://"
                    + ID
                    + "@vless-enc.example.org:443?security=none&type=tcp&encryption=mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I&flow=xtls-rprx-vision#VLESS%20Enc",
            "trojan://secret%23pass@trojan.example.org:443?security=tls&type=xhttp&path=%2Fxh&host=tr.example.org&sni=sni.tr.example.org&alpn=h2#Trojan%20XHTTP",
            "anytls://any%23pass@any.example.org:443?sni=sni.any.example.org&alpn=h2&fp=chrome&insecure=1#AnyTLS%20Node",
            "hysteria2://hy2pass@hy.example.org:443?sni=hy.example.org&obfs=salamander&obfs-password=salapass&mport=443,20000-30000&hop-interval=25&alpn=h3#Hy2%20Node",
            "tuic://"
                    + ID
                    + ":tuic%23pass@tuic.example.org:443?sni=tuic.example.org&alpn=h3&udp_relay_mode=quic&heartbeat_interval=15&allow_insecure=1#TUIC%20Node",
            "snell://snell%23psk@snell.example.org:6160?cipher=aes-256-gcm&version=3#Snell%20Node",
            "wireguard://"
                    + NodeLinks.encode(WG_PRIV)
                    + "@wg.example.org:51820?publickey="
                    + NodeLinks.encode(WG_PUB)
                    + "&address=172.16.0.2%2F32,fd00%3A%3A2%2F128&presharedkey="
                    + NodeLinks.encode(WG_PUB)
                    + "&mtu=1280#WARP",
            "socks5://alice:b0b@socks.example.org:1080#SOCKS",
            "socks5+tls://alice:b0b@socks.example.org:1080?sni=tls.socks.example.org#SOCKS%20TLS",
            "http://u1:p1@http.example.org:8080#HTTP",
            "https://u2:p2@https.example.org:443?sni=tls.https.example.org#HTTPS",
            "http2://u2:p2@h2.example.org:443?sni=tls.h2.example.org&alpn=h2#HTTP2",
            "http3://u3:p3@h3.example.org:443?sni=tls.h3.example.org&alpn=h3&padding=1&insecure=1#HTTP3",
            "naive+https://u2:p2@naive.example.org:443?sni=tls.naive.example.org&alpn=h2&padding=0#Naive",
            "juicity://"
                    + ID
                    + ":j%23pass@juicity.example.org:443?sni=sni.juicity.example.org&alpn=h3&pinned_certchain_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#Juicity%20Node",
            "relay://u1:p1@relay.example.org:8443#Relay%20TCP",
            "relay+tls://u1:p1@relay.example.org:8443?sni=sni.relay.example.org&insecure=1#Relay%20TLS",
            "relay+wss://u1:p1@relay.example.org:443?path=%2Fws&host=ws.relay.example.org&sni=sni.relay.example.org#Relay%20WSS",
            "masque://u1:p1@masque.example.org:443?path=%2F&sni=sni.masque.example.org&alpn=h3&address=172.16.0.2%2F32&mtu=1280&token=tok1&insecure=1#MASQUE%20Node",
            "hysteria://hy1.example.org:443?auth=hy1%23pass&upmbps=20&downmbps=100&peer=sni.hy1.example.org&alpn=hysteria&insecure=1#Hy1%20Node",
            "brook://bk%23pass@brook.example.org:9999#Brook%20TCP",
            "brook+wss://bk%23pass@brook.example.org:443?path=%2Fws&host=cdn.brook.example.org&sni=sni.brook.example.org&insecure=1#Brook%20WSS",
            "ssr://"
                    + NodeLinks.b64Url(
                            "ssr.example.org:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:"
                                    + NodeLinks.b64Url("ssr#pass")
                                    + "/?obfsparam="
                                    + NodeLinks.b64Url("cdn.example.org")
                                    + "&protoparam="
                                    + NodeLinks.b64Url("1001:userpass")
                                    + "&remarks="
                                    + NodeLinks.b64Url("SSR Node"))
        };
        for (String link : samples) {
            ProxyNode original = ProxyNode.parse(link);
            Map<String, String> fields = original.toFields();
            ProxyNode rebuilt = ProxyNode.parse(NodeLinks.fromFields(original.protocol, fields));
            assertEquals(original.protocol, rebuilt.protocol);
            assertEquals(original.name, rebuilt.name);
            assertEquals(original.address, rebuilt.address);
            assertEquals(original.port, rebuilt.port);
            assertEquals(original.key, rebuilt.key);
            assertEquals(fields, rebuilt.toFields());
        }
    }

    @Test
    public void parsesJuicityRelayAndHttp3() {
        byte[] pinBytes = new byte[32];
        for (int i = 0; i < 32; i++) pinBytes[i] = (byte) i;
        String pinB64 = Base64.getEncoder().encodeToString(pinBytes);
        String expectedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

        ProxyNode juicity =
                ProxyNode.parse(
                        "juicity://"
                                + ID
                                + ":jpass@j.example.org:443?sni=sni.j.example.org&pinned_certchain_sha256="
                                + NodeLinks.encode(pinB64)
                                + "#Juicity");
        assertEquals("Juicity", juicity.protocol);
        assertEquals("JUICITY / QUIC / PIN", juicity.description());
        JsonObject jOut = outbound(juicity);
        assertEquals("quic", jOut.get("transport").getAsString());
        assertEquals("juicity", jOut.getAsJsonObject("protocol").get("type").getAsString());
        assertEquals(
                expectedHex,
                jOut.getAsJsonObject("quic_settings")
                        .getAsJsonArray("server_fingerprints")
                        .get(0)
                        .getAsString());
        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("juicity://" + ID + ":p@j.example.org:443?pinned_certchain_sha256=bad"));

        ProxyNode relayWss =
                ProxyNode.parse(
                        "relay+wss://alice:bob@r.example.org:443?path=%2Frel&host=cdn.example.org&sni=sni.r.example.org&insecure=1#Relay");
        assertEquals("Relay", relayWss.protocol);
        assertEquals("ws", relayWss.transport);
        assertEquals("RELAY / WS / TLS / SCV", relayWss.description());
        JsonObject rTls = outbound(relayWss).getAsJsonObject("protocol");
        assertEquals("tls", rTls.get("type").getAsString());
        JsonObject rWs = rTls.getAsJsonObject("protocol");
        assertEquals("websocket", rWs.get("type").getAsString());
        assertEquals("/rel", rWs.get("matching_path").getAsString());
        JsonObject rInner = rWs.getAsJsonObject("protocol");
        assertEquals("relay", rInner.get("type").getAsString());
        assertEquals("alice", rInner.get("username").getAsString());

        ProxyNode naiveQuic =
                ProxyNode.parse("naive+quic://alice:bob@h3.example.org:443?sni=sni.h3.example.org#NaiveQUIC");
        assertEquals("HTTP3", naiveQuic.protocol);
        assertEquals("HTTP3 / QUIC / PAD", naiveQuic.description());
        JsonObject h3Out = outbound(naiveQuic);
        assertEquals("quic", h3Out.get("transport").getAsString());
        assertEquals("http3", h3Out.getAsJsonObject("protocol").get("type").getAsString());
        assertTrue(h3Out.getAsJsonObject("protocol").get("padding").getAsBoolean());

        String clash =
                "proxies:\n"
                        + "  - {name: J1, type: juicity, server: j.example.org, port: 443, uuid: " + ID + ", password: jp, sni: sni.j.example.org, pinned-certchain-sha256: " + expectedHex + "}\n"
                        + "  - {name: R1, type: relay, server: r.example.org, port: 8443, username: u, password: p, tls: true, network: ws, ws-opts: {path: /r, headers: {Host: r.example.org}}}\n"
                        + "  - {name: H3, type: http3, server: h3.example.org, port: 443, username: u, password: p, sni: h3.example.org}\n"
                        + "  - {name: NQ, type: naive, server: nq.example.org, port: 443, username: u, password: p, network: quic}\n";
        SubscriptionFeed feed = SubscriptionFeed.parse(clash);
        assertEquals(4, feed.links.size());
        assertEquals("Juicity", ProxyNode.parse(feed.links.get(0)).protocol);
        assertEquals("Relay", ProxyNode.parse(feed.links.get(1)).protocol);
        assertEquals("HTTP3", ProxyNode.parse(feed.links.get(2)).protocol);
        ProxyNode nqNode = ProxyNode.parse(feed.links.get(3));
        assertEquals("HTTP3", nqNode.protocol);
        assertTrue(outbound(nqNode).getAsJsonObject("protocol").get("padding").getAsBoolean());
    }

    @Test
    public void parsesMasqueHysteria1BrookAndSsr() {
        ProxyNode masque =
                ProxyNode.parse(
                        "masque://m.example.org:443?path=%2Fwarp&sni=cloudflareclient.com&address=172.16.0.2/32&mtu=1280&token=secret-tok#WARP");
        assertEquals("MASQUE", masque.protocol);
        assertEquals("MASQUE / H3 / IP", masque.description());
        JsonObject mOut = outbound(masque);
        assertEquals("quic", mOut.get("transport").getAsString());
        assertEquals("masque", mOut.getAsJsonObject("protocol").get("type").getAsString());
        assertEquals("/warp", mOut.getAsJsonObject("protocol").get("uri_path").getAsString());
        assertEquals("secret-tok", mOut.getAsJsonObject("protocol").get("token").getAsString());

        ProxyNode hy1 =
                ProxyNode.parse(
                        "hysteria://hy1.example.org:443?auth=secret&upmbps=15&downmbps=80&peer=hy1.example.org&insecure=1#Hy1");
        assertEquals("Hysteria", hy1.protocol);
        assertEquals("HY1 / QUIC / TLS / SCV", hy1.description());
        JsonObject hy1Proto = outbound(hy1).getAsJsonObject("protocol");
        assertEquals("hysteria1", hy1Proto.get("type").getAsString());
        assertEquals(15L, hy1Proto.get("up_mbps").getAsLong());
        assertEquals(80L, hy1Proto.get("down_mbps").getAsLong());

        ProxyNode brookOfficial =
                ProxyNode.parse(
                        "brook://wssserver?wssserver=wss%3A%2F%2Fbk.example.org%3A443%2Fws&password=bkpass&name=Official%20Brook");
        assertEquals("Brook", brookOfficial.protocol);
        assertEquals("ws", brookOfficial.transport);
        assertEquals("BROOK / WS / TLS", brookOfficial.description());
        assertEquals("Official Brook", brookOfficial.name);

        ProxyNode ssr =
                ProxyNode.parse(
                        "ssr://"
                                + NodeLinks.b64Url(
                                        "ssr.example.org:8388:auth_aes128_sha1:chacha20-ietf:http_simple:"
                                                + NodeLinks.b64Url("p@ss")
                                                + "/?obfsparam="
                                                + NodeLinks.b64Url("bing.com")
                                                + "&remarks="
                                                + NodeLinks.b64Url("SSR HK")));
        assertEquals("ShadowsocksR", ssr.protocol);
        assertEquals("SSR HK", ssr.name);
        assertEquals("SSR / HTTP_SIMPLE", ssr.description());
        assertEquals("SSR New", ProxyNode.parse(ssr.shareAs("SSR New")).name);

        String clash =
                "proxies:\n"
                        + "  - {name: M1, type: masque, server: m.example.org, port: 443, ip: 172.16.0.2/32, mtu: 1280, token: tok}\n"
                        + "  - {name: H1, type: hysteria, server: h1.example.org, port: 443, auth-str: hp, up: 20, down: 100}\n"
                        + "  - {name: B1, type: brook, server: b.example.org, port: 443, password: bp, tls: true, network: ws, ws-opts: {path: /ws}}\n"
                        + "  - {name: S1, type: ssr, server: s.example.org, port: 8388, cipher: aes-256-cfb, password: sp, protocol: auth_aes128_md5, obfs: tls1.2_ticket_auth, obfs-param: cdn.example.org}\n";
        SubscriptionFeed feed = SubscriptionFeed.parse(clash);
        assertEquals(4, feed.links.size());
        assertEquals("MASQUE", ProxyNode.parse(feed.links.get(0)).protocol);
        assertEquals("Hysteria", ProxyNode.parse(feed.links.get(1)).protocol);
        assertEquals("Brook", ProxyNode.parse(feed.links.get(2)).protocol);
        assertEquals("ShadowsocksR", ProxyNode.parse(feed.links.get(3)).protocol);
    }

    @Test
    public void parsesSshTrustTunnelAndSudoku() {
        String sampleUserKey =
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                        + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                        + "QyNTUxOQAAACDakz1WzIBRl3FFU9B9uIfG4Vq/kDxT0Six58WVkk4A0gAAAJAppuXRKabl\n"
                        + "0QAAAAtzc2gtZWQyNTUxOQAAACDakz1WzIBRl3FFU9B9uIfG4Vq/kDxT0Six58WVkk4A0g\n"
                        + "AAAEAwDd28y50D0qCJRkbefaz3BqvHE0b0PS86KAg82sKfwtqTPVbMgFGXcUVT0H24h8bh\n"
                        + "Wr+QPFPRKLHnxZWSTgDSAAAACXRlc3QtdXNlcgECAwQ=\n"
                        + "-----END OPENSSH PRIVATE KEY-----";
        String sampleHostPub =
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOj2svSK56fQmXeX9PvxfXbUO2JAZ+miDFVkWz54BnTm";

        ProxyNode sshPw = ProxyNode.parse("ssh://alice:secret@ssh.example.org:2222#SSH-PW");
        assertEquals("SSH", sshPw.protocol);
        assertEquals("tcp", sshPw.transport);
        assertEquals("SSH / TCP", sshPw.description());
        JsonObject sshPwProto = outbound(sshPw).getAsJsonObject("protocol");
        assertEquals("ssh", sshPwProto.get("type").getAsString());
        assertEquals("alice", sshPwProto.get("username").getAsString());
        assertEquals("secret", sshPwProto.get("password").getAsString());

        ProxyNode sshKey =
                ProxyNode.parse(
                        "ssh://bob@ssh.example.org?private_key="
                                + NodeLinks.encode(sampleUserKey)
                                + "&passphrase="
                                + NodeLinks.encode("kp#1")
                                + "&host_key="
                                + NodeLinks.encode(sampleHostPub)
                                + "&client_version="
                                + NodeLinks.encode("SSH-2.0-OpenSSH_9.6")
                                + "#SSH-Key");
        assertEquals("SSH", sshKey.protocol);
        assertEquals(22, sshKey.port);
        JsonObject sshKeyProto = outbound(sshKey).getAsJsonObject("protocol");
        assertEquals("bob", sshKeyProto.get("username").getAsString());
        assertEquals(sampleUserKey, sshKeyProto.get("private_key").getAsString());
        assertEquals("kp#1", sshKeyProto.get("private_key_passphrase").getAsString());
        assertEquals(sampleHostPub, sshKeyProto.getAsJsonArray("host_key").get(0).getAsString());
        assertEquals("SSH-2.0-OpenSSH_9.6", sshKeyProto.get("client_version").getAsString());
        ProxyNode sshRound = ProxyNode.parse(NodeLinks.fromFields("SSH", sshKey.toFields()));
        assertEquals(sshKey.config(), sshRound.config());

        ProxyNode ttH2 =
                ProxyNode.parse("trusttunnel://u1:p1@tt.example.org:443?sni=cdn.tt.example.org#TTH2");
        assertEquals("TrustTunnel", ttH2.protocol);
        assertEquals("http2", ttH2.transport);
        assertEquals("TRUSTTUNNEL / H2", ttH2.description());
        JsonObject ttH2Tls = outbound(ttH2).getAsJsonObject("protocol");
        assertEquals("tls", ttH2Tls.get("type").getAsString());
        assertEquals("cdn.tt.example.org", ttH2Tls.get("sni_hostname").getAsString());
        assertEquals("trusttunnel", ttH2Tls.getAsJsonObject("protocol").get("type").getAsString());

        ProxyNode ttH3 =
                ProxyNode.parse(
                        "tt://u2:p2@tt3.example.org:8443?proto=http3&sni=h3.tt.example.org&insecure=1#TTH3");
        assertEquals("TrustTunnel", ttH3.protocol);
        assertEquals("quic", ttH3.transport);
        assertEquals("TRUSTTUNNEL / H3 / SCV", ttH3.description());
        JsonObject ttH3Out = outbound(ttH3);
        assertEquals("quic", ttH3Out.get("transport").getAsString());
        assertEquals(
                "h3",
                ttH3Out.getAsJsonObject("quic_settings")
                        .getAsJsonArray("alpn_protocols")
                        .get(0)
                        .getAsString());
        assertEquals("trusttunnel_h3", ttH3Out.getAsJsonObject("protocol").get("type").getAsString());
        ProxyNode ttH3Round =
                ProxyNode.parse(NodeLinks.fromFields("TrustTunnel", ttH3.toFields()));
        assertEquals(ttH3.config(), ttH3Round.config());

        ProxyNode sudokuPacked =
                ProxyNode.parse(
                        "sudoku://mypsk@sd.example.org:443?aead=aes-128-gcm&table_type=prefer_ascii&pure_downlink=0&http_mask=0&padding_min=2&padding_max=10#SDPacked");
        assertEquals("Sudoku", sudokuPacked.protocol);
        assertEquals("packed", sudokuPacked.transport);
        assertEquals("SUDOKU / PACKED", sudokuPacked.description());
        JsonObject sdProto = outbound(sudokuPacked).getAsJsonObject("protocol");
        assertEquals("sudoku", sdProto.get("type").getAsString());
        assertEquals("mypsk", sdProto.get("key").getAsString());
        assertEquals("aes-128-gcm", sdProto.get("aead_method").getAsString());
        assertEquals("prefer_ascii", sdProto.get("table_type").getAsString());
        assertFalse(sdProto.get("enable_pure_downlink").getAsBoolean());
        assertFalse(sdProto.get("http_mask").getAsBoolean());
        ProxyNode sdRound =
                ProxyNode.parse(NodeLinks.fromFields("Sudoku", sudokuPacked.toFields()));
        assertEquals(sudokuPacked.config(), sdRound.config());

        String shortJson =
                "{\"h\":\"sd2.example.org\",\"p\":8443,\"k\":\"shortpsk\",\"a\":\"ascii\",\"x\":false,\"m\":true}";
        ProxyNode sudokuShort = ProxyNode.parse("sudoku://" + NodeLinks.b64Url(shortJson) + "#SDShort");
        assertEquals("Sudoku", sudokuShort.protocol);
        assertEquals("SDShort", sudokuShort.name);
        JsonObject sdShortProto = outbound(sudokuShort).getAsJsonObject("protocol");
        assertEquals("shortpsk", sdShortProto.get("key").getAsString());
        assertEquals("none", sdShortProto.get("aead_method").getAsString());
        assertEquals("prefer_ascii", sdShortProto.get("table_type").getAsString());
        assertFalse(sdShortProto.get("enable_pure_downlink").getAsBoolean());
        assertFalse(sdShortProto.get("http_mask").getAsBoolean());

        String clash =
                "proxies:\n"
                        + "  - {name: SSH1, type: ssh, server: ssh.example.org, port: 22, username: alice, password: pw, host-key: [\""
                        + sampleHostPub
                        + "\"]}\n"
                        + "  - {name: TT2, type: trusttunnel, server: tt.example.org, port: 443, username: u, password: p, proto: http2}\n"
                        + "  - {name: TT3, type: trusttunnel, server: tt3.example.org, port: 443, username: u, password: p, proto: http3, skip-cert-verify: true}\n"
                        + "  - {name: SD1, type: sudoku, server: sd.example.org, port: 443, key: k1, aead-method: chacha20-poly1305, table-type: up_ascii_down_entropy, enable-pure-downlink: false}\n";
        SubscriptionFeed clashFeed = SubscriptionFeed.parse(clash);
        assertEquals(4, clashFeed.links.size());
        assertEquals("SSH", ProxyNode.parse(clashFeed.links.get(0)).protocol);
        assertEquals("TrustTunnel", ProxyNode.parse(clashFeed.links.get(1)).protocol);
        assertEquals("quic", ProxyNode.parse(clashFeed.links.get(2)).transport);
        assertEquals("packed", ProxyNode.parse(clashFeed.links.get(3)).transport);

        String conf =
                "[Proxy]\n"
                        + "SSH-Conf = ssh, ssh.example.org, 22, username=alice, password=pw\n"
                        + "TT-Conf = trusttunnel, tt.example.org, 443, username=u, password=p, proto=http3, skip-cert-verify=true\n"
                        + "SD-Conf = sudoku, sd.example.org, 443, key=k2, aead-method=aes-128-gcm, table-type=prefer_ascii, http-mask=false\n";
        SubscriptionFeed confFeed = SubscriptionFeed.parse(conf);
        assertEquals(3, confFeed.links.size());
        assertEquals("SSH", ProxyNode.parse(confFeed.links.get(0)).protocol);
        assertEquals("quic", ProxyNode.parse(confFeed.links.get(1)).transport);
        assertEquals("aes-128-gcm", outbound(ProxyNode.parse(confFeed.links.get(2))).getAsJsonObject("protocol").get("aead_method").getAsString());
    }

    @Test
    public void parsesShadowrocketQrSubscriptionsAndNodeFormats() {
        String subUrl = "https://sub.example.com/api/v1/client/subscribe?token=abc123";
        String subB64 =
                Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(subUrl.getBytes(StandardCharsets.UTF_8));
        SubscriptionFeed.ScannedSubscription sub =
                SubscriptionFeed.parseScanLink("sub://" + subB64 + "?remarks=My%20Airport");
        assertNotNull(sub);
        assertEquals(subUrl, sub.url);
        assertEquals("My Airport", sub.name);

        SubscriptionFeed.ScannedSubscription wrappedSub =
                SubscriptionFeed.parseScanLink("shadowrocket://add/sub://" + subB64 + "#Tag");
        assertNotNull(wrappedSub);
        assertEquals(subUrl, wrappedSub.url);
        assertEquals("Tag", wrappedSub.name);

        SubscriptionFeed.ScannedSubscription plainSub =
                SubscriptionFeed.parseScanLink("https://feed.example/sub.txt");
        assertNotNull(plainSub);
        assertEquals("https://feed.example/sub.txt", plainSub.url);

        String vlessWsAuth =
                Base64.getEncoder()
                        .encodeToString(
                                ("auto:" + ID + "@vless.example.org:443")
                                        .getBytes(StandardCharsets.UTF_8));
        ProxyNode vlessWs =
                ProxyNode.parse(
                        "vless://"
                                + vlessWsAuth
                                + "?obfs=websocket&tls=1&peer=sni.example.org&path=%2Fws&obfsParam=%7B%22Host%22%3A%22cdn.example.org%22%7D&remarks=SR%20VLESS");
        assertEquals("VLESS", vlessWs.protocol);
        assertEquals("SR VLESS", vlessWs.name);
        assertEquals("ws", vlessWs.transport);
        assertEquals("VLESS / WS / TLS", vlessWs.description());
        JsonObject vlessTls = outbound(vlessWs).getAsJsonObject("protocol");
        assertEquals("tls", vlessTls.get("type").getAsString());
        assertEquals("sni.example.org", vlessTls.get("sni_hostname").getAsString());
        JsonObject vlessInnerWs = vlessTls.getAsJsonObject("protocol");
        assertEquals("websocket", vlessInnerWs.get("type").getAsString());
        assertEquals(
                "cdn.example.org",
                vlessInnerWs.getAsJsonObject("matching_headers").get("Host").getAsString());

        String vlessRealityAuth =
                Base64.getEncoder()
                        .encodeToString(
                                ("none:" + ID + "@reality.example.org:443")
                                        .getBytes(StandardCharsets.UTF_8));
        String pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        ProxyNode vlessReality =
                ProxyNode.parse(
                        "shadowrocket://add/vless://"
                                + vlessRealityAuth
                                + "?tls=1&xtls=2&peer=www.apple.com&pbk="
                                + pbk
                                + "&sid=0102&remarks=SR%20Reality");
        assertEquals("VLESS", vlessReality.protocol);
        assertEquals("SR Reality", vlessReality.name);
        assertEquals("VLESS / TCP / REALITY", vlessReality.description());
        JsonObject realityObj = outbound(vlessReality).getAsJsonObject("protocol");
        assertEquals("reality", realityObj.get("type").getAsString());
        assertTrue(realityObj.get("vision").getAsBoolean());
        assertEquals("www.apple.com", realityObj.get("sni_hostname").getAsString());

        String socksAuth =
                Base64.getEncoder()
                        .encodeToString(
                                "alice:secret@socks.example.org:1080"
                                        .getBytes(StandardCharsets.UTF_8));
        ProxyNode socksTls =
                ProxyNode.parse(
                        "socks://" + socksAuth + "?tls=1&tfo=1&remarks=SR%20Socks");
        assertEquals("SOCKS5-TLS", socksTls.protocol);
        assertEquals("SR Socks", socksTls.name);
        assertEquals("SOCKS5 / TLS", socksTls.description());
        JsonObject socksOuter = outbound(socksTls).getAsJsonObject("protocol");
        assertEquals("tls", socksOuter.get("type").getAsString());
        assertEquals("alice", socksOuter.getAsJsonObject("protocol").get("username").getAsString());

        assertThrows(
                IllegalArgumentException.class,
                () -> ProxyNode.parse("https://feed.example?token=subscription"));
    }
}
