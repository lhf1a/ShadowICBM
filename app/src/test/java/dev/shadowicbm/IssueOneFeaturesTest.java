package dev.shadowicbm;

import static org.junit.Assert.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Unit tests for 0.10.0 features: HWID, remote route links, proxy chains, and balancers. */
public final class IssueOneFeaturesTest {
    @Test
    public void deviceHwidDerivesStableValidHexIds() {
        String a = DeviceHwid.deriveHwid("device-seed-alpha");
        String a2 = DeviceHwid.deriveHwid("device-seed-alpha");
        String b = DeviceHwid.deriveHwid("device-seed-beta");

        assertEquals(a, a2);
        assertNotEquals(a, b);
        assertTrue(DeviceHwid.isValidHwid(a));
        assertTrue(DeviceHwid.isValidHwid(b));

        String rand1 = DeviceHwid.generateRandomHwid();
        String rand2 = DeviceHwid.generateRandomHwid();
        assertTrue(DeviceHwid.isValidHwid(rand1));
        assertTrue(DeviceHwid.isValidHwid(rand2));
        assertNotEquals(rand1, rand2);

        assertFalse(DeviceHwid.isValidHwid(null));
        assertFalse(DeviceHwid.isValidHwid(""));
        assertFalse(DeviceHwid.isValidHwid("ZZZZZZZZZZZZZZZZ"));
        assertFalse(DeviceHwid.isValidHwid("1234"));
    }

    @Test
    public void detectRouteLinkIdentifiesFormatsAndBehaviors() {
        RouteProfile.DetectedRouteLink srs =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/geosite-openai.srs", "");
        assertEquals("geosite-openai", srs.defaultName);
        assertEquals("srs", srs.shoesFormat);
        assertEquals("", srs.behavior);
        assertEquals(".srs", srs.ext);

        RouteProfile.DetectedRouteLink json =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/custom.json", "");
        assertEquals("singbox_json", json.shoesFormat);
        assertEquals(".json", json.ext);

        RouteProfile.DetectedRouteLink mrsIp =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/geoip-cn.mrs", "");
        assertEquals("mrs", mrsIp.shoesFormat);
        assertEquals("ipcidr", mrsIp.behavior);

        RouteProfile.DetectedRouteLink mrsDomain =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/geosite-google.mrs", "");
        assertEquals("mrs", mrsDomain.shoesFormat);
        assertEquals("domain", mrsDomain.behavior);

        RouteProfile.DetectedRouteLink yamlExplicit =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/list.yaml", "domain");
        assertEquals("mihomo_yaml", yamlExplicit.shoesFormat);
        assertEquals("domain", yamlExplicit.behavior);

        RouteProfile.DetectedRouteLink txt =
                RouteProfile.detectRouteLink(
                        "https://example.com/rules/direct.list", "");
        assertEquals("mihomo_text", txt.shoesFormat);
        assertEquals("classical", txt.behavior);

        assertEquals("DIRECT", RouteProfile.normalizeRoutePolicy("direct"));
        assertEquals("REJECT", RouteProfile.normalizeRoutePolicy("REJECT"));
        assertEquals("PROXY", RouteProfile.normalizeRoutePolicy("unknown"));
    }

    @Test
    public void routeProfilePrependsCustomRouteLinksIntoShoesConfig() {
        ProxyNode node = ProxyNode.parse("http://127.0.0.1:8080#Test");
        RouteProfile profile = RouteProfile.parse("[Rule]\nDOMAIN,example.com,DIRECT\nFINAL,PROXY\n");
        List<RouteProfile.RouteLinkRule> links =
                Arrays.asList(
                        new RouteProfile.RouteLinkRule("/tmp/ads.srs", "srs", "", "REJECT"),
                        new RouteProfile.RouteLinkRule(
                                "/tmp/cn-ip.mrs", "mrs", "ipcidr", "DIRECT"));
        RouteProfile.ExternalRules external =
                new RouteProfile.ExternalRules(
                        "/tmp/geoip-cn.srs",
                        null,
                        Collections.emptySet(),
                        null,
                        Collections.emptySet(),
                        Collections.emptyMap(),
                        links);
        assertTrue(external.hasCustomSources());

        String compiled = profile.apply(node.config(), RouteProfile.CONFIG, 1500, "1.1.1.1", external, 7);
        JsonArray root = JsonParser.parseString(compiled).getAsJsonArray();
        JsonObject tun = null;
        for (int i = 0; i < root.size(); i++) {
            JsonObject obj = root.get(i).getAsJsonObject();
            if (obj.has("device_fd")) tun = obj;
        }
        assertNotNull(tun);
        assertTrue(tun.get("sniff").getAsBoolean());
        JsonArray rules = tun.getAsJsonArray("rules");
        assertEquals(4, rules.size());

        JsonObject r0 = rules.get(0).getAsJsonObject();
        assertEquals("block", r0.get("action").getAsString());
        assertEquals("/tmp/ads.srs", r0.getAsJsonObject("conditions").get("path").getAsString());
        assertEquals("srs", r0.getAsJsonObject("conditions").get("format").getAsString());

        JsonObject r1 = rules.get(1).getAsJsonObject();
        assertEquals("allow", r1.get("action").getAsString());
        assertEquals("DIRECT", r1.get("client_chain").getAsString());
        assertEquals("mrs", r1.getAsJsonObject("conditions").get("format").getAsString());
        assertEquals("ipcidr", r1.getAsJsonObject("conditions").get("behavior").getAsString());
    }

    @Test
    public void proxyChainBuildsSequentialMultiHopShoesConfigAndValidatesHops() {
        ProxyNode hop1 = ProxyNode.parse("socks5://10.0.0.1:1080#Entry");
        ProxyNode hop2 = ProxyNode.parse("http://10.0.0.2:8080#Exit");
        ProxyNode hy2 =
                ProxyNode.parse(
                        "hysteria2://pass123@example.com:443?sni=example.com#Hy2Entry");

        String json = TunnelTarget.ProxyChain.buildConfig(Arrays.asList(hop1, hop2));
        JsonArray root = JsonParser.parseString(json).getAsJsonArray();
        JsonObject proxyGroup = root.get(0).getAsJsonObject();
        assertEquals("PROXY", proxyGroup.get("client_group").getAsString());
        assertFalse(proxyGroup.has("type"));
        JsonArray chains = proxyGroup.getAsJsonArray("client_chains");
        assertEquals(1, chains.size());
        JsonArray singleChain = chains.get(0).getAsJsonArray();
        assertEquals(2, singleChain.size());
        assertEquals("10.0.0.1:1080", singleChain.get(0).getAsJsonObject().get("address").getAsString());
        assertEquals("10.0.0.2:8080", singleChain.get(1).getAsJsonObject().get("address").getAsString());

        // QUIC/Hysteria2 allowed as hop 0 (entry)
        String quicEntryJson = TunnelTarget.ProxyChain.buildConfig(Arrays.asList(hy2, hop2));
        assertNotNull(quicEntryJson);

        // QUIC/Hysteria2 rejected as hop 1+
        assertThrows(
                IllegalArgumentException.class,
                () -> TunnelTarget.ProxyChain.buildConfig(Arrays.asList(hop1, hy2)));

        // < 2 hops rejected
        assertThrows(
                IllegalArgumentException.class,
                () -> TunnelTarget.ProxyChain.buildConfig(Collections.singletonList(hop1)));
    }

    @Test
    public void balancerBuildsNativeRoundRobinConfigAndTracksMembership() {
        ProxyNode n1 = ProxyNode.parse("socks5://10.0.0.1:1080#Node1");
        ProxyNode n2 = ProxyNode.parse("http://10.0.0.2:8080#Node2");
        ProxyNode n3 = ProxyNode.parse("http://10.0.0.3:8080#Node3");

        String rrJson = TunnelTarget.Balancer.buildRoundRobinConfig(Arrays.asList(n1, n2));
        JsonArray root = JsonParser.parseString(rrJson).getAsJsonArray();
        JsonObject proxyGroup = root.get(0).getAsJsonObject();
        assertEquals("PROXY", proxyGroup.get("client_group").getAsString());
        assertEquals("round-robin", proxyGroup.get("type").getAsString());
        JsonArray chains = proxyGroup.getAsJsonArray("client_chains");
        assertEquals(2, chains.size());
        assertEquals(1, chains.get(0).getAsJsonArray().size());
        assertEquals(1, chains.get(1).getAsJsonArray().size());

        // Single-member balancer omits round-robin type cleanly
        String singleJson = TunnelTarget.Balancer.buildRoundRobinConfig(Collections.singletonList(n1));
        JsonObject singleGroup = JsonParser.parseString(singleJson).getAsJsonArray().get(0).getAsJsonObject();
        assertFalse(singleGroup.has("type"));

        assertThrows(
                IllegalArgumentException.class,
                () -> TunnelTarget.Balancer.buildRoundRobinConfig(Collections.emptyList()));

        TunnelTarget.Balancer bal =
                new TunnelTarget.Balancer(
                        "b1", "Auto", TunnelTarget.STRATEGY_LOWEST_DELAY, TunnelTarget.SCOPE_ALL, null, 300);
        TunnelTarget.ResolvedTarget target =
                TunnelTarget.ResolvedTarget.ofBalancer(bal, Arrays.asList(n1, n2));
        assertTrue(target.usesNodeKey(n1.key));
        assertTrue(target.usesNodeKey(n2.key));
        assertFalse(target.usesNodeKey(n3.key));
    }
}
