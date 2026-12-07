package dev.shadowicbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public final class TunnelNetworkTest {
    @Test
    public void cidrContainsIpHandlesIpv4Ipv6BracketsAndInvalidInputs() {
        assertTrue(TunnelService.cidrContainsIp("192.168.0.0/16", "192.168.1.1"));
        assertTrue(TunnelService.cidrContainsIp("100.64.0.0/10", "100.127.255.254"));
        assertFalse(TunnelService.cidrContainsIp("100.64.0.0/10", "100.128.0.1"));
        assertTrue(TunnelService.cidrContainsIp("255.255.255.255/32", "255.255.255.255"));

        assertTrue(TunnelService.cidrContainsIp("fc00::/7", "fd12:3456:789a::1"));
        assertTrue(TunnelService.cidrContainsIp("fe80::/10", "[fe80::1]"));
        assertFalse(TunnelService.cidrContainsIp("fe80::/10", "2606:4700:4700::1111"));

        assertFalse(TunnelService.cidrContainsIp("192.168.0.0/16", "fe80::1"));
        assertFalse(TunnelService.cidrContainsIp("fc00::/7", "10.0.0.1"));
        assertFalse(TunnelService.cidrContainsIp("bad-cidr", "10.0.0.1"));
        assertFalse(TunnelService.cidrContainsIp("10.0.0.0/33", "10.0.0.1"));
        assertFalse(TunnelService.cidrContainsIp("10.0.0.0/8", "not-an-ip"));
        assertFalse(TunnelService.cidrContainsIp("10.0.0.0/8", null));
    }

    @Test
    public void cidrOverlapsDetectsSubsetSupersetDisjointAndFamilyMismatch() {
        assertTrue(TunnelService.cidrOverlaps("192.168.0.0/16", "192.168.50.0/24"));
        assertTrue(TunnelService.cidrOverlaps("192.168.50.0/24", "192.168.0.0/16"));
        assertTrue(TunnelService.cidrOverlaps("10.0.0.0/8", "10.0.0.0/8"));
        assertFalse(TunnelService.cidrOverlaps("172.16.0.0/12", "172.32.0.0/16"));

        assertTrue(TunnelService.cidrOverlaps("fc00::/7", "fd00::/8"));
        assertFalse(TunnelService.cidrOverlaps("fc00::/7", "2001:db8::/32"));

        assertFalse(TunnelService.cidrOverlaps("10.0.0.0/8", "fc00::/7"));
        assertFalse(TunnelService.cidrOverlaps("10.0.0.0", "10.0.0.0/8"));
    }

    @Test
    public void excludedLanCidrsRespectsModesDnsAndConfigRules() {
        RouteProfile defaultProfile = RouteProfile.parse(RouteProfile.DEFAULT_TEXT);
        String[] defaultDns = TunnelService.DEFAULT_DNS.split(",");

        List<String> configDefaults =
                TunnelService.excludedLanCidrs(RouteProfile.CONFIG, defaultProfile, defaultDns);
        assertTrue(configDefaults.containsAll(Arrays.asList(TunnelService.ALWAYS_EXCLUDED_CIDRS)));
        assertTrue(configDefaults.containsAll(Arrays.asList(TunnelService.PRIVATE_LAN_CIDRS)));

        List<String> directDefaults =
                TunnelService.excludedLanCidrs(RouteProfile.DIRECT, defaultProfile, defaultDns);
        assertTrue(directDefaults.containsAll(Arrays.asList(TunnelService.ALWAYS_EXCLUDED_CIDRS)));
        assertTrue(directDefaults.containsAll(Arrays.asList(TunnelService.PRIVATE_LAN_CIDRS)));

        List<String> proxyOnly =
                TunnelService.excludedLanCidrs(RouteProfile.PROXY, defaultProfile, defaultDns);
        assertEquals(Arrays.asList(TunnelService.ALWAYS_EXCLUDED_CIDRS), proxyOnly);

        List<String> dnsInLan =
                TunnelService.excludedLanCidrs(
                        RouteProfile.CONFIG,
                        defaultProfile,
                        new String[] {"192.168.1.1", "2606:4700:4700::1111"});
        assertFalse(dnsInLan.contains("192.168.0.0/16"));
        assertTrue(dnsInLan.contains("10.0.0.0/8"));
        assertTrue(dnsInLan.contains("172.16.0.0/12"));

        RouteProfile proxyLanProfile =
                RouteProfile.parse("[Rule]\nIP-CIDR,192.168.50.0/24,PROXY\nFINAL,PROXY\n");
        List<String> configWithProxyLan =
                TunnelService.excludedLanCidrs(RouteProfile.CONFIG, proxyLanProfile, defaultDns);
        assertFalse(configWithProxyLan.contains("192.168.0.0/16"));
        assertTrue(configWithProxyLan.contains("10.0.0.0/8"));
        assertTrue(configWithProxyLan.contains("172.16.0.0/12"));

        RouteProfile directLanProfile =
                RouteProfile.parse("[Rule]\nIP-CIDR,192.168.50.0/24,DIRECT\nFINAL,PROXY\n");
        List<String> configWithDirectLan =
                TunnelService.excludedLanCidrs(RouteProfile.CONFIG, directLanProfile, defaultDns);
        assertTrue(configWithDirectLan.contains("192.168.0.0/16"));
    }
}
