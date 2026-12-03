package dev.shadowicbm;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Shadowrocket-compatible .conf parser that compiles ordered routing rules for shoes. */
final class RouteProfile {
    static final String DEFAULT_NAME = "default.conf";
    static final String DEFAULT_TEXT = "[Rule]\nFINAL,PROXY\n";
    static final String CONFIG = "配置", PROXY = "代理", DIRECT = "直连";
    static final int MAX_BYTES = 1536 * 1024;
    static final String SHADOWROCKET_USER_AGENT =
            "Shadowrocket/2200 CFNetwork/1494.0.7 Darwin/23.4.0";

    private static final Set<String> KNOWN_SECTIONS =
            Set.of(
                    "[general]",
                    "[proxy]",
                    "[proxy group]",
                    "[rule]",
                    "[host]",
                    "[rewrite]",
                    "[url rewrite]",
                    "[header rewrite]",
                    "[body rewrite]",
                    "[mitm]",
                    "[script]",
                    "[map local]",
                    "[panel]",
                    "[ssid setting]",
                    "[replica]");

    private static final Set<String> SKIPPED_RULE_TYPES =
            Set.of(
                    "USER-AGENT",
                    "URL-REGEX",
                    "DOMAIN-REGEX",
                    "PROCESS-NAME",
                    "DEST-PORT",
                    "PORT",
                    "SRC-PORT",
                    "SRC-IP",
                    "IN-PORT",
                    "PROTOCOL",
                    "IP-ASN",
                    "IP-CIDR-SET",
                    "SUBNET",
                    "CELLULAR-RADIO",
                    "RULE-SET",
                    "DOMAIN-SET",
                    "DOMAIN-WILDCARD",
                    "AND",
                    "OR",
                    "NOT",
                    "SCRIPT");

    private static final String[] LAN_CIDRS = {
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10"
    };

    static final class RemoteConfig {
        final String url;
        final String name;
        final String body;
        final RouteProfile profile;

        RemoteConfig(String url, String name, String body, RouteProfile profile) {
            this.url = url;
            this.name = name;
            this.body = body;
            this.profile = profile;
        }
    }

    private final List<Rule> rules = new ArrayList<>();
    private String fallback = "PROXY";
    private boolean hasGeoIp;
    int skipped;

    int ruleCount() {
        return rules.size();
    }

    private static final class Rule {
        final String kind, value, policy;

        Rule(String kind, String value, String policy) {
            this.kind = kind;
            this.value = value;
            this.policy = policy;
        }

        JsonObject shoes(boolean[] usesGeoipCn) {
            JsonObject cond = new JsonObject();
            if (kind.startsWith("IP-CIDR")) {
                cond.add("ip_cidr", ProxyNode.array(new JsonPrimitive(value)));
            } else if (kind.equals("GEOIP")) {
                if (value.equals("lan") || value.equals("private")) {
                    JsonArray lan = new JsonArray();
                    for (String cidr : LAN_CIDRS) lan.add(cidr);
                    cond.add("ip_cidr", lan);
                } else if (value.equals("cn")) {
                    usesGeoipCn[0] = true;
                    cond.addProperty("rule_source_group", "geoip-cn");
                } else {
                    return null;
                }
            } else if (kind.equals("DOMAIN")) {
                cond.add("domain", ProxyNode.array(new JsonPrimitive(value)));
            } else if (kind.equals("DOMAIN-SUFFIX")) {
                cond.add("domain_suffix", ProxyNode.array(new JsonPrimitive(value)));
            } else {
                cond.add("domain_keyword", ProxyNode.array(new JsonPrimitive(value)));
            }
            JsonObject rule = new JsonObject();
            rule.add("conditions", cond);
            if (policy.equals("REJECT")) {
                rule.addProperty("action", "block");
            } else {
                rule.addProperty("action", "allow");
                rule.addProperty("client_chain", policy);
            }
            return rule;
        }

        boolean matches(String host) {
            if (kind.startsWith("IP-CIDR")) {
                return matchesCidr(host, value);
            }
            if (kind.equals("GEOIP")) {
                if (value.equals("lan") || value.equals("private")) {
                    for (String cidr : LAN_CIDRS) {
                        if (matchesCidr(host, cidr)) return true;
                    }
                }
                return false;
            }
            if (kind.equals("DOMAIN")) return host.equals(value);
            if (kind.equals("DOMAIN-SUFFIX")) return host.equals(value) || host.endsWith("." + value);
            return host.contains(value);
        }

        private static boolean matchesCidr(String host, String cidr) {
            if (!numeric(host)) return false;
            String[] pair = cidr.split("/");
            try {
                byte[] a = InetAddress.getByName(pair[0]).getAddress();
                byte[] b = InetAddress.getByName(host).getAddress();
                if (a.length != b.length) return false;
                int bits = Integer.parseInt(pair[1]);
                for (int i = 0; bits > 0; i++, bits -= 8) {
                    int mask = 0xff << (8 - Math.min(bits, 8));
                    if ((a[i] & mask) != (b[i] & mask)) return false;
                }
                return true;
            } catch (java.net.UnknownHostException e) {
                return false;
            }
        }
    }

    static URI configAddress(String text) {
        try {
            URI uri = URI.create(text.trim());
            if (uri.getHost() == null
                    || uri.getUserInfo() != null
                    || uri.getFragment() != null
                    || !Set.of("https", "http").contains(uri.getScheme().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException();
            }
            return uri;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    NodeLinks.tr(
                            "Enter a valid HTTP or HTTPS config URL",
                            "请填写有效的 HTTP 或 HTTPS 配置文件地址"));
        }
    }

    static String suggestName(URI uri) {
        return suggestName(uri, null);
    }

    static String suggestName(URI uri, String contentDisposition) {
        String base = filenameFromDisposition(contentDisposition);
        if (base == null || base.isEmpty()) {
            String path = uri.getPath();
            base = "";
            if (path != null && !path.isEmpty()) {
                int slash = path.lastIndexOf('/');
                base = slash >= 0 ? path.substring(slash + 1) : path;
            }
        }
        return sanitizeConfigName(base, uri.getHost());
    }

    private static String filenameFromDisposition(String header) {
        if (header == null || header.isEmpty()) return null;
        String fallback = null;
        for (String part : header.split(";")) {
            String item = part.trim();
            int eq = item.indexOf('=');
            if (eq <= 0) continue;
            String key = item.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String val = item.substring(eq + 1).trim();
            if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                val = val.substring(1, val.length() - 1);
            }
            if (key.equals("filename*")) {
                int marker = val.indexOf("''");
                String encoded = marker >= 0 ? val.substring(marker + 2) : val;
                try {
                    String decoded = NodeLinks.decode(encoded);
                    int slash = Math.max(decoded.lastIndexOf('/'), decoded.lastIndexOf('\\'));
                    String candidate = slash >= 0 ? decoded.substring(slash + 1) : decoded;
                    if (!candidate.trim().isEmpty()) return candidate;
                } catch (IllegalArgumentException ignored) {
                }
            } else if (key.equals("filename") && fallback == null) {
                int slash = Math.max(val.lastIndexOf('/'), val.lastIndexOf('\\'));
                String candidate = slash >= 0 ? val.substring(slash + 1) : val;
                if (!candidate.trim().isEmpty()) fallback = candidate;
            }
        }
        return fallback;
    }

    private static String sanitizeConfigName(String raw, String fallbackHost) {
        String base = raw == null ? "" : raw.trim().replaceAll("[\\\\/:*?\"<>|\\s]+", "_");
        if (base.isEmpty() || base.equals(".") || base.equals("..")) {
            base = fallbackHost.replaceAll("[^a-zA-Z0-9._-]+", "_");
        }
        if (!base.toLowerCase(Locale.ROOT).endsWith(".conf")) {
            base = base + ".conf";
        }
        if (base.equalsIgnoreCase(DEFAULT_NAME)) {
            base = "remote-" + DEFAULT_NAME;
        }
        return base;
    }

    static RemoteConfig fetch(String url) throws IOException {
        URI initial = configAddress(url);
        URI uri = initial;
        for (int hop = 0; hop <= 5; hop++) {
            HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
            try {
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(20000);
                connection.setRequestProperty("User-Agent", SHADOWROCKET_USER_AGENT);
                connection.setRequestProperty("Accept", "*/*");
                int code = connection.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String to = connection.getHeaderField("Location");
                    if (to == null)
                        throw new IOException(
                                NodeLinks.tr("Config redirect is missing Location", "配置重定向缺少地址"));
                    URI next;
                    try {
                        next = configAddress(uri.resolve(to).toString());
                    } catch (IllegalArgumentException e) {
                        throw new IOException(
                                NodeLinks.tr("Invalid config redirect URL", "配置重定向地址无效"));
                    }
                    if ("https".equalsIgnoreCase(uri.getScheme())
                            && !"https".equalsIgnoreCase(next.getScheme())) {
                        throw new IOException(
                                NodeLinks.tr(
                                        "Config redirect downgraded connection security",
                                        "配置重定向降低了连接安全性"));
                    }
                    uri = next;
                    continue;
                }
                if (code < 200 || code >= 300)
                    throw new IOException(
                            NodeLinks.tr("Server returned HTTP " + code, "服务器返回 HTTP " + code));
                String disposition = connection.getHeaderField("Content-Disposition");
                try (InputStream in = connection.getInputStream()) {
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int n;
                    while ((n = in.read(buffer)) != -1) {
                        if (bytes.size() + n > MAX_BYTES) {
                            throw new IOException(
                                    NodeLinks.tr(
                                            "Config file exceeds " + (MAX_BYTES / 1024) + " KiB",
                                            "配置文件超过 " + (MAX_BYTES / 1024) + " KiB"));
                        }
                        bytes.write(buffer, 0, n);
                    }
                    String body = bytes.toString(StandardCharsets.UTF_8.name());
                    if (body.startsWith("\uFEFF")) body = body.substring(1);
                    RouteProfile parsed = parse(body);
                    return new RemoteConfig(
                            initial.toString(), suggestName(uri, disposition), body, parsed);
                }
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException(NodeLinks.tr("Too many config redirects", "配置重定向次数过多"));
    }

    private static Map<String, String> collectProxyGroups(String[] lines) {
        Map<String, String> groups = new LinkedHashMap<>();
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
            if (section.equals("[proxy]")) {
                int eq = s.indexOf('=');
                if (eq <= 0) continue;
                String proxyName = s.substring(0, eq).trim().toUpperCase(Locale.ROOT);
                String rhs = s.substring(eq + 1).trim().toUpperCase(Locale.ROOT);
                if (rhs.equals("DIRECT")) groups.putIfAbsent(proxyName, "DIRECT");
                else if (rhs.equals("REJECT") || rhs.startsWith("REJECT-"))
                    groups.putIfAbsent(proxyName, "REJECT");
                else groups.putIfAbsent(proxyName, "PROXY");
                continue;
            }
            if (!section.equals("[proxy group]")) continue;
            int eq = s.indexOf('=');
            if (eq <= 0) continue;
            String groupName = s.substring(0, eq).trim().toUpperCase(Locale.ROOT);
            String rhs = s.substring(eq + 1).trim();
            String mapped = "PROXY";
            String[] tokens = rhs.split(",");
            for (int i = 1; i < tokens.length; i++) {
                String t = tokens[i].trim().toUpperCase(Locale.ROOT);
                if (t.equals("DIRECT")) {
                    mapped = "DIRECT";
                    break;
                }
                if (t.equals("REJECT") || t.startsWith("REJECT-")) {
                    mapped = "REJECT";
                    break;
                }
                if (t.equals("PROXY")) {
                    mapped = "PROXY";
                    break;
                }
            }
            groups.put(groupName, mapped);
        }
        return groups;
    }

    private static String normalizePolicy(String raw, Map<String, String> groups) {
        String p = raw.trim().toUpperCase(Locale.ROOT);
        if (p.equals("PROXY") || p.equals("DIRECT")) return p;
        if (p.equals("REJECT") || p.startsWith("REJECT-")) return "REJECT";
        return groups.get(p);
    }

    private static String stripInlineComment(String line) {
        int idx = line.indexOf(" //");
        if (idx >= 0) return line.substring(0, idx).trim();
        int hash = line.indexOf(" #");
        if (hash >= 0) return line.substring(0, hash).trim();
        return line;
    }

    static RouteProfile parse(String text) {
        if (text == null)
            throw new IllegalArgumentException(NodeLinks.tr("Config content is empty", "配置内容为空"));
        String cleaned = text.startsWith("\uFEFF") ? text.substring(1) : text;
        String[] lines = cleaned.split("\\r?\\n", -1);
        Map<String, String> groups = collectProxyGroups(lines);

        RouteProfile p = new RouteProfile();
        String section = "";
        boolean sawRuleSection = false;
        boolean hasRule = false;
        boolean finished = false;
        int line = 0;

        for (String raw : lines) {
            line++;
            String s = raw.trim();
            if (s.isEmpty() || s.startsWith("#") || s.startsWith(";") || s.startsWith("//")) {
                continue;
            }
            String prefix = NodeLinks.tr("Line " + line + ": ", "第 " + line + " 行：");
            if (s.startsWith("[") && s.endsWith("]")) {
                String lower = s.toLowerCase(Locale.ROOT);
                if (!KNOWN_SECTIONS.contains(lower)) {
                    throw new IllegalArgumentException(
                            prefix + NodeLinks.tr("Unrecognized section " + s, "无法识别的分区 " + s));
                }
                section = lower;
                if (section.equals("[rule]")) sawRuleSection = true;
                continue;
            }
            if (section.isEmpty()) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Missing [Rule] section", "配置缺少 [Rule] 分区"));
            }
            if (!section.equals("[rule]")) {
                continue;
            }
            if (finished) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("FINAL must be the last rule", "FINAL 必须是最后一条规则"));
            }

            String ruleLine = stripInlineComment(s);
            String[] parts = ruleLine.split(",", -1);
            String type = parts[0].trim().toUpperCase(Locale.ROOT);

            if (SKIPPED_RULE_TYPES.contains(type)) {
                p.skipped++;
                continue;
            }

            if (type.equals("FINAL") || type.equals("MATCH")) {
                if (parts.length < 2 || parts.length > 3) {
                    throw new IllegalArgumentException(
                            prefix
                                    + NodeLinks.tr(
                                            "Invalid number of fields in FINAL rule",
                                            "FINAL 规则字段数量有误"));
                }
                String policy = normalizePolicy(parts[1], groups);
                if (policy == null) {
                    throw new IllegalArgumentException(
                            prefix
                                    + NodeLinks.tr(
                                            "Unsupported policy " + parts[1].trim(),
                                            "不支持的策略 " + parts[1].trim()));
                }
                hasRule = true;
                p.fallback = policy;
                finished = true;
                continue;
            }

            boolean cidr = type.equals("IP-CIDR") || type.equals("IP-CIDR6");
            boolean geoip = type.equals("GEOIP");
            boolean domain =
                    type.equals("DOMAIN")
                            || type.equals("DOMAIN-SUFFIX")
                            || type.equals("DOMAIN-KEYWORD");
            if (!cidr && !geoip && !domain) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Unsupported rule type " + type, "不支持的规则类型 " + type));
            }
            if (parts.length < 3) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Invalid number of rule fields", "规则字段数量有误"));
            }

            String value = parts[1].trim().toLowerCase(Locale.ROOT);
            String policy = normalizePolicy(parts[2], groups);
            if (policy == null) {
                throw new IllegalArgumentException(
                        prefix
                                + NodeLinks.tr(
                                        "Unsupported policy " + parts[2].trim(),
                                        "不支持的策略 " + parts[2].trim()));
            }

            if (cidr) {
                try {
                    String[] pair = value.split("/", -1);
                    if (pair.length != 2 || !numeric(pair[0])) throw new IllegalArgumentException();
                    int bytes = InetAddress.getByName(pair[0]).getAddress().length;
                    int bits = Integer.parseInt(pair[1]);
                    if (bits < 0 || bits > bytes * 8 || (type.equals("IP-CIDR6") && bytes != 16)) {
                        throw new IllegalArgumentException();
                    }
                } catch (Exception e) {
                    throw new IllegalArgumentException(
                            prefix + NodeLinks.tr("Invalid CIDR address or prefix", "CIDR 地址或前缀有误"));
                }
            } else if (geoip) {
                if (!value.equals("lan")
                        && !value.equals("private")
                        && !value.matches("[a-z]{2}")) {
                    throw new IllegalArgumentException(
                            prefix + NodeLinks.tr("Invalid GEOIP region code", "GEOIP 区域代码有误"));
                }
                p.hasGeoIp = true;
            } else {
                if (type.equals("DOMAIN") && value.startsWith("*.")) {
                    type = "DOMAIN-SUFFIX";
                    value = value.substring(2);
                } else if (type.equals("DOMAIN-SUFFIX") && value.startsWith(".")) {
                    value = value.substring(1);
                }
                if (value.isEmpty() || !value.matches("[a-z0-9._-]+")) {
                    throw new IllegalArgumentException(
                            prefix + NodeLinks.tr("Invalid domain format", "域名格式有误"));
                }
            }

            hasRule = true;
            p.rules.add(new Rule(type, value, policy));
        }

        if (!sawRuleSection || (!hasRule && p.skipped == 0)) {
            throw new IllegalArgumentException(
                    NodeLinks.tr("Config must contain at least one [Rule] entry", "配置需要至少一条 [Rule] 规则"));
        }
        return p;
    }

    private static boolean numeric(String input) {
        return input.matches("([0-9]{1,3}\\.){3}[0-9]{1,3}")
                || (input.contains(":") && input.matches("[a-fA-F0-9:]+"));
    }

    private Rule match(String host) {
        host = host.trim().toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.isEmpty() || !(numeric(host) || host.matches("[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*"))) {
            throw new IllegalArgumentException(
                    NodeLinks.tr("Enter a domain or IP address", "请输入域名或 IP 地址"));
        }
        for (Rule rule : rules) if (rule.matches(host)) return rule;
        return null;
    }

    String explain(String host) {
        Rule rule = match(host);
        if (rule != null) return rule.policy + "  ·  " + rule.kind + ", " + rule.value;
        return fallback + "  ·  FINAL";
    }

    private String firstOutbound(String mode) {
        if (mode.equals(CONFIG)) return fallback;
        return mode.equals(DIRECT) ? "DIRECT" : "PROXY";
    }

    String policyFor(String host, String mode) {
        Rule rule = mode.equals(CONFIG) ? match(host) : null;
        return rule == null ? firstOutbound(mode) : rule.policy;
    }

    private static String formatDnsUrl(String dnsServer) {
        if (dnsServer == null || dnsServer.trim().isEmpty()) return "udp://1.1.1.1";
        String host = dnsServer.trim();
        if (host.contains("://") || host.equals("system")) return host;
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        return host.contains(":") ? "udp://[" + host + "]:53" : "udp://" + host;
    }

    private static JsonObject dnsConfig(String dnsServer) {
        JsonObject dns = new JsonObject();
        dns.add("servers", ProxyNode.array(new JsonPrimitive(formatDnsUrl(dnsServer))));
        return dns;
    }

    private static JsonObject fallbackRule(String policy) {
        JsonObject cond = new JsonObject();
        cond.addProperty("any_destination", true);
        JsonObject rule = new JsonObject();
        rule.add("conditions", cond);
        if (policy.equals("REJECT")) {
            rule.addProperty("action", "block");
        } else {
            rule.addProperty("action", "allow");
            rule.addProperty("client_chain", policy);
        }
        return rule;
    }

    String apply(String base, String mode, int mtu) {
        return apply(base, mode, mtu, null, "geoip-cn.srs", 0);
    }

    String apply(
            String base,
            String mode,
            int mtu,
            String dnsServer,
            String geoipCnPath,
            int deviceFd) {
        JsonArray root = JsonParser.parseString(base).getAsJsonArray();
        JsonObject tun = null;
        for (int i = 0; i < root.size(); i++) {
            JsonObject obj = root.get(i).getAsJsonObject();
            if (obj.has("device_fd")) {
                tun = obj;
                break;
            }
        }
        if (tun == null)
            throw new IllegalArgumentException(
                    NodeLinks.tr("Config is missing TUN inbound", "配置缺少 TUN 入口"));
        tun.addProperty("device_fd", deviceFd);
        tun.addProperty("mtu", mtu);
        tun.add("dns", dnsConfig(dnsServer));

        JsonArray outRules = new JsonArray();
        boolean[] usesGeoipCn = {false};
        if (!mode.equals(CONFIG)) {
            tun.addProperty("sniff", false);
            outRules.add(fallbackRule(mode.equals(DIRECT) ? "DIRECT" : "PROXY"));
        } else {
            tun.addProperty("sniff", !rules.isEmpty());
            for (Rule r : rules) {
                JsonObject compiled = r.shoes(usesGeoipCn);
                if (compiled != null) outRules.add(compiled);
            }
            outRules.add(fallbackRule(fallback));
        }
        tun.add("rules", outRules);

        if (usesGeoipCn[0]) {
            String cnPath =
                    (geoipCnPath == null || geoipCnPath.isEmpty()) ? "geoip-cn.srs" : geoipCnPath;
            JsonObject rsGroup = new JsonObject();
            rsGroup.addProperty("rule_source_group", "geoip-cn");
            rsGroup.add("rules", ProxyNode.array(new JsonPrimitive(cnPath)));
            JsonArray rebuilt = new JsonArray();
            rebuilt.add(rsGroup);
            for (int i = 0; i < root.size(); i++) rebuilt.add(root.get(i));
            return rebuilt.toString();
        }
        return root.toString();
    }

    static String probeServerConfig(String base, String policy, int localPort, String dnsServer) {
        JsonArray root = JsonParser.parseString(base).getAsJsonArray();
        JsonArray out = new JsonArray();
        for (int i = 0; i < root.size(); i++) {
            JsonObject obj = root.get(i).getAsJsonObject();
            if (!obj.has("device_fd")) out.add(obj);
        }
        JsonObject proto = new JsonObject();
        proto.addProperty("type", "http");
        JsonObject server = new JsonObject();
        server.addProperty("address", "127.0.0.1:" + localPort);
        server.add("protocol", proto);
        server.add("dns", dnsConfig(dnsServer));
        server.add("rules", ProxyNode.array(fallbackRule(policy)));
        out.add(server);
        return out.toString();
    }
}
