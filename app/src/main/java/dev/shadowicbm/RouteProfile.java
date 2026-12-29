package dev.shadowicbm;

import android.content.Context;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Shadowrocket .conf and Clash YAML parser that compiles ordered routing rules for shoes. */
final class RouteProfile {
    static final String DEFAULT_NAME = "default.conf";
    static final String DEFAULT_TEXT = "[Rule]\nFINAL,PROXY\n";
    static final String CONFIG = "配置", PROXY = "代理", DIRECT = "直连";
    static final int MAX_BYTES = 1536 * 1024;
    static final String SHADOWROCKET_USER_AGENT =
            "Shadowrocket/2200 CFNetwork/1494.0.7 Darwin/23.4.0";
    static final String CLASH_USER_AGENT = "clash-verge/v1.7.7";

    private static final Pattern CLASH_TOP_LEVEL =
            Pattern.compile(
                    "(?m)^(?:rules|proxies|proxy-groups|rule-providers|proxy-providers|geox-url)\\s*:");

    private static final Set<String> SKIPPED_RULE_TYPES =
            Set.of(
                    "USER-AGENT",
                    "URL-REGEX",
                    "DOMAIN-REGEX",
                    "DOMAIN-WILDCARD",
                    "DOMAIN-SET",
                    "PROCESS-NAME",
                    "PROCESS-NAME-REGEX",
                    "PROCESS-PATH",
                    "PROCESS-PATH-REGEX",
                    "DEST-PORT",
                    "DST-PORT",
                    "PORT",
                    "SRC-PORT",
                    "SRC-IP",
                    "SRC-IP-CIDR",
                    "SRC-IP-CIDR6",
                    "SRC-IP-ASN",
                    "SRC-IP-SUFFIX",
                    "SRC-GEOIP",
                    "IN-PORT",
                    "IN-TYPE",
                    "IN-USER",
                    "IN-NAME",
                    "PROTOCOL",
                    "NETWORK",
                    "UID",
                    "DSCP",
                    "IP-ASN",
                    "IP-SUFFIX",
                    "IP-CIDR-SET",
                    "IP-SET",
                    "SUBNET",
                    "CELLULAR-RADIO",
                    "PROCESS-NAME-WILDCARD",
                    "PROCESS-PATH-WILDCARD",
                    "REMATCH-NAME",
                    "SUB-RULE",
                    "RULE-PROVIDER",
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

    static final class RuleProvider {
        final String name;
        final String url;
        final String behavior;
        final String shoesFormat;
        final String ext;

        RuleProvider(String name, String url, String behavior, String shoesFormat, String ext) {
            this.name = name;
            this.url = url;
            this.behavior = behavior;
            this.shoesFormat = shoesFormat;
            this.ext = ext;
        }
    }

    static final class ResolvedProvider {
        final String path;
        final String shoesFormat;
        final String behavior;

        ResolvedProvider(String path, String shoesFormat, String behavior) {
            this.path = path;
            this.shoesFormat = shoesFormat;
            this.behavior = behavior;
        }
    }

    static final class DetectedRouteLink {
        final String defaultName;
        final String shoesFormat;
        final String behavior;
        final String ext;

        DetectedRouteLink(String defaultName, String shoesFormat, String behavior, String ext) {
            this.defaultName = defaultName;
            this.shoesFormat = shoesFormat;
            this.behavior = behavior;
            this.ext = ext;
        }
    }

    static final class RouteLinkRule {
        final String path;
        final String shoesFormat;
        final String behavior;
        final String policy;

        RouteLinkRule(String path, String shoesFormat, String behavior, String policy) {
            this.path = path;
            this.shoesFormat = shoesFormat;
            this.behavior = behavior;
            this.policy = normalizeRoutePolicy(policy);
        }

        JsonObject toShoesRule() {
            JsonObject cond = new JsonObject();
            cond.addProperty("path", path);
            cond.addProperty("format", shoesFormat);
            if (behavior != null && !behavior.isEmpty()) {
                cond.addProperty("behavior", behavior);
            }
            JsonObject rule = new JsonObject();
            rule.add("conditions", cond);
            if ("REJECT".equals(policy)) {
                rule.addProperty("action", "block");
            } else {
                rule.addProperty("action", "allow");
                rule.addProperty("client_chain", policy);
            }
            return rule;
        }
    }

    static String normalizeRoutePolicy(String raw) {
        if (raw == null) return "PROXY";
        String up = raw.trim().toUpperCase(Locale.ROOT);
        if ("DIRECT".equals(up) || "REJECT".equals(up)) return up;
        return "PROXY";
    }

    static DetectedRouteLink detectRouteLink(String url, String requestedBehavior) {
        URI uri = stripFragment(configAddress(url));
        String path = uri.getPath() == null ? "" : uri.getPath();
        String fileName = "";
        int slash = path.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < path.length()) {
            fileName = path.substring(slash + 1);
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        String lowerPath = path.toLowerCase(Locale.ROOT);
        String defaultName = fileName.isEmpty() ? uri.getHost() : fileName;
        int dot = defaultName.lastIndexOf('.');
        if (dot > 0) defaultName = defaultName.substring(0, dot);
        if (defaultName.isEmpty()) defaultName = uri.getHost();

        String req = requestedBehavior == null ? "" : requestedBehavior.trim().toLowerCase(Locale.ROOT);
        boolean explicitBehavior =
                "domain".equals(req) || "ipcidr".equals(req) || "classical".equals(req);
        boolean hintsIp =
                lowerPath.contains("ipcidr")
                        || lowerPath.contains("geoip")
                        || lower.contains("-ip")
                        || lower.contains("_ip")
                        || lower.startsWith("ip.")
                        || lower.startsWith("ip-")
                        || lower.startsWith("ip_")
                        || lower.contains("cidr");
        boolean hintsDomain =
                lowerPath.contains("geosite")
                        || lowerPath.contains("domain")
                        || lower.contains("site");

        if (lower.endsWith(".srs")) {
            return new DetectedRouteLink(defaultName, "srs", "", ".srs");
        }
        if (lower.endsWith(".json")) {
            return new DetectedRouteLink(defaultName, "singbox_json", "", ".json");
        }
        if (lower.endsWith(".mrs")) {
            String behavior =
                    "ipcidr".equals(req)
                            ? "ipcidr"
                            : "domain".equals(req)
                                    ? "domain"
                                    : (hintsIp && !hintsDomain ? "ipcidr" : "domain");
            return new DetectedRouteLink(defaultName, "mrs", behavior, ".mrs");
        }
        if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
            String behavior =
                    explicitBehavior
                            ? req
                            : (hintsIp && !hintsDomain
                                    ? "ipcidr"
                                    : hintsDomain && !hintsIp ? "domain" : "classical");
            return new DetectedRouteLink(defaultName, "mihomo_yaml", behavior, ".yaml");
        }
        String behavior =
                explicitBehavior
                        ? req
                        : (hintsIp && !hintsDomain
                                ? "ipcidr"
                                : hintsDomain && !hintsIp ? "domain" : "classical");
        return new DetectedRouteLink(defaultName, "mihomo_text", behavior, ".txt");
    }

    static final class ExternalRules {
        final String geoipCnPath;
        final String geoipDatPath;
        final Set<String> geoipCodes;
        final String geositeDatPath;
        final Set<String> geositeCodes;
        final Map<String, ResolvedProvider> providers;
        final List<RouteLinkRule> routeLinks;

        ExternalRules(
                String geoipCnPath,
                String geoipDatPath,
                Set<String> geoipCodes,
                String geositeDatPath,
                Set<String> geositeCodes,
                Map<String, ResolvedProvider> providers) {
            this(
                    geoipCnPath,
                    geoipDatPath,
                    geoipCodes,
                    geositeDatPath,
                    geositeCodes,
                    providers,
                    Collections.emptyList());
        }

        ExternalRules(
                String geoipCnPath,
                String geoipDatPath,
                Set<String> geoipCodes,
                String geositeDatPath,
                Set<String> geositeCodes,
                Map<String, ResolvedProvider> providers,
                List<RouteLinkRule> routeLinks) {
            this.geoipCnPath = geoipCnPath;
            this.geoipDatPath = geoipDatPath;
            this.geoipCodes = geoipCodes == null ? Collections.emptySet() : geoipCodes;
            this.geositeDatPath = geositeDatPath;
            this.geositeCodes = geositeCodes == null ? Collections.emptySet() : geositeCodes;
            this.providers = providers == null ? Collections.emptyMap() : providers;
            this.routeLinks = routeLinks == null ? Collections.emptyList() : routeLinks;
        }

        static ExternalRules cnOnly(String geoipCnPath) {
            return new ExternalRules(
                    geoipCnPath,
                    null,
                    Collections.emptySet(),
                    null,
                    Collections.emptySet(),
                    Collections.emptyMap(),
                    Collections.emptyList());
        }

        boolean hasCustomSources() {
            return geoipDatPath != null
                    || geositeDatPath != null
                    || !providers.isEmpty()
                    || !routeLinks.isEmpty();
        }
    }

    private final List<Rule> rules = new ArrayList<>();
    private final Map<String, RuleProvider> ruleProviders = new LinkedHashMap<>();
    private String fallback = "PROXY";
    private boolean hasGeoIp;
    private boolean hasExplicitRules;
    private boolean clashYaml;
    private String geoipUrl;
    private String geositeUrl;
    int skipped;

    int ruleCount() {
        return rules.size();
    }

    boolean isClashYaml() {
        return clashYaml;
    }

    String geoipUrl() {
        return geoipUrl;
    }

    String geositeUrl() {
        return geositeUrl;
    }

    Map<String, RuleProvider> ruleProviders() {
        return Collections.unmodifiableMap(ruleProviders);
    }

    boolean hasExternalAssets() {
        return geoipUrl != null || geositeUrl != null || !ruleProviders.isEmpty();
    }

    private static final class Rule {
        final String kind, value, policy;
        final boolean noResolve;

        Rule(String kind, String value, String policy, boolean noResolve) {
            this.kind = kind;
            this.value = value;
            this.policy = policy;
            this.noResolve = noResolve;
        }

        JsonObject shoes(boolean[] usesGeoipCn, ExternalRules external) {
            JsonObject cond = new JsonObject();
            if (kind.startsWith("IP-CIDR")) {
                cond.add("ip_cidr", ProxyNode.array(new JsonPrimitive(value)));
            } else if (kind.equals("GEOIP")) {
                if (value.equals("lan") || value.equals("private")) {
                    JsonArray lan = new JsonArray();
                    for (String cidr : LAN_CIDRS) lan.add(cidr);
                    cond.add("ip_cidr", lan);
                } else {
                    boolean negated = value.startsWith("!");
                    String code = negated ? value.substring(1) : value;
                    JsonObject baseCond;
                    if (external != null
                            && external.geoipDatPath != null
                            && external.geoipCodes.contains(code)
                            && GeoAssets.isShoesDatSelector(code)) {
                        baseCond = new JsonObject();
                        baseCond.addProperty("path", external.geoipDatPath);
                        baseCond.addProperty("format", "geoip_dat");
                        baseCond.addProperty("code", code);
                    } else if (code.equals("cn")) {
                        usesGeoipCn[0] = true;
                        baseCond = new JsonObject();
                        baseCond.addProperty("rule_source_group", "geoip-cn");
                    } else {
                        return null;
                    }
                    if (negated) {
                        cond.add("not", baseCond);
                    } else {
                        cond = baseCond;
                    }
                }
            } else if (kind.equals("GEOSITE")) {
                boolean negated = value.startsWith("!");
                String rest = negated ? value.substring(1) : value;
                String[] siteParts = rest.split("@", -1);
                String code = siteParts[0];
                if (!GeoAssets.isShoesDatSelector(code)) return null;
                JsonArray attrs = new JsonArray();
                for (int i = 1; i < siteParts.length; i++) {
                    if (!GeoAssets.isShoesDatAttribute(siteParts[i])) return null;
                    attrs.add(siteParts[i]);
                }
                if (external == null
                        || external.geositeDatPath == null
                        || !external.geositeCodes.contains(code)) {
                    return null;
                }
                JsonObject baseCond = new JsonObject();
                baseCond.addProperty("path", external.geositeDatPath);
                baseCond.addProperty("format", "geosite_dat");
                baseCond.addProperty("code", code);
                if (attrs.size() > 0) baseCond.add("attributes", attrs);
                if (negated) {
                    cond.add("not", baseCond);
                } else {
                    cond = baseCond;
                }
            } else if (kind.equals("RULE-SET")) {
                ResolvedProvider rp = external == null ? null : external.providers.get(value);
                if (rp == null) return null;
                cond.addProperty("path", rp.path);
                cond.addProperty("format", rp.shoesFormat);
                if (rp.behavior != null) cond.addProperty("behavior", rp.behavior);
            } else if (kind.equals("DOMAIN")) {
                cond.add("domain", ProxyNode.array(new JsonPrimitive(value)));
            } else if (kind.equals("DOMAIN-SUFFIX")) {
                cond.add("domain_suffix", ProxyNode.array(new JsonPrimitive(value)));
            } else {
                cond.add("domain_keyword", ProxyNode.array(new JsonPrimitive(value)));
            }
            JsonObject rule = new JsonObject();
            rule.add("conditions", cond);
            if (noResolve) rule.addProperty("no_resolve", true);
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
            if (kind.equals("GEOSITE") || kind.equals("RULE-SET")) {
                return false;
            }
            if (kind.equals("DOMAIN")) return host.equals(value);
            if (kind.equals("DOMAIN-SUFFIX")) return host.equals(value) || host.endsWith("." + value);
            return kind.equals("DOMAIN-KEYWORD") && host.contains(value);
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

    static URI stripFragment(URI uri) {
        if (uri.getRawFragment() == null) return uri;
        String raw = uri.toString();
        int hash = raw.indexOf('#');
        return hash >= 0 ? URI.create(raw.substring(0, hash)) : uri;
    }

    static String suggestName(URI uri) {
        return suggestName(uri, null, false);
    }

    static String suggestName(URI uri, String contentDisposition) {
        return suggestName(uri, contentDisposition, false);
    }

    static String suggestName(URI uri, String contentDisposition, boolean clashYaml) {
        String base = filenameFromDisposition(contentDisposition);
        if (base == null || base.isEmpty()) {
            String rawFrag = uri.getRawFragment();
            if (rawFrag != null && !rawFrag.isEmpty()) {
                try {
                    base = NodeLinks.decode(rawFrag).trim();
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        if (base == null || base.isEmpty()) {
            String path = uri.getPath();
            base = "";
            if (path != null && !path.isEmpty()) {
                int slash = path.lastIndexOf('/');
                base = slash >= 0 ? path.substring(slash + 1) : path;
            }
            if (base.length() > 64) base = "";
        }
        return sanitizeConfigName(base, uri.getHost(), clashYaml);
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

    private static boolean hasSupportedConfigExtension(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".conf") || lower.endsWith(".yaml") || lower.endsWith(".yml");
    }

    static String normalizeCustomName(String customName, boolean clashYaml) {
        String trimmed = customName == null ? "" : customName.trim();
        if (trimmed.isEmpty()) return "";
        if (!hasSupportedConfigExtension(trimmed)) {
            trimmed = trimmed + (clashYaml ? ".yaml" : ".conf");
        }
        return trimmed;
    }

    private static String sanitizeConfigName(String raw, String fallbackHost, boolean clashYaml) {
        String base = raw == null ? "" : raw.trim().replaceAll("[\\\\/:*?\"<>|\\s]+", "_");
        if (base.isEmpty() || base.equals(".") || base.equals("..")) {
            base = fallbackHost.replaceAll("[^a-zA-Z0-9._-]+", "_");
        }
        if (!hasSupportedConfigExtension(base)) {
            base = base + (clashYaml ? ".yaml" : ".conf");
        }
        if (base.equalsIgnoreCase(DEFAULT_NAME)) {
            base = "remote-" + DEFAULT_NAME;
        }
        return base;
    }

    private static final class FetchedPayload {
        final URI finalUri;
        final String disposition;
        final String body;

        FetchedPayload(URI finalUri, String disposition, String body) {
            this.finalUri = finalUri;
            this.disposition = disposition;
            this.body = body;
        }
    }

    private static FetchedPayload download(Context context, URI initial, String userAgent)
            throws IOException {
        URI uri = stripFragment(initial);
        for (int hop = 0; hop <= 5; hop++) {
            HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
            try {
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(20000);
                connection.setRequestProperty("User-Agent", userAgent);
                connection.setRequestProperty("Accept", "*/*");
                DeviceHwid.applyHeaders(context, connection);
                int code = connection.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String to = connection.getHeaderField("Location");
                    if (to == null)
                        throw new IOException(
                                NodeLinks.tr("Config redirect is missing Location", "配置重定向缺少地址"));
                    URI next;
                    try {
                        next = stripFragment(configAddress(uri.resolve(to).toString()));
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
                    return new FetchedPayload(uri, disposition, body);
                }
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException(NodeLinks.tr("Too many config redirects", "配置重定向次数过多"));
    }

    static RemoteConfig fetch(String url) throws IOException {
        return fetch(null, url);
    }

    static RemoteConfig fetch(Context context, String url) throws IOException {
        URI initial = configAddress(url);
        FetchedPayload primary = download(context, initial, SHADOWROCKET_USER_AGENT);
        RouteProfile parsed = null;
        IllegalArgumentException primaryError = null;
        try {
            parsed = parse(primary.body);
        } catch (IllegalArgumentException e) {
            primaryError = e;
        }
        if (parsed == null || !parsed.hasExplicitRules) {
            try {
                FetchedPayload clash = download(context, initial, CLASH_USER_AGENT);
                RouteProfile clashParsed = parse(clash.body);
                if (parsed == null
                        || (clashParsed.hasExplicitRules && clashParsed.ruleCount() > 0)) {
                    URI nameUri =
                            initial.getRawFragment() != null ? initial : clash.finalUri;
                    return new RemoteConfig(
                            initial.toString(),
                            suggestName(nameUri, clash.disposition, clashParsed.isClashYaml()),
                            clash.body,
                            clashParsed);
                }
            } catch (IOException | IllegalArgumentException ignored) {
            }
        }
        if (parsed == null) throw primaryError;
        URI nameUri = initial.getRawFragment() != null ? initial : primary.finalUri;
        return new RemoteConfig(
                initial.toString(),
                suggestName(nameUri, primary.disposition, parsed.isClashYaml()),
                primary.body,
                parsed);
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
        if (p.isEmpty()) return null;
        if (p.equals("PROXY") || p.equals("DIRECT")) return p;
        if (p.equals("REJECT") || p.startsWith("REJECT-")) return "REJECT";
        String mapped = groups.get(p);
        return mapped != null ? mapped : "PROXY";
    }

    private static String stripInlineComment(String line) {
        int idx = line.indexOf(" //");
        if (idx >= 0) return line.substring(0, idx).trim();
        int hash = line.indexOf(" #");
        if (hash >= 0) return line.substring(0, hash).trim();
        return line;
    }

    private static boolean hasFlag(String[] parts, String flag) {
        for (int i = 3; i < parts.length; i++) {
            if (parts[i].trim().equalsIgnoreCase(flag)) return true;
        }
        return false;
    }

    private static void parseRuleEntry(
            RouteProfile p,
            String rawRule,
            Map<String, String> groups,
            String prefix,
            boolean[] hasRule,
            boolean[] finished) {
        if (finished[0]) return;
        String ruleLine = stripInlineComment(rawRule.trim());
        if (ruleLine.isEmpty()) return;
        String[] parts = ruleLine.split(",", -1);
        String type = parts[0].trim().toUpperCase(Locale.ROOT);

        if (SKIPPED_RULE_TYPES.contains(type)) {
            p.skipped++;
            return;
        }

        if (type.equals("FINAL") || type.equals("MATCH")) {
            if (parts.length < 2) {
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
            hasRule[0] = true;
            p.fallback = policy;
            finished[0] = true;
            return;
        }

        boolean noResolve = hasFlag(parts, "no-resolve");
        if (type.equals("RULE-SET")) {
            if (parts.length >= 3) {
                String providerKey = parts[1].trim().toLowerCase(Locale.ROOT);
                if (p.ruleProviders.containsKey(providerKey)) {
                    String policy = normalizePolicy(parts[2], groups);
                    if (policy == null) {
                        throw new IllegalArgumentException(
                                prefix
                                        + NodeLinks.tr(
                                                "Unsupported policy " + parts[2].trim(),
                                                "不支持的策略 " + parts[2].trim()));
                    }
                    hasRule[0] = true;
                    p.rules.add(new Rule("RULE-SET", providerKey, policy, noResolve));
                    return;
                }
            }
            p.skipped++;
            return;
        }

        boolean cidr = type.equals("IP-CIDR") || type.equals("IP-CIDR6");
        boolean geoip = type.equals("GEOIP");
        boolean geosite = type.equals("GEOSITE");
        boolean domain =
                type.equals("DOMAIN")
                        || type.equals("DOMAIN-SUFFIX")
                        || type.equals("DOMAIN-KEYWORD");
        if (!cidr && !geoip && !geosite && !domain) {
            throw new IllegalArgumentException(
                    prefix + NodeLinks.tr("Unsupported rule type " + type, "不支持的规则类型 " + type));
        }
        if (geosite && p.geositeUrl == null) {
            p.skipped++;
            return;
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
            if (hasFlag(parts, "src")) {
                p.skipped++;
                return;
            }
        } else if (geoip) {
            if (!value.matches("(?=.*[a-z0-9])[a-z0-9_!.@:+-]+")) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Invalid GEOIP region code", "GEOIP 区域代码有误"));
            }
            if (hasFlag(parts, "src")
                    || (!value.equals("lan")
                            && !value.equals("private")
                            && !value.equals("cn")
                            && !value.equals("!cn")
                            && p.geoipUrl == null)) {
                p.skipped++;
                return;
            }
            p.hasGeoIp = true;
        } else if (geosite) {
            if (value.isEmpty() || value.matches(".*\\s.*")) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Invalid GEOSITE category", "GEOSITE 分类有误"));
            }
        } else if (type.equals("DOMAIN-KEYWORD")) {
            if (value.isEmpty()) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Invalid domain format", "域名格式有误"));
            }
        } else {
            if (type.equals("DOMAIN") && value.startsWith("*.")) {
                type = "DOMAIN-SUFFIX";
                value = value.substring(2);
            } else if (type.equals("DOMAIN-SUFFIX") && value.startsWith("*.")) {
                value = value.substring(2);
            } else if (type.equals("DOMAIN-SUFFIX") && value.startsWith(".")) {
                value = value.substring(1);
            }
            if (value.isEmpty() || value.matches(".*\\s.*")) {
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Invalid domain format", "域名格式有误"));
            }
        }

        hasRule[0] = true;
        p.rules.add(new Rule(type, value, policy, noResolve));
    }

    private static Map<String, String> collectClashGroups(Object rawGroups) {
        Map<String, String> firstMembers = new LinkedHashMap<>();
        if (rawGroups instanceof List) {
            for (Object item : (List<?>) rawGroups) {
                if (!(item instanceof Map)) continue;
                Map<?, ?> g = (Map<?, ?>) item;
                Object nameObj = g.get("name");
                if (nameObj == null) continue;
                String groupName = nameObj.toString().trim().toUpperCase(Locale.ROOT);
                if (groupName.isEmpty()) continue;
                String firstMember = "PROXY";
                Object members = g.get("proxies");
                if (members instanceof List && !((List<?>) members).isEmpty()) {
                    Object first = ((List<?>) members).get(0);
                    if (first != null) {
                        String t = first.toString().trim().toUpperCase(Locale.ROOT);
                        if (!t.isEmpty()) firstMember = t;
                    }
                }
                firstMembers.put(groupName, firstMember);
            }
        }
        Map<String, String> resolved = new LinkedHashMap<>();
        for (String groupName : firstMembers.keySet()) {
            resolved.put(
                    groupName, resolveClashGroupTarget(groupName, firstMembers, new HashSet<>()));
        }
        return resolved;
    }

    private static String resolveClashGroupTarget(
            String name, Map<String, String> firstMembers, Set<String> visiting) {
        if (name.equals("DIRECT")) return "DIRECT";
        if (name.equals("REJECT") || name.startsWith("REJECT-")) return "REJECT";
        if (name.equals("PROXY")) return "PROXY";
        if (!visiting.add(name)) return "PROXY";
        String target = firstMembers.get(name);
        if (target == null) return "PROXY";
        return resolveClashGroupTarget(target, firstMembers, visiting);
    }

    private static String extractHttpDatUrl(Object raw) {
        if (raw == null) return null;
        String text = raw.toString().trim();
        if (text.isEmpty()) return null;
        try {
            URI uri = configAddress(text);
            String path = uri.getPath();
            if (path != null) {
                String lower = path.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".mmdb") || lower.endsWith(".metadb")) return null;
            }
            return uri.toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static void collectGeoxUrls(RouteProfile p, Object rawGeox) {
        if (!(rawGeox instanceof Map)) return;
        Map<?, ?> geox = (Map<?, ?>) rawGeox;
        p.geoipUrl = extractHttpDatUrl(geox.get("geoip"));
        p.geositeUrl = extractHttpDatUrl(geox.get("geosite"));
    }

    private static void collectRuleProviders(RouteProfile p, Object rawProviders) {
        if (!(rawProviders instanceof Map)) return;
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawProviders).entrySet()) {
            if (entry.getKey() == null || !(entry.getValue() instanceof Map)) continue;
            String name = entry.getKey().toString().trim();
            if (name.isEmpty()) continue;
            Map<?, ?> spec = (Map<?, ?>) entry.getValue();
            Object typeObj = spec.get("type");
            if (typeObj != null && !typeObj.toString().trim().equalsIgnoreCase("http")) continue;
            Object urlObj = spec.get("url");
            if (urlObj == null) continue;
            URI uri;
            try {
                uri = configAddress(urlObj.toString());
            } catch (IllegalArgumentException e) {
                continue;
            }
            String behavior =
                    spec.get("behavior") == null
                            ? "classical"
                            : spec.get("behavior").toString().trim().toLowerCase(Locale.ROOT);
            if (!behavior.equals("domain")
                    && !behavior.equals("ipcidr")
                    && !behavior.equals("classical")) {
                continue;
            }
            String format =
                    spec.get("format") == null
                            ? ""
                            : spec.get("format").toString().trim().toLowerCase(Locale.ROOT);
            if (format.isEmpty()) {
                String hint =
                        spec.get("path") != null ? spec.get("path").toString() : uri.getPath();
                String lower = hint == null ? "" : hint.trim().toLowerCase(Locale.ROOT);
                if (lower.endsWith(".mrs")) format = "mrs";
                else if (lower.endsWith(".txt") || lower.endsWith(".list")) format = "text";
                else format = "yaml";
            }
            String shoesFormat;
            String ext;
            if (format.equals("mrs")) {
                if (behavior.equals("classical")) continue;
                shoesFormat = "mrs";
                ext = ".mrs";
            } else if (format.equals("text")) {
                shoesFormat = "mihomo_text";
                ext = ".txt";
            } else if (format.equals("yaml")) {
                shoesFormat = "mihomo_yaml";
                ext = ".yaml";
            } else {
                continue;
            }
            p.ruleProviders.put(
                    name.toLowerCase(Locale.ROOT),
                    new RuleProvider(name, uri.toString(), behavior, shoesFormat, ext));
        }
    }

    private static RouteProfile tryParseClashYaml(String cleaned) {
        if (!CLASH_TOP_LEVEL.matcher(cleaned).find()) return null;
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(true);
        options.setMaxAliasesForCollections(512);
        options.setCodePointLimit(MAX_BYTES);
        Object rootObj;
        try {
            rootObj = new Yaml(new SafeConstructor(options)).load(cleaned);
        } catch (RuntimeException e) {
            return null;
        }
        if (!(rootObj instanceof Map)) return null;
        Map<?, ?> root = (Map<?, ?>) rootObj;
        Object rulesObj = root.get("rules");
        Object proxiesObj = root.get("proxies");
        if (!(rulesObj instanceof List) && !(proxiesObj instanceof List)) return null;

        RouteProfile p = new RouteProfile();
        p.clashYaml = true;
        collectGeoxUrls(p, root.get("geox-url"));
        collectRuleProviders(p, root.get("rule-providers"));
        Map<String, String> groups = collectClashGroups(root.get("proxy-groups"));
        if (rulesObj instanceof List) {
            boolean[] hasRule = {false};
            boolean[] finished = {false};
            int idx = 0;
            for (Object entry : (List<?>) rulesObj) {
                idx++;
                if (entry == null) continue;
                String s = entry.toString().trim();
                if (s.isEmpty() || s.startsWith("#")) continue;
                String prefix = NodeLinks.tr("Rule " + idx + ": ", "第 " + idx + " 条规则：");
                parseRuleEntry(p, s, groups, prefix, hasRule, finished);
            }
            if (hasRule[0] || p.skipped > 0) {
                p.hasExplicitRules = true;
                return p;
            }
        }
        if (proxiesObj instanceof List && !((List<?>) proxiesObj).isEmpty()) {
            SubscriptionFeed feed = SubscriptionFeed.parseConfigProxies(cleaned);
            if (feed != null && !feed.links.isEmpty()) {
                return p;
            }
        }
        return null;
    }

    static RouteProfile parse(String text) {
        if (text == null)
            throw new IllegalArgumentException(NodeLinks.tr("Config content is empty", "配置内容为空"));
        String cleaned = text.startsWith("\uFEFF") ? text.substring(1) : text;
        if (cleaned.trim().isEmpty())
            throw new IllegalArgumentException(NodeLinks.tr("Config content is empty", "配置内容为空"));

        RouteProfile clash = tryParseClashYaml(cleaned);
        if (clash != null) return clash;

        String[] lines = cleaned.split("\\r?\\n", -1);
        Map<String, String> groups = collectProxyGroups(lines);

        RouteProfile p = new RouteProfile();
        String section = "";
        boolean sawSection = false;
        boolean sawRuleSection = false;
        boolean[] hasRule = {false};
        boolean[] finished = {false};
        int line = 0;

        for (String raw : lines) {
            line++;
            String s = raw.trim();
            if (s.isEmpty() || s.startsWith("#") || s.startsWith(";") || s.startsWith("//")) {
                continue;
            }
            String prefix = NodeLinks.tr("Line " + line + ": ", "第 " + line + " 行：");
            if (s.startsWith("[") && s.endsWith("]") && s.length() > 2) {
                sawSection = true;
                section = s.toLowerCase(Locale.ROOT);
                if (section.equals("[rule]")) sawRuleSection = true;
                continue;
            }
            if (section.isEmpty()) {
                SubscriptionFeed sub = SubscriptionFeed.parseConfigProxies(cleaned);
                if (sub != null && !sub.links.isEmpty()) {
                    return p;
                }
                throw new IllegalArgumentException(
                        prefix + NodeLinks.tr("Missing [Rule] section", "配置缺少 [Rule] 分区"));
            }
            if (!section.equals("[rule]")) {
                continue;
            }
            parseRuleEntry(p, s, groups, prefix, hasRule, finished);
        }

        if (sawRuleSection && (hasRule[0] || p.skipped > 0)) {
            p.hasExplicitRules = true;
            return p;
        }
        if (sawSection) {
            SubscriptionFeed sub = SubscriptionFeed.parseConfigProxies(cleaned);
            if (sub != null && !sub.links.isEmpty()) {
                return p;
            }
        }
        throw new IllegalArgumentException(
                NodeLinks.tr("Config must contain at least one [Rule] entry", "配置需要至少一条 [Rule] 规则"));
    }

    private static boolean numeric(String input) {
        return input.matches("([0-9]{1,3}\\.){3}[0-9]{1,3}")
                || (input.contains(":") && input.matches("[a-fA-F0-9:.]+"));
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

    boolean hasNonDirectCidrOverlap(String cidr) {
        for (Rule rule : rules) {
            if (rule.kind.startsWith("IP-CIDR")
                    && !"DIRECT".equals(rule.policy)
                    && TunnelService.cidrOverlaps(cidr, rule.value)) {
                return true;
            }
        }
        return false;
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
        return apply(base, mode, mtu, dnsServer, ExternalRules.cnOnly(geoipCnPath), deviceFd);
    }

    String apply(
            String base,
            String mode,
            int mtu,
            String dnsServer,
            ExternalRules external,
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
            boolean hasCustomLinks = external != null && !external.routeLinks.isEmpty();
            tun.addProperty("sniff", !rules.isEmpty() || hasCustomLinks);
            if (hasCustomLinks) {
                for (RouteLinkRule linkRule : external.routeLinks) {
                    outRules.add(linkRule.toShoesRule());
                }
            }
            for (Rule r : rules) {
                JsonObject compiled = r.shoes(usesGeoipCn, external);
                if (compiled != null) outRules.add(compiled);
            }
            outRules.add(fallbackRule(fallback));
        }
        tun.add("rules", outRules);

        if (usesGeoipCn[0]) {
            String rawCnPath = external == null ? null : external.geoipCnPath;
            String cnPath =
                    (rawCnPath == null || rawCnPath.isEmpty()) ? "geoip-cn.srs" : rawCnPath;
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
