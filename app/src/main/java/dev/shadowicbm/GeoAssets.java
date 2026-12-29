package dev.shadowicbm;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Protobuf .dat scanner, cache synchronizer, and resolver for custom Clash geo/provider assets. */
final class GeoAssets {
    private static final int MAX_DAT_BYTES = 64 * 1024 * 1024;
    private static final int MAX_SYNC_DAT_BYTES = 32 * 1024 * 1024;
    private static final int MAX_PROVIDER_BYTES = 8 * 1024 * 1024;
    private static final int MAX_DOMAIN_VALUE_BYTES = 64 * 1024;
    private static final int MAX_PROVIDERS = 64;

    private static final class CachedScan {
        final long lastModified;
        final long length;
        final Set<String> categories;

        CachedScan(long lastModified, long length, Set<String> categories) {
            this.lastModified = lastModified;
            this.length = length;
            this.categories = categories;
        }
    }

    private static final ConcurrentHashMap<String, CachedScan> SCAN_CACHE =
            new ConcurrentHashMap<>();

    private GeoAssets() {}

    static boolean isShoesDatSelector(String code) {
        if (code == null || code.isEmpty() || code.length() > 128 || code.charAt(0) == '!') {
            return false;
        }
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            boolean ok =
                    (c >= 'a' && c <= 'z')
                            || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9')
                            || c == '-'
                            || c == '_'
                            || c == '!';
            if (!ok) return false;
        }
        return true;
    }

    static boolean isShoesDatAttribute(String attr) {
        if (attr == null || attr.isEmpty() || attr.length() > 128) {
            return false;
        }
        for (int i = 0; i < attr.length(); i++) {
            char c = attr.charAt(i);
            boolean ok =
                    (c >= 'a' && c <= 'z')
                            || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9')
                            || c == '-'
                            || c == '_';
            if (!ok) return false;
        }
        return true;
    }

    static Set<String> scanDatCategories(File file, boolean isGeoIp) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("DAT file does not exist");
        }
        long length = file.length();
        long lastModified = file.lastModified();
        if (length <= 0 || length > MAX_DAT_BYTES) {
            throw new IOException("Invalid DAT file size");
        }
        String cacheKey = (isGeoIp ? "ip:" : "site:") + file.getAbsolutePath();
        CachedScan cached = SCAN_CACHE.get(cacheKey);
        if (cached != null && cached.lastModified == lastModified && cached.length == length) {
            return cached.categories;
        }
        byte[] data = new byte[(int) length];
        try (FileInputStream in = new FileInputStream(file)) {
            int offset = 0;
            while (offset < data.length) {
                int read = in.read(data, offset, data.length - offset);
                if (read < 0) break;
                offset += read;
            }
            if (offset != data.length) {
                throw new IOException("Truncated DAT file");
            }
        }
        Set<String> result = scanDatCategories(data, isGeoIp);
        SCAN_CACHE.put(cacheKey, new CachedScan(lastModified, length, result));
        return result;
    }

    static Set<String> scanDatCategories(byte[] data, boolean isGeoIp) throws IOException {
        if (data == null || data.length == 0 || data.length > MAX_DAT_BYTES) {
            throw new IOException("Invalid DAT format");
        }
        Set<String> accepted = new HashSet<>();
        Set<String> seen = new HashSet<>();
        int pos = 0;
        while (pos < data.length) {
            long key = readVarint(data, pos, data.length);
            pos = nextVarintPos(data, pos, data.length);
            int tag = (int) (key >>> 3);
            int wire = (int) (key & 0x7);
            if (tag != 1 || wire != 2) {
                throw new IOException("Invalid DAT format");
            }
            int len = readLength(data, pos, data.length);
            pos = nextVarintPos(data, pos, data.length);
            if (len < 0 || pos + len > data.length) {
                throw new IOException("Invalid DAT format");
            }
            String category = parseCategory(data, pos, pos + len, isGeoIp);
            if (category != null) {
                String lower = category.toLowerCase(Locale.ROOT);
                if (!seen.add(lower)) {
                    accepted.remove(lower);
                } else if (isShoesDatSelector(lower)) {
                    accepted.add(lower);
                }
            }
            pos += len;
        }
        return Collections.unmodifiableSet(accepted);
    }

    private static String parseCategory(byte[] data, int start, int end, boolean isGeoIp) {
        String code = null;
        boolean invertSeen = false;
        boolean validEntries = true;
        int pos = start;
        while (pos < end) {
            long key;
            try {
                key = readVarint(data, pos, end);
                pos = nextVarintPos(data, pos, end);
            } catch (IOException e) {
                return null;
            }
            int tag = (int) (key >>> 3);
            int wire = (int) (key & 0x7);
            if (tag == 1 && wire == 2) {
                if (code != null) return null;
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return null;
                }
                if (len < 0 || pos + len > end) return null;
                code = new String(data, pos, len, StandardCharsets.UTF_8);
                pos += len;
            } else if (tag == 2 && wire == 2) {
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return null;
                }
                if (len < 0 || pos + len > end) return null;
                if (validEntries) {
                    boolean entryOk =
                            isGeoIp
                                    ? validateCidr(data, pos, pos + len)
                                    : validateDomain(data, pos, pos + len);
                    if (!entryOk) validEntries = false;
                }
                pos += len;
            } else if (tag == 3 && wire == 0 && isGeoIp) {
                if (invertSeen) return null;
                invertSeen = true;
                long val;
                try {
                    val = readVarint(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return null;
                }
                if (val != 0 && val != 1) return null;
            } else {
                return null;
            }
        }
        if (code == null || !validEntries) return null;
        return code;
    }

    private static boolean validateCidr(byte[] data, int start, int end) {
        int ipLen = -1;
        long prefix = 0;
        boolean prefixSeen = false;
        int pos = start;
        while (pos < end) {
            long key;
            try {
                key = readVarint(data, pos, end);
                pos = nextVarintPos(data, pos, end);
            } catch (IOException e) {
                return false;
            }
            int tag = (int) (key >>> 3);
            int wire = (int) (key & 0x7);
            if (tag == 1 && wire == 2) {
                if (ipLen >= 0) return false;
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if ((len != 4 && len != 16) || pos + len > end) return false;
                ipLen = len;
                pos += len;
            } else if (tag == 2 && wire == 0) {
                if (prefixSeen) return false;
                prefixSeen = true;
                try {
                    prefix = readVarint(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return (ipLen == 4 || ipLen == 16) && prefix >= 0 && prefix <= (long) ipLen * 8L;
    }

    private static boolean validateDomain(byte[] data, int start, int end) {
        boolean kindSeen = false;
        boolean valueSeen = false;
        int pos = start;
        while (pos < end) {
            long key;
            try {
                key = readVarint(data, pos, end);
                pos = nextVarintPos(data, pos, end);
            } catch (IOException e) {
                return false;
            }
            int tag = (int) (key >>> 3);
            int wire = (int) (key & 0x7);
            if (tag == 1 && wire == 0) {
                if (kindSeen) return false;
                kindSeen = true;
                long kind;
                try {
                    kind = readVarint(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if (kind < 0 || kind > 3) return false;
            } else if (tag == 2 && wire == 2) {
                if (valueSeen) return false;
                valueSeen = true;
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if (len <= 0 || len > MAX_DOMAIN_VALUE_BYTES || pos + len > end) return false;
                for (int i = 0; i < len; i++) {
                    if ((data[pos + i] & 0x80) != 0) return false;
                }
                pos += len;
            } else if (tag == 3 && wire == 2) {
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if (len < 0 || pos + len > end) return false;
                if (!validateAttribute(data, pos, pos + len)) return false;
                pos += len;
            } else {
                return false;
            }
        }
        return valueSeen;
    }

    private static boolean validateAttribute(byte[] data, int start, int end) {
        boolean keySeen = false;
        boolean oneofSeen = false;
        int pos = start;
        while (pos < end) {
            long key;
            try {
                key = readVarint(data, pos, end);
                pos = nextVarintPos(data, pos, end);
            } catch (IOException e) {
                return false;
            }
            int tag = (int) (key >>> 3);
            int wire = (int) (key & 0x7);
            if (tag == 1 && wire == 2) {
                if (keySeen) return false;
                keySeen = true;
                int len;
                try {
                    len = readLength(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if (len <= 0 || len > 128 || pos + len > end) return false;
                for (int i = 0; i < len; i++) {
                    if ((data[pos + i] & 0x80) != 0) return false;
                }
                pos += len;
            } else if (tag == 2 && wire == 0) {
                if (oneofSeen) return false;
                oneofSeen = true;
                long val;
                try {
                    val = readVarint(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
                if (val != 0 && val != 1) return false;
            } else if (tag == 3 && wire == 0) {
                if (oneofSeen) return false;
                oneofSeen = true;
                try {
                    readVarint(data, pos, end);
                    pos = nextVarintPos(data, pos, end);
                } catch (IOException e) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return true;
    }

    private static long readVarint(byte[] data, int pos, int end) throws IOException {
        long result = 0;
        int shift = 0;
        while (pos < end) {
            int b = data[pos++] & 0xff;
            result |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
            if (shift >= 64) throw new IOException("Varint overflow");
        }
        throw new IOException("Truncated varint");
    }

    private static int nextVarintPos(byte[] data, int pos, int end) throws IOException {
        int count = 0;
        while (pos < end) {
            int b = data[pos++] & 0xff;
            count++;
            if ((b & 0x80) == 0) return pos;
            if (count >= 10) throw new IOException("Varint overflow");
        }
        throw new IOException("Truncated varint");
    }

    private static int readLength(byte[] data, int pos, int end) throws IOException {
        long len = readVarint(data, pos, end);
        if (len < 0 || len > Integer.MAX_VALUE) {
            throw new IOException("Length overflow");
        }
        return (int) len;
    }

    private static File cacheDir(Context context) {
        return new File(context.getFilesDir(), "geo-cache");
    }

    private static File cacheFile(File dir, String prefix, String url, String ext) {
        String hex = sha256Hex16(url);
        return new File(dir, prefix + "-" + hex + ext);
    }

    private static String sha256Hex16(String input) {
        try {
            byte[] digest =
                    MessageDigest.getInstance("SHA-256")
                            .digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                int v = digest[i] & 0xff;
                if (v < 16) sb.append('0');
                sb.append(Integer.toHexString(v));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void downloadToFile(Context context, String url, File target, int maxBytes)
            throws IOException {
        URI uri = RouteProfile.stripFragment(RouteProfile.configAddress(url));
        for (int hop = 0; hop <= 5; hop++) {
            HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
            try {
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(8000);
                connection.setReadTimeout(20000);
                connection.setRequestProperty("User-Agent", RouteProfile.CLASH_USER_AGENT);
                connection.setRequestProperty("Accept", "*/*");
                DeviceHwid.applyHeaders(context, connection);
                int code = connection.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String to = connection.getHeaderField("Location");
                    if (to == null) throw new IOException("Redirect missing Location");
                    URI next = RouteProfile.stripFragment(RouteProfile.configAddress(uri.resolve(to).toString()));
                    if ("https".equalsIgnoreCase(uri.getScheme())
                            && !"https".equalsIgnoreCase(next.getScheme())) {
                        throw new IOException("Redirect downgraded HTTPS to HTTP");
                    }
                    uri = next;
                    continue;
                }
                if (code < 200 || code >= 300) {
                    throw new IOException("HTTP " + code);
                }
                try (InputStream in = connection.getInputStream();
                        FileOutputStream out = new FileOutputStream(target)) {
                    byte[] buf = new byte[16384];
                    int total = 0;
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        if (total > maxBytes) {
                            throw new IOException("Asset exceeds size limit");
                        }
                        out.write(buf, 0, n);
                    }
                    out.getFD().sync();
                }
                if (target.length() <= 0) {
                    throw new IOException("Empty asset");
                }
                return;
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException("Too many redirects");
    }

    private static boolean looksLikeHtml(File file) {
        byte[] head = new byte[256];
        int n;
        try (FileInputStream in = new FileInputStream(file)) {
            n = in.read(head);
        } catch (IOException e) {
            return true;
        }
        if (n <= 0) return true;
        String text = new String(head, 0, n, StandardCharsets.UTF_8).trim().toLowerCase(Locale.ROOT);
        return text.startsWith("<!doctype") || text.startsWith("<html");
    }

    static void sync(Context context, RouteProfile profile, boolean forceRefresh) {
        if (context == null || profile == null || !profile.hasExternalAssets()) return;
        File dir = cacheDir(context);
        if (!dir.exists() && !dir.mkdirs()) return;

        if (profile.geoipUrl() != null) {
            syncDat(context, dir, "geoip", profile.geoipUrl(), true, forceRefresh);
        }
        if (profile.geositeUrl() != null) {
            syncDat(context, dir, "geosite", profile.geositeUrl(), false, forceRefresh);
        }

        int count = 0;
        for (RouteProfile.RuleProvider rp : profile.ruleProviders().values()) {
            if (++count > MAX_PROVIDERS) break;
            File target = cacheFile(dir, "provider", rp.url, rp.ext);
            if (!forceRefresh && target.exists() && target.length() > 0) continue;
            File tmp = new File(dir, target.getName() + ".tmp");
            try {
                downloadToFile(context, rp.url, tmp, MAX_PROVIDER_BYTES);
                if (!"mrs".equals(rp.shoesFormat) && !"srs".equals(rp.shoesFormat) && looksLikeHtml(tmp)) {
                    tmp.delete();
                    continue;
                }
                if (!tmp.renameTo(target)) {
                    tmp.delete();
                }
            } catch (IOException | RuntimeException ignored) {
                tmp.delete();
            }
        }
    }

    static String routeLinkExt(String shoesFormat) {
        if ("srs".equals(shoesFormat)) return ".srs";
        if ("singbox_json".equals(shoesFormat)) return ".json";
        if ("mrs".equals(shoesFormat)) return ".mrs";
        if ("mihomo_yaml".equals(shoesFormat)) return ".yaml";
        return ".txt";
    }

    static void syncRouteLink(Context context, NodeStore.RouteLink link) throws IOException {
        if (context == null || link == null) throw new IOException("Invalid route link");
        File dir = cacheDir(context);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Unable to create cache directory");
        }
        String ext = routeLinkExt(link.format);
        File target = cacheFile(dir, "rlink", link.url, ext);
        File tmp = new File(dir, target.getName() + ".tmp");
        try {
            downloadToFile(context, link.url, tmp, MAX_PROVIDER_BYTES);
            boolean binary = "mrs".equals(link.format) || "srs".equals(link.format);
            if (!binary && looksLikeHtml(tmp)) {
                tmp.delete();
                throw new IOException(
                        NodeLinks.tr(
                                "URL returned an HTML page instead of a rule set",
                                "链接返回了 HTML 页面，而非有效规则集"));
            }
            if (!tmp.renameTo(target)) {
                tmp.delete();
                throw new IOException("Unable to save rule set cache");
            }
        } catch (IOException e) {
            tmp.delete();
            throw e;
        } catch (RuntimeException e) {
            tmp.delete();
            throw new IOException(e.getMessage(), e);
        }
    }

    static void syncRouteLinks(
            Context context, List<NodeStore.RouteLink> links, boolean forceRefresh) {
        if (context == null || links == null || links.isEmpty()) return;
        File dir = cacheDir(context);
        if (!dir.exists() && !dir.mkdirs()) return;
        int count = 0;
        for (NodeStore.RouteLink link : links) {
            if (!link.enabled) continue;
            if (++count > MAX_PROVIDERS) break;
            File target = cacheFile(dir, "rlink", link.url, routeLinkExt(link.format));
            if (!forceRefresh && target.exists() && target.length() > 0) continue;
            try {
                syncRouteLink(context, link);
            } catch (IOException ignored) {
            }
        }
    }

    private static void syncDat(
            Context context,
            File dir,
            String prefix,
            String url,
            boolean isGeoIp,
            boolean forceRefresh) {
        File target = cacheFile(dir, prefix, url, ".dat");
        if (!forceRefresh && target.exists() && target.length() > 0) return;
        File tmp = new File(dir, target.getName() + ".tmp");
        try {
            downloadToFile(context, url, tmp, MAX_SYNC_DAT_BYTES);
            Set<String> categories = scanDatCategories(tmp, isGeoIp);
            if (categories.isEmpty()) {
                tmp.delete();
                return;
            }
            if (!tmp.renameTo(target)) {
                tmp.delete();
            }
        } catch (IOException | RuntimeException ignored) {
            tmp.delete();
        }
    }

    static RouteProfile.ExternalRules resolve(
            Context context, RouteProfile profile, String geoipCnPath) {
        return resolve(context, profile, geoipCnPath, Collections.emptyList());
    }

    static RouteProfile.ExternalRules resolve(
            Context context,
            RouteProfile profile,
            String geoipCnPath,
            List<NodeStore.RouteLink> customLinks) {
        if (context == null || profile == null) {
            return RouteProfile.ExternalRules.cnOnly(geoipCnPath);
        }
        File dir = cacheDir(context);
        String geoipDatPath = null;
        Set<String> geoipCodes = Collections.emptySet();
        if (profile.geoipUrl() != null) {
            File f = cacheFile(dir, "geoip", profile.geoipUrl(), ".dat");
            if (f.isFile() && f.length() > 0) {
                try {
                    Set<String> scanned = scanDatCategories(f, true);
                    if (!scanned.isEmpty()) {
                        geoipDatPath = f.getAbsolutePath();
                        geoipCodes = scanned;
                    }
                } catch (IOException ignored) {
                }
            }
        }

        String geositeDatPath = null;
        Set<String> geositeCodes = Collections.emptySet();
        if (profile.geositeUrl() != null) {
            File f = cacheFile(dir, "geosite", profile.geositeUrl(), ".dat");
            if (f.isFile() && f.length() > 0) {
                try {
                    Set<String> scanned = scanDatCategories(f, false);
                    if (!scanned.isEmpty()) {
                        geositeDatPath = f.getAbsolutePath();
                        geositeCodes = scanned;
                    }
                } catch (IOException ignored) {
                }
            }
        }

        Map<String, RouteProfile.ResolvedProvider> providers = new LinkedHashMap<>();
        int count = 0;
        for (Map.Entry<String, RouteProfile.RuleProvider> entry :
                profile.ruleProviders().entrySet()) {
            if (++count > MAX_PROVIDERS) break;
            RouteProfile.RuleProvider rp = entry.getValue();
            File f = cacheFile(dir, "provider", rp.url, rp.ext);
            if (f.isFile() && f.length() > 0) {
                providers.put(
                        entry.getKey(),
                        new RouteProfile.ResolvedProvider(
                                f.getAbsolutePath(), rp.shoesFormat, rp.behavior));
            }
        }

        List<RouteProfile.RouteLinkRule> resolvedLinks = new ArrayList<>();
        if (customLinks != null) {
            int linkCount = 0;
            for (NodeStore.RouteLink link : customLinks) {
                if (!link.enabled) continue;
                if (++linkCount > MAX_PROVIDERS) break;
                File f = cacheFile(dir, "rlink", link.url, routeLinkExt(link.format));
                if (f.isFile() && f.length() > 0) {
                    resolvedLinks.add(
                            new RouteProfile.RouteLinkRule(
                                    f.getAbsolutePath(),
                                    link.format,
                                    link.behavior,
                                    link.policy));
                }
            }
        }

        return new RouteProfile.ExternalRules(
                geoipCnPath,
                geoipDatPath,
                geoipCodes,
                geositeDatPath,
                geositeCodes,
                providers,
                resolvedLinks);
    }
}
