package dev.shadowicbm;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

final class ProxyNode {
    final String name, address, transport, key, protocol;
    final int port;
    private final JsonObject outbound;
    private final String link;

    ProxyNode(
            String protocol,
            String name,
            String address,
            int port,
            String transport,
            JsonObject outbound,
            String link) {
        this.protocol = protocol;
        this.name = name;
        this.address = address;
        this.port = port;
        this.transport = transport;
        this.outbound = outbound;
        this.link = link;
        try {
            byte[] digest =
                    MessageDigest.getInstance("SHA-256")
                            .digest(outbound.toString().getBytes(StandardCharsets.UTF_8));
            key = Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    static ProxyNode parse(String link) {
        String text = NodeLinks.unwrapScanLink(link).trim();
        if (text.length() > 16384)
            throw new IllegalArgumentException(
                    NodeLinks.tr("Share link exceeds 16 KiB", "单条分享链接超过 16 KiB"));
        if (text.regionMatches(true, 0, "vmess://", 0, 8)) return VmessNode.parse(text);
        return NodeLinks.parse(text);
    }

    String shareAs(String name) {
        if (protocol.equals("VMess")) return VmessNode.rename(link, name);
        if (protocol.equals("ShadowsocksR")) {
            Map<String, String> f = toFields();
            f.put("name", name);
            return NodeLinks.fromFields("ShadowsocksR", f);
        }
        return link.split("#", 2)[0] + "#" + NodeLinks.encode(name);
    }

    String description() {
        if (protocol.equals("WireGuard")) return "WG / UDP";
        JsonObject proto = outbound.getAsJsonObject("protocol");
        if (protocol.equals("Hysteria2")) {
            boolean insecure =
                    outbound.has("quic_settings")
                            && outbound.getAsJsonObject("quic_settings").has("verify")
                            && !outbound.getAsJsonObject("quic_settings").get("verify").getAsBoolean();
            String base = proto.has("obfs") ? "HY2 / OBFS / TLS" : "HY2 / QUIC / TLS";
            if (proto.has("hopping")) base = base + " / HOP";
            return insecure ? base + " / SCV" : base;
        }
        if (protocol.equals("TUIC")) {
            boolean insecure =
                    outbound.has("quic_settings")
                            && outbound.getAsJsonObject("quic_settings").has("verify")
                            && !outbound.getAsJsonObject("quic_settings").get("verify").getAsBoolean();
            return insecure ? "TUIC / QUIC / TLS / SCV" : "TUIC / QUIC / TLS";
        }
        if (protocol.equals("Juicity")) {
            JsonObject quic =
                    outbound.has("quic_settings")
                            ? outbound.getAsJsonObject("quic_settings")
                            : null;
            boolean insecure =
                    quic != null && quic.has("verify") && !quic.get("verify").getAsBoolean();
            boolean pinned = quic != null && quic.has("server_fingerprints");
            String base = pinned ? "JUICITY / QUIC / PIN" : "JUICITY / QUIC / TLS";
            return insecure ? base + " / SCV" : base;
        }
        if (protocol.equals("HTTP3")) {
            JsonObject quic =
                    outbound.has("quic_settings")
                            ? outbound.getAsJsonObject("quic_settings")
                            : null;
            boolean insecure =
                    quic != null && quic.has("verify") && !quic.get("verify").getAsBoolean();
            boolean pad = proto.has("padding") && proto.get("padding").getAsBoolean();
            String base = pad ? "HTTP3 / QUIC / PAD" : "HTTP3 / QUIC / TLS";
            return insecure ? base + " / SCV" : base;
        }
        if (protocol.equals("MASQUE")) {
            JsonObject quic =
                    outbound.has("quic_settings")
                            ? outbound.getAsJsonObject("quic_settings")
                            : null;
            boolean insecure =
                    quic != null && quic.has("verify") && !quic.get("verify").getAsBoolean();
            boolean mtls = quic != null && quic.has("key");
            String base = mtls ? "MASQUE / H3 / mTLS" : "MASQUE / H3 / IP";
            return insecure ? base + " / SCV" : base;
        }
        if (protocol.equals("Hysteria")) {
            boolean insecure =
                    outbound.has("quic_settings")
                            && outbound.getAsJsonObject("quic_settings").has("verify")
                            && !outbound.getAsJsonObject("quic_settings").get("verify").getAsBoolean();
            return insecure ? "HY1 / QUIC / TLS / SCV" : "HY1 / QUIC / TLS";
        }
        if (protocol.equals("ShadowsocksR")) {
            String obfs = proto.has("obfs") ? proto.get("obfs").getAsString() : "plain";
            return obfs.equals("plain")
                    ? "SSR / TCP"
                    : "SSR / " + obfs.toUpperCase(Locale.ROOT);
        }
        if (protocol.equals("Snell")) return "SNELL / TCP";
        if (protocol.equals("SSH")) return "SSH / TCP";
        if (protocol.equals("TrustTunnel")) {
            boolean isH3 =
                    outbound.has("transport")
                            && "quic".equals(outbound.get("transport").getAsString());
            if (isH3) {
                JsonObject quic =
                        outbound.has("quic_settings")
                                ? outbound.getAsJsonObject("quic_settings")
                                : null;
                boolean insecure =
                        quic != null
                                && quic.has("verify")
                                && !quic.get("verify").getAsBoolean();
                return insecure ? "TRUSTTUNNEL / H3 / SCV" : "TRUSTTUNNEL / H3";
            }
            boolean insecure = proto.has("verify") && !proto.get("verify").getAsBoolean();
            return insecure ? "TRUSTTUNNEL / H2 / SCV" : "TRUSTTUNNEL / H2";
        }
        if (protocol.equals("Sudoku")) {
            boolean pure =
                    !proto.has("enable_pure_downlink")
                            || proto.get("enable_pure_downlink").getAsBoolean();
            return pure ? "SUDOKU / PURE" : "SUDOKU / PACKED";
        }
        String outerType = proto.get("type").getAsString();
        boolean insecure =
                outerType.equals("tls")
                        && proto.has("verify")
                        && !proto.get("verify").getAsBoolean();
        String scv = insecure ? " / SCV" : "";
        if (protocol.equals("AnyTLS")) return "ANYTLS / TLS" + scv;
        if (protocol.equals("HTTPS")) return "HTTPS / TLS" + scv;
        if (protocol.equals("HTTP2")) return "HTTP2 / TLS" + scv;
        if (protocol.equals("NaiveProxy")) return "NAIVE / H2 / TLS" + scv;
        if (protocol.equals("SOCKS5-TLS")) return "SOCKS5 / TLS" + scv;
        JsonObject inner = proto;
        while (inner.has("protocol") && inner.get("protocol").isJsonObject()) {
            inner = inner.getAsJsonObject("protocol");
        }
        String enc = "";
        if (protocol.equals("VLESS") && inner.has("encryption")) enc = " / ENC";
        if (protocol.equals("Trojan")) {
            if (inner.has("shadowsocks")) enc += " / SS";
            if (inner.has("h2mux")) enc += " / MUX";
        }
        String protoCode;
        switch (protocol) {
            case "Shadowsocks":
                protoCode = "SS";
                break;
            case "VMess":
                protoCode = "VMESS";
                break;
            case "VLESS":
                protoCode = "VLESS";
                break;
            case "Trojan":
                protoCode = "TROJAN";
                break;
            default:
                protoCode = protocol.toUpperCase(Locale.ROOT);
                break;
        }
        if (outerType.equals("shadowtls")) return protoCode + " / SHADOWTLS";
        String mode =
                outerType.equals("reality")
                        ? " / REALITY"
                        : outerType.equals("tls") ? " / TLS" : "";
        String netLabel;
        switch (transport) {
            case "ws":
                netLabel = "WS";
                break;
            case "httpupgrade":
                netLabel = "HTTPUPGRADE";
                break;
            case "grpc":
                netLabel = "GRPC";
                break;
            case "xhttp":
                netLabel = "XHTTP";
                break;
            default:
                netLabel = "TCP";
                break;
        }
        return protoCode + " / " + netLabel + mode + enc + scv;
    }

    JsonObject outboundCopy() {
        return outbound.deepCopy();
    }

    String config() {
        return buildGroupConfig(array(array(outbound)), null);
    }

    static String buildGroupConfig(JsonArray clientChains, String groupType) {
        JsonObject proxyGroup = new JsonObject();
        proxyGroup.addProperty("client_group", "PROXY");
        if (groupType != null && !groupType.isEmpty()) {
            proxyGroup.addProperty("type", groupType);
        }
        proxyGroup.add("client_chains", clientChains);

        JsonObject directProto = new JsonObject();
        directProto.addProperty("type", "direct");
        JsonObject directClient = new JsonObject();
        directClient.add("protocol", directProto);
        JsonObject directGroup = new JsonObject();
        directGroup.addProperty("client_group", "DIRECT");
        directGroup.add("client_chains", array(array(directClient)));

        JsonObject anyCond = new JsonObject();
        anyCond.addProperty("any_destination", true);
        JsonObject fallbackRule = new JsonObject();
        fallbackRule.add("conditions", anyCond);
        fallbackRule.addProperty("action", "allow");
        fallbackRule.addProperty("client_chain", "PROXY");

        JsonObject dnsCfg = new JsonObject();
        dnsCfg.add("servers", array(new com.google.gson.JsonPrimitive("udp://1.1.1.1")));

        JsonObject tun = new JsonObject();
        tun.addProperty("device_fd", 0);
        tun.addProperty("mtu", 1500);
        tun.addProperty("tcp_enabled", true);
        tun.addProperty("udp_enabled", true);
        tun.addProperty("icmp_enabled", true);
        tun.addProperty("sniff", true);
        tun.add("dns", dnsCfg);
        tun.add("rules", array(fallbackRule));

        JsonArray root = new JsonArray();
        root.add(proxyGroup);
        root.add(directGroup);
        root.add(tun);
        return root.toString();
    }

    Map<String, String> toFields() {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("address", address);
        fields.put("port", String.valueOf(port));
        if (!name.equals(address)) fields.put("name", name);
        JsonObject proto = outbound.getAsJsonObject("protocol");
        if (protocol.equals("WireGuard")) {
            fields.put("privateKey", proto.get("private_key").getAsString());
            fields.put("publicKey", proto.get("public_key").getAsString());
            if (proto.has("pre_shared_key"))
                fields.put("presharedKey", proto.get("pre_shared_key").getAsString());
            if (proto.has("addresses")) {
                fields.put("localAddress", joinArray(proto.getAsJsonArray("addresses")));
            }
            if (proto.has("mtu")) {
                fields.put("mtu", String.valueOf(proto.get("mtu").getAsInt()));
            }
            return fields;
        }
        if (protocol.equals("Hysteria2")) {
            fields.put("password", proto.get("password").getAsString());
            if (proto.has("obfs")) {
                JsonObject obfs = proto.getAsJsonObject("obfs");
                fields.put("obfs", obfs.get("type").getAsString());
                fields.put("obfsPassword", obfs.get("password").getAsString());
            } else {
                fields.put("obfs", "none");
            }
            if (proto.has("hopping")) {
                JsonObject hopping = proto.getAsJsonObject("hopping");
                if (hopping.has("ports")) fields.put("mport", hopping.get("ports").getAsString());
                if (hopping.has("interval_secs")) {
                    fields.put("hopInterval", String.valueOf(hopping.get("interval_secs").getAsLong()));
                }
            }
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            String fp = extractFingerprint(link);
            if (!fp.isEmpty()) fields.put("fp", fp);
            return fields;
        }
        if (protocol.equals("TUIC")) {
            fields.put("uuid", proto.get("uuid").getAsString());
            fields.put("password", proto.get("password").getAsString());
            fields.put(
                    "udpRelayMode",
                    proto.has("udp_relay_mode")
                            ? proto.get("udp_relay_mode").getAsString()
                            : "native");
            if (proto.has("heartbeat_interval_secs")) {
                fields.put(
                        "heartbeatInterval",
                        String.valueOf(proto.get("heartbeat_interval_secs").getAsInt()));
            }
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            String fp = extractFingerprint(link);
            if (!fp.isEmpty()) fields.put("fp", fp);
            return fields;
        }
        if (protocol.equals("Juicity")) {
            fields.put("uuid", proto.get("uuid").getAsString());
            fields.put("password", proto.get("password").getAsString());
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("server_fingerprints")) {
                    JsonArray fps = quic.getAsJsonArray("server_fingerprints");
                    if (fps.size() > 0) fields.put("pinnedSha256", fps.get(0).getAsString());
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            return fields;
        }
        if (protocol.equals("HTTP3")) {
            if (proto.has("username")) {
                fields.put("user", proto.get("username").getAsString());
                fields.put("password", proto.has("password") ? proto.get("password").getAsString() : "");
            }
            boolean pad = proto.has("padding") && proto.get("padding").getAsBoolean();
            fields.put("padding", pad ? "true" : "false");
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            String fp = extractFingerprint(link);
            if (!fp.isEmpty()) fields.put("fp", fp);
            return fields;
        }
        if (protocol.equals("Snell")) {
            fields.put("method", proto.get("cipher").getAsString());
            fields.put("password", proto.get("password").getAsString());
            return fields;
        }
        if (protocol.equals("SSH")) {
            fields.put("user", proto.get("username").getAsString());
            if (proto.has("password")) fields.put("password", proto.get("password").getAsString());
            if (proto.has("private_key"))
                fields.put("sshPrivateKey", proto.get("private_key").getAsString());
            if (proto.has("private_key_passphrase"))
                fields.put("passphrase", proto.get("private_key_passphrase").getAsString());
            if (proto.has("host_key"))
                fields.put("hostKey", joinArray(proto.getAsJsonArray("host_key")));
            if (proto.has("client_version"))
                fields.put("clientVersion", proto.get("client_version").getAsString());
            return fields;
        }
        if (protocol.equals("TrustTunnel")) {
            boolean isH3 =
                    outbound.has("transport")
                            && "quic".equals(outbound.get("transport").getAsString());
            fields.put("network", isH3 ? "http3" : "http2");
            JsonObject sec =
                    isH3
                            ? (outbound.has("quic_settings")
                                    ? outbound.getAsJsonObject("quic_settings")
                                    : null)
                            : proto;
            JsonObject inner =
                    isH3
                            ? proto
                            : (proto.has("protocol") && proto.get("protocol").isJsonObject()
                                    ? proto.getAsJsonObject("protocol")
                                    : proto);
            if (inner.has("username")) fields.put("user", inner.get("username").getAsString());
            if (inner.has("password")) fields.put("password", inner.get("password").getAsString());
            if (sec != null) {
                if (sec.has("sni_hostname"))
                    fields.put("sni", sec.get("sni_hostname").getAsString());
                if (sec.has("alpn_protocols"))
                    fields.put("alpn", joinArray(sec.getAsJsonArray("alpn_protocols")));
                if (sec.has("verify") && !sec.get("verify").getAsBoolean())
                    fields.put("insecure", "true");
            }
            String fp = extractFingerprint(link);
            if (!fp.isEmpty()) fields.put("fp", fp);
            return fields;
        }
        if (protocol.equals("Sudoku")) {
            fields.put("password", proto.get("key").getAsString());
            if (proto.has("aead_method"))
                fields.put("method", proto.get("aead_method").getAsString());
            if (proto.has("table_type"))
                fields.put("tableType", proto.get("table_type").getAsString());
            boolean pure =
                    !proto.has("enable_pure_downlink")
                            || proto.get("enable_pure_downlink").getAsBoolean();
            fields.put("pureDownlink", pure ? "true" : "false");
            if (proto.has("padding_min"))
                fields.put("paddingMin", proto.get("padding_min").getAsString());
            if (proto.has("padding_max"))
                fields.put("paddingMax", proto.get("padding_max").getAsString());
            if (proto.has("custom_table"))
                fields.put("customTable", proto.get("custom_table").getAsString());
            boolean mask = !proto.has("http_mask") || proto.get("http_mask").getAsBoolean();
            fields.put("httpMask", mask ? "true" : "false");
            if (proto.has("http_mask_host"))
                fields.put("httpMaskHost", proto.get("http_mask_host").getAsString());
            if (proto.has("http_mask_path_root"))
                fields.put("httpMaskPath", proto.get("http_mask_path_root").getAsString());
            return fields;
        }
        if (protocol.equals("MASQUE")) {
            if (proto.has("uri_path")) fields.put("path", proto.get("uri_path").getAsString());
            if (proto.has("addresses")) {
                fields.put("localAddress", joinArray(proto.getAsJsonArray("addresses")));
            }
            if (proto.has("mtu")) fields.put("mtu", String.valueOf(proto.get("mtu").getAsInt()));
            if (proto.has("token")) fields.put("token", proto.get("token").getAsString());
            if (proto.has("username")) {
                fields.put("user", proto.get("username").getAsString());
                fields.put("password", proto.has("password") ? proto.get("password").getAsString() : "");
            }
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("key")) fields.put("privateKey", quic.get("key").getAsString());
                if (quic.has("server_fingerprints")) {
                    JsonArray fps = quic.getAsJsonArray("server_fingerprints");
                    if (fps.size() > 0) fields.put("pinnedSha256", fps.get(0).getAsString());
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            return fields;
        }
        if (protocol.equals("Hysteria")) {
            if (proto.has("auth")) fields.put("password", proto.get("auth").getAsString());
            if (proto.has("up_mbps"))
                fields.put("upMbps", String.valueOf(proto.get("up_mbps").getAsLong()));
            if (proto.has("down_mbps"))
                fields.put("downMbps", String.valueOf(proto.get("down_mbps").getAsLong()));
            if (outbound.has("quic_settings")) {
                JsonObject quic = outbound.getAsJsonObject("quic_settings");
                if (quic.has("sni_hostname"))
                    fields.put("sni", quic.get("sni_hostname").getAsString());
                if (quic.has("alpn_protocols")) {
                    String joined = joinArray(quic.getAsJsonArray("alpn_protocols"));
                    if (!joined.isEmpty()) fields.put("alpn", joined);
                }
                if (quic.has("verify") && !quic.get("verify").getAsBoolean()) {
                    fields.put("insecure", "true");
                }
            }
            return fields;
        }
        if (protocol.equals("ShadowsocksR")) {
            fields.put("method", proto.get("method").getAsString());
            fields.put("password", proto.get("password").getAsString());
            fields.put("protocol", proto.get("protocol").getAsString());
            if (proto.has("protocol_param")) {
                fields.put("protocolParam", proto.get("protocol_param").getAsString());
            }
            fields.put("obfs", proto.get("obfs").getAsString());
            if (proto.has("obfs_param")) {
                fields.put("obfsParam", proto.get("obfs_param").getAsString());
            }
            return fields;
        }

        String security = "none";
        boolean vision = false;
        boolean insecure = false;
        String sni = null, alpn = null, pbk = null, sid = null;
        String plugin = null, pluginPassword = null;
        String outerType = proto.get("type").getAsString();
        if (outerType.equals("tls")) {
            security = "tls";
            if (proto.has("sni_hostname")) sni = proto.get("sni_hostname").getAsString();
            if (proto.has("alpn_protocols")) alpn = joinArray(proto.getAsJsonArray("alpn_protocols"));
            vision = proto.has("vision") && proto.get("vision").getAsBoolean();
            insecure = proto.has("verify") && !proto.get("verify").getAsBoolean();
            proto = proto.getAsJsonObject("protocol");
        } else if (outerType.equals("reality")) {
            security = "reality";
            if (proto.has("sni_hostname")) sni = proto.get("sni_hostname").getAsString();
            if (proto.has("public_key")) pbk = proto.get("public_key").getAsString();
            if (proto.has("short_id")) sid = proto.get("short_id").getAsString();
            vision = proto.has("vision") && proto.get("vision").getAsBoolean();
            proto = proto.getAsJsonObject("protocol");
        } else if (outerType.equals("shadowtls")) {
            plugin = "shadow-tls";
            if (proto.has("password")) pluginPassword = proto.get("password").getAsString();
            if (proto.has("sni_hostname")) sni = proto.get("sni_hostname").getAsString();
            proto = proto.getAsJsonObject("protocol");
        }

        String path = null, host = null, serviceName = null, grpcMode = null;
        String midType = proto.get("type").getAsString();
        if (midType.equals("websocket")) {
            path = proto.has("matching_path") ? proto.get("matching_path").getAsString() : "/";
            if (proto.has("matching_headers")) {
                JsonObject headers = proto.getAsJsonObject("matching_headers");
                if (headers.has("Host")) host = headers.get("Host").getAsString();
            }
            proto = proto.getAsJsonObject("protocol");
        } else if (midType.equals("httpupgrade")) {
            path = proto.has("path") ? proto.get("path").getAsString() : "/";
            if (proto.has("host")) host = proto.get("host").getAsString();
            proto = proto.getAsJsonObject("protocol");
        } else if (midType.equals("grpc")) {
            serviceName = proto.has("service_name") ? proto.get("service_name").getAsString() : "";
            if (proto.has("authority")) host = proto.get("authority").getAsString();
            if (proto.has("mode")) grpcMode = proto.get("mode").getAsString();
            proto = proto.getAsJsonObject("protocol");
        } else if (midType.equals("xhttp")) {
            path = proto.has("path") ? proto.get("path").getAsString() : "/";
            if (proto.has("host")) host = proto.get("host").getAsString();
            proto = proto.getAsJsonObject("protocol");
        }

        if (protocol.equals("Shadowsocks")) {
            fields.put("method", proto.get("cipher").getAsString());
            fields.put("password", proto.get("password").getAsString());
            if ("shadow-tls".equals(plugin)) {
                fields.put("plugin", "shadow-tls");
                if (pluginPassword != null) fields.put("pluginPassword", pluginPassword);
            } else if (midType.equals("websocket")) {
                fields.put("plugin", "v2ray-plugin");
                fields.put("security", security);
            } else {
                fields.put("plugin", "none");
            }
        } else if (protocol.equals("VMess")) {
            fields.put("uuid", proto.get("user_id").getAsString());
            fields.put("method", proto.get("cipher").getAsString());
            fields.put("network", transport);
            fields.put("security", security);
        } else if (protocol.equals("VLESS")) {
            fields.put("uuid", proto.get("user_id").getAsString());
            if (proto.has("encryption")) {
                fields.put("encryption", proto.get("encryption").getAsString());
            }
            if (proto.has("vision") && proto.get("vision").getAsBoolean()) vision = true;
            fields.put("network", transport);
            fields.put("security", security);
            fields.put("flow", vision ? "xtls-rprx-vision" : "none");
        } else if (protocol.equals("Trojan")) {
            fields.put("password", proto.get("password").getAsString());
            fields.put("network", transport);
            fields.put("security", security);
            if (proto.has("shadowsocks")) {
                JsonObject ss = proto.getAsJsonObject("shadowsocks");
                fields.put("ssMethod", ss.get("cipher").getAsString());
                fields.put("ssPassword", ss.get("password").getAsString());
            } else {
                fields.put("ssMethod", "none");
            }
            if (proto.has("h2mux")) {
                fields.put("h2mux", "true");
                JsonObject mux = proto.getAsJsonObject("h2mux");
                if (mux.has("padding") && mux.get("padding").getAsBoolean()) {
                    fields.put("muxPadding", "true");
                }
            } else {
                fields.put("h2mux", "false");
            }
        } else if (protocol.equals("AnyTLS")) {
            fields.put("password", proto.get("password").getAsString());
        } else if (protocol.equals("NaiveProxy")) {
            fields.put("user", proto.get("username").getAsString());
            fields.put("password", proto.get("password").getAsString());
            boolean pad = !proto.has("padding") || proto.get("padding").getAsBoolean();
            fields.put("padding", pad ? "true" : "false");
        } else if (protocol.equals("Brook")) {
            fields.put("network", transport);
            fields.put("security", security);
            fields.put("password", proto.get("password").getAsString());
        } else if (protocol.equals("Relay")) {
            fields.put("network", transport);
            fields.put("security", security);
            if (proto.has("username")) {
                fields.put("user", proto.get("username").getAsString());
                fields.put("password", proto.has("password") ? proto.get("password").getAsString() : "");
            }
        } else {
            if (proto.has("username")) {
                fields.put("user", proto.get("username").getAsString());
                fields.put("password", proto.has("password") ? proto.get("password").getAsString() : "");
            }
        }

        if (path != null) fields.put("path", path);
        if (serviceName != null && !serviceName.isEmpty()) fields.put("serviceName", serviceName);
        if (grpcMode != null && !grpcMode.isEmpty()) fields.put("mode", grpcMode);
        if (host != null) fields.put("host", host);
        if (sni != null) fields.put("sni", sni);
        if (pbk != null) fields.put("pbk", pbk);
        if (sid != null && !sid.isEmpty()) fields.put("sid", sid);
        if (alpn != null && !alpn.isEmpty()) fields.put("alpn", alpn);
        if (insecure) fields.put("insecure", "true");
        if (!security.equals("none")) {
            String fp = extractFingerprint(link);
            if (!fp.isEmpty()) fields.put("fp", fp);
        }
        return fields;
    }

    private static String extractFingerprint(String rawLink) {
        if (rawLink == null) return "";
        try {
            if (rawLink.regionMatches(true, 0, "vmess://", 0, 8)) {
                String body = rawLink.substring(8);
                int q = body.indexOf('?');
                if (q < 0) {
                    int hash = body.indexOf('#');
                    String b64 = hash >= 0 ? body.substring(0, hash) : body;
                    JsonObject json =
                            com.google.gson.JsonParser.parseString(NodeLinks.base64(b64))
                                    .getAsJsonObject();
                    if (json.has("fp") && json.get("fp").isJsonPrimitive()) {
                        return json.get("fp").getAsString().trim();
                    }
                    return "";
                }
            }
            int hash = rawLink.indexOf('#');
            String noFrag = hash >= 0 ? rawLink.substring(0, hash) : rawLink;
            int q = noFrag.indexOf('?');
            if (q < 0) return "";
            for (String pair : noFrag.substring(q + 1).split("&")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String k = NodeLinks.decode(pair.substring(0, eq)).trim().toLowerCase(Locale.ROOT);
                if (k.equals("fp") || k.equals("fingerprint")) {
                    return NodeLinks.decode(pair.substring(eq + 1)).trim();
                }
            }
        } catch (RuntimeException ignored) {
        }
        return "";
    }

    private static String joinArray(JsonArray arr) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < arr.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(arr.get(i).getAsString());
        }
        return sb.toString();
    }

    static String formatEndpoint(String address, int port) {
        return (address.contains(":") && !address.startsWith("[") ? "[" + address + "]" : address)
                + ":"
                + port;
    }

    String endpoint() {
        return formatEndpoint(address, port);
    }

    static JsonArray array(JsonElement value) {
        JsonArray array = new JsonArray();
        array.add(value);
        return array;
    }
}
