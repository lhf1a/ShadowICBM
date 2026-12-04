package dev.shadowicbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.shoesproxy.ShoesNative;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Exercises the packaged shoes core with loopback servers and verifies traffic reaching the
 * origin.
 */
@RunWith(AndroidJUnit4.class)
public class VmessDeviceTest {
    private static final String TEST_SSH_USER_PRIV =
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                    + "QyNTUxOQAAACDakz1WzIBRl3FFU9B9uIfG4Vq/kDxT0Six58WVkk4A0gAAAJAppuXRKabl\n"
                    + "0QAAAAtzc2gtZWQyNTUxOQAAACDakz1WzIBRl3FFU9B9uIfG4Vq/kDxT0Six58WVkk4A0g\n"
                    + "AAAEAwDd28y50D0qCJRkbefaz3BqvHE0b0PS86KAg82sKfwtqTPVbMgFGXcUVT0H24h8bh\n"
                    + "Wr+QPFPRKLHnxZWSTgDSAAAACXRlc3QtdXNlcgECAwQ=\n"
                    + "-----END OPENSSH PRIVATE KEY-----";
    private static final String TEST_SSH_USER_PUB =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINqTPVbMgFGXcUVT0H24h8bhWr+QPFPRKLHnxZWSTgDS";
    private static final String TEST_SSH_HOST_PRIV =
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                    + "QyNTUxOQAAACDo9rL0iuen0Jl3l/T78X121DtiQGfpogxVZFs+eAZ05gAAAJDB9QftwfUH\n"
                    + "7QAAAAtzc2gtZWQyNTUxOQAAACDo9rL0iuen0Jl3l/T78X121DtiQGfpogxVZFs+eAZ05g\n"
                    + "AAAEAYKRLUWvuoTzMsjXKbaJdOu7CpD/ty1NQ4VRmS9w73Kuj2svSK56fQmXeX9PvxfXbU\n"
                    + "O2JAZ+miDFVkWz54BnTmAAAACXRlc3QtaG9zdAECAwQ=\n"
                    + "-----END OPENSSH PRIVATE KEY-----";
    private static final String TEST_SSH_HOST_PUB =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOj2svSK56fQmXeX9PvxfXbUO2JAZ+miDFVkWz54BnTm";

    @Test
    public void requestReachesOriginThroughImportedNode() throws Exception {
        checkProtocol("VMess");
    }

    @Test
    public void commonNodeTypesForwardToLocalOrigin() throws Exception {
        for (String type :
                new String[] {
                    "VLESS",
                    "Trojan",
                    "AnyTLS",
                    "Shadowsocks",
                    "Snell",
                    "SOCKS5",
                    "SOCKS5-TLS",
                    "HTTP",
                    "HTTPS",
                    "HTTP2",
                    "NaiveProxy"
                })
            checkProtocol(type);
    }

    @Test
    public void vlessNativeEncryptionForwardsToLocalOrigin() throws Exception {
        checkProtocol("VLESS-ENC");
    }

    @Test
    public void shadowsocksPluginsAndTrojanGoForwardToLocalOrigin() throws Exception {
        checkProtocol("SS-WSS");
        checkProtocol("Trojan-Go");
    }

    @Test
    public void httpUpgradeAndGrpcTransportsForwardToLocalOrigin() throws Exception {
        checkProtocol("VLESS-HTTPUpgrade");
        checkProtocol("VLESS-gRPC");
    }

    @Test
    public void juicityRelayAndHttp3ForwardToLocalOrigin() throws Exception {
        checkProtocol("Relay");
        checkProtocol("Relay-TLS");
        checkProtocol("Juicity");
        checkProtocol("HTTP3");
    }

    @Test
    public void masqueHysteria1BrookAndSsrForwardToLocalOrigin() throws Exception {
        checkProtocol("MASQUE");
        checkProtocol("Hysteria");
        checkProtocol("Brook");
        checkProtocol("Brook-WSS");
        checkProtocol("SSR-AuthTls");
        checkProtocol("SSR-ChaChaHttp");
    }

    @Test
    public void sshTrustTunnelAndSudokuForwardToLocalOrigin() throws Exception {
        checkProtocol("SSH");
        checkProtocol("SSH-Key");
        checkProtocol("TrustTunnel-H2");
        checkProtocol("TrustTunnel-H3");
        checkProtocol("Sudoku-Pure");
        checkProtocol("Sudoku-Packed");
    }

    @Test
    public void nodeLevelSkipCertVerifyControlsTlsVerification() throws Exception {
        checkProtocol("AnyTLS", true);
    }

    @Test
    public void shoesCoreAcceptsHysteria2WireGuardSs2022AndModernTransports() throws Exception {
        ShoesNative.init("warn");
        assertEquals("0.3.8", ShoesNative.getVersion());

        String id = UUID.randomUUID().toString();
        String pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        byte[] wgPrivBytes = new byte[32];
        byte[] wgPubBytes = new byte[32];
        java.util.Arrays.fill(wgPrivBytes, (byte) 42);
        java.util.Arrays.fill(wgPubBytes, (byte) 43);
        String wgPriv = Base64.getEncoder().encodeToString(wgPrivBytes);
        String wgPub = Base64.getEncoder().encodeToString(wgPubBytes);
        String ss2022Key =
                Base64.getEncoder()
                        .encodeToString("0123456789abcdef".getBytes(StandardCharsets.UTF_8));
        String[] links = {
            "anytls://secret@127.0.0.1:443?sni=example.org&insecure=1#AnyTLS",
            "hysteria2://secret@127.0.0.1:443?sni=example.org&obfs=salamander&obfs-password=salapass&mport=443,20000-30000&hop-interval=25&alpn=h3#Hy2",
            "tuic://"
                    + id
                    + ":secret@127.0.0.1:443?sni=example.org&alpn=h3&udp_relay_mode=quic&heartbeat_interval=15&allow_insecure=1#TUIC",
            "snell://snellpsk@127.0.0.1:6160?cipher=aes-256-gcm&version=3#Snell",
            "http2://u:p@127.0.0.1:443?sni=example.org&alpn=h2#HTTP2",
            "naive+https://u:p@127.0.0.1:443?sni=example.org&alpn=h2&padding=1#Naive",
            "vless://"
                    + id
                    + "@127.0.0.1:443?security=none&type=tcp&encryption=mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I&flow=xtls-rprx-vision#VlessEnc",
            "vless://"
                    + id
                    + "@127.0.0.1:443?security=tls&type=tcp&sni=example.org&encryption=mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I&flow=xtls-rprx-vision#VlessTlsEnc",
            "wireguard://"
                    + NodeLinks.encode(wgPriv)
                    + "@127.0.0.1:51820?publickey="
                    + NodeLinks.encode(wgPub)
                    + "&address=172.16.0.2/32&mtu=1280#WG",
            "ss://"
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(
                                    ("2022-blake3-aes-128-gcm:" + ss2022Key)
                                            .getBytes(StandardCharsets.UTF_8))
                    + "@127.0.0.1:8388#SS2022",
            "ss://"
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString("aes-256-gcm:sspass".getBytes(StandardCharsets.UTF_8))
                    + "@127.0.0.1:443?plugin="
                    + NodeLinks.encode(
                            "v2ray-plugin;mode=websocket;tls;host=cdn.example.org;path=/ws;skip-cert-verify=true")
                    + "#SSWSS",
            "ss://"
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString("aes-256-gcm:sspass".getBytes(StandardCharsets.UTF_8))
                    + "@127.0.0.1:443?plugin="
                    + NodeLinks.encode("shadow-tls;host=www.example.com;password=stsecret;version=3")
                    + "#SSShadowTLS",
            "trojan-go://trpass@127.0.0.1:443?sni=example.org&encryption="
                    + NodeLinks.encode("ss;aes-256-gcm:innerpass")
                    + "&mux=1&mux-padding=1#TrojanGo",
            "socks5+tls://u:p@127.0.0.1:1080?sni=socks.example.org#SocksTls",
            "vless://"
                    + id
                    + "@127.0.0.1:443?security=reality&type=tcp&sni=www.example.org&pbk="
                    + pbk
                    + "&sid=a1b2&flow=xtls-rprx-vision#Reality",
            "trojan://pass@127.0.0.1:443?security=tls&type=xhttp&path=%2Fxh&host=tr.example.org#Xhttp",
            "vless://" + id + "@127.0.0.1:443?security=tls&type=ws&path=%2Fws&host=ws.example.org#WS",
            "vless://" + id + "@127.0.0.1:443?security=tls&type=httpupgrade&path=%2Fup&host=up.example.org#HU",
            "vless://" + id + "@127.0.0.1:443?security=tls&type=grpc&serviceName=gun.svc&host=grpc.example.org#gRPC",
            "juicity://" + id + ":jpass@127.0.0.1:443?sni=example.org&alpn=h3&allow_insecure=1#Juicity",
            "relay://u:p@127.0.0.1:8443#RelayTCP",
            "relay+tls://u:p@127.0.0.1:8443?sni=example.org&insecure=1#RelayTLS",
            "relay+wss://u:p@127.0.0.1:443?path=%2Frel&host=cdn.example.org&sni=example.org#RelayWSS",
            "http3://u:p@127.0.0.1:443?sni=example.org&alpn=h3&padding=1&insecure=1#HTTP3",
            "naive+quic://u:p@127.0.0.1:443?sni=example.org&insecure=1#NaiveQUIC",
            "masque://u:p@127.0.0.1:443?path=%2F&sni=example.org&address=172.16.0.2/32&mtu=1280&token=tok&insecure=1#MASQUE",
            "hysteria://127.0.0.1:443?auth=secret&upmbps=20&downmbps=100&peer=example.org&alpn=hysteria&insecure=1#Hysteria1",
            "brook://bkpass@127.0.0.1:9999#BrookTCP",
            "brook+wss://bkpass@127.0.0.1:443?path=%2Fws&sni=example.org&insecure=1#BrookWSS",
            "ssr://"
                    + NodeLinks.b64Url(
                            "127.0.0.1:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:"
                                    + NodeLinks.b64Url("ssrpass")
                                    + "/?obfsparam="
                                    + NodeLinks.b64Url("example.org")
                                    + "&remarks="
                                    + NodeLinks.b64Url("SSR")),
            "ssh://alice:secret@127.0.0.1:22#SSH",
            "trusttunnel://u:p@127.0.0.1:443?sni=example.org&insecure=1#TrustTunnelH2",
            "tt://u:p@127.0.0.1:443?proto=http3&sni=example.org&insecure=1#TrustTunnelH3",
            "sudoku://testkey@127.0.0.1:443?aead=chacha20-poly1305&table_type=prefer_entropy#Sudoku"
        };
        for (String link : links) {
            ProxyNode node = ProxyNode.parse(link);
            String err = ShoesNative.checkConfig(node.config());
            assertNull("Config rejected for " + link + ": " + err, err);
        }
    }

    private String testPem(String file) throws Exception {
        Context tests = InstrumentationRegistry.getInstrumentation().getContext();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader =
                new BufferedReader(
                        new InputStreamReader(
                                tests.getAssets().open(file), StandardCharsets.US_ASCII))) {
            String line;
            while ((line = reader.readLine()) != null) sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private static String certSha256Hex(String pem) throws Exception {
        StringBuilder b64 = new StringBuilder();
        for (String line : pem.split("\\r?\\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("-----")) continue;
            b64.append(t);
        }
        byte[] der = Base64.getDecoder().decode(b64.toString());
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(der);
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return hex.toString();
    }

    private void checkProtocol(String type) throws Exception {
        checkProtocol(type, false);
    }

    private void checkProtocol(String type, boolean useSkipCertVerify) throws Exception {
        ShoesNative.init("warn");
        String id = UUID.randomUUID().toString();
        String path = "/" + UUID.randomUUID();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        int serverPort;
        try (ServerSocket reserve = new ServerSocket(0, 1, loopback)) {
            serverPort = reserve.getLocalPort();
        }
        ExecutorService executor = Executors.newSingleThreadExecutor();
        long serverHandle = 0;
        try (ServerSocket origin = new ServerSocket(0, 4, loopback)) {
            origin.setSoTimeout(18000);
            Future<?> requests =
                    executor.submit(
                            () -> {
                                try (Socket socket = origin.accept()) {
                                    socket.setSoTimeout(5000);
                                    BufferedReader headers =
                                            new BufferedReader(
                                                    new InputStreamReader(
                                                            socket.getInputStream(),
                                                            StandardCharsets.US_ASCII));
                                    String requestLine = headers.readLine();
                                    assertTrue(
                                            "Unexpected request: " + requestLine,
                                            ("HEAD " + path + " HTTP/1.1").equals(requestLine)
                                                    || ("GET " + path + " HTTP/1.1")
                                                            .equals(requestLine));
                                    String line;
                                    while ((line = headers.readLine()) != null
                                            && !line.isEmpty()) {}
                                    socket.getOutputStream()
                                            .write(
                                                    ("HTTP/1.1 204 No Content\r\n"
                                                                    + "Connection: close\r\n\r\n")
                                                            .getBytes(StandardCharsets.US_ASCII));
                                }
                                return null;
                            });

            JsonObject innerProto = new JsonObject();
            String nodeType = type;
            if (type.equals("Shadowsocks") || type.equals("SS-WSS")) {
                nodeType = "Shadowsocks";
                innerProto.addProperty("type", "shadowsocks");
                innerProto.addProperty("cipher", "aes-128-gcm");
                innerProto.addProperty("password", id);
                if (type.equals("SS-WSS")) {
                    JsonObject wsTarget = new JsonObject();
                    wsTarget.addProperty("matching_path", "/ssws");
                    wsTarget.add("protocol", innerProto);
                    JsonObject wsServer = new JsonObject();
                    wsServer.addProperty("type", "websocket");
                    wsServer.add("targets", ProxyNode.array(wsTarget));
                    innerProto = wsServer;
                }
            } else if (type.equals("Snell")) {
                innerProto.addProperty("type", "snell");
                innerProto.addProperty("cipher", "aes-128-gcm");
                innerProto.addProperty("password", id);
            } else if (type.equals("VMess")) {
                innerProto.addProperty("type", "vmess");
                innerProto.addProperty("cipher", "aes-128-gcm");
                innerProto.addProperty("user_id", id);
            } else if (type.equals("VLESS")
                    || type.equals("VLESS-HTTPUpgrade")
                    || type.equals("VLESS-gRPC")) {
                nodeType = "VLESS";
                innerProto.addProperty("type", "vless");
                innerProto.addProperty("user_id", id);
                if (type.equals("VLESS-HTTPUpgrade")) {
                    JsonObject hu = new JsonObject();
                    hu.addProperty("type", "httpupgrade");
                    hu.addProperty("path", "/up");
                    hu.addProperty("host", "localhost");
                    hu.add("protocol", innerProto);
                    innerProto = hu;
                } else if (type.equals("VLESS-gRPC")) {
                    JsonObject grpc = new JsonObject();
                    grpc.addProperty("type", "grpc");
                    grpc.addProperty("service_name", "gun.svc");
                    grpc.add("protocol", innerProto);
                    innerProto = grpc;
                }
            } else if (type.equals("VLESS-ENC")) {
                nodeType = "VLESS";
                innerProto.addProperty("type", "vless");
                innerProto.addProperty("user_id", id);
                innerProto.addProperty(
                        "decryption",
                        "mlkem768x25519plus.native.600s.rzk6eW5Hwh0VCNry0pr0NmZNUS57gSjGW_OTx_02HdI");
                innerProto.addProperty("vision", true);
            } else if (type.equals("Trojan") || type.equals("Trojan-Go")) {
                nodeType = "Trojan";
                innerProto.addProperty("type", "trojan");
                innerProto.addProperty("password", id);
                if (type.equals("Trojan-Go")) {
                    JsonObject innerSs = new JsonObject();
                    innerSs.addProperty("cipher", "aes-256-gcm");
                    innerSs.addProperty("password", "tg-" + id);
                    innerProto.add("shadowsocks", innerSs);
                }
            } else if (type.equals("AnyTLS")) {
                innerProto.addProperty("type", "anytls");
                JsonObject user = new JsonObject();
                user.addProperty("password", id);
                innerProto.add("users", ProxyNode.array(user));
            } else if (type.equals("NaiveProxy")) {
                innerProto.addProperty("type", "naiveproxy");
                JsonObject user = new JsonObject();
                user.addProperty("username", "test");
                user.addProperty("password", id);
                innerProto.add("users", ProxyNode.array(user));
                innerProto.addProperty("padding", true);
            } else if (type.equals("SOCKS5") || type.equals("SOCKS5-TLS")) {
                innerProto.addProperty("type", "socks");
                innerProto.addProperty("username", "test");
                innerProto.addProperty("password", id);
            } else if (type.equals("Relay") || type.equals("Relay-TLS")) {
                nodeType = "Relay";
                innerProto.addProperty("type", "relay");
                innerProto.addProperty("username", "test");
                innerProto.addProperty("password", id);
            } else if (type.equals("Juicity")) {
                innerProto.addProperty("type", "juicity");
                innerProto.addProperty("uuid", id);
                innerProto.addProperty("password", id);
            } else if (type.equals("HTTP3")) {
                innerProto.addProperty("type", "http3");
                innerProto.addProperty("username", "test");
                innerProto.addProperty("password", id);
            } else if (type.equals("MASQUE")) {
                innerProto.addProperty("type", "masque");
                innerProto.addProperty("uri_path", "/");
                innerProto.addProperty("mtu", 1280);
                innerProto.addProperty("token", id);
            } else if (type.equals("Hysteria")) {
                innerProto.addProperty("type", "hysteria1");
                innerProto.addProperty("auth", id);
                innerProto.addProperty("up_mbps", 50);
                innerProto.addProperty("down_mbps", 50);
            } else if (type.equals("Brook") || type.equals("Brook-WSS")) {
                nodeType = "Brook";
                innerProto.addProperty("type", "brook");
                innerProto.addProperty("password", id);
                if (type.equals("Brook-WSS")) {
                    JsonObject wsTarget = new JsonObject();
                    wsTarget.addProperty("matching_path", "/bws");
                    wsTarget.add("protocol", innerProto);
                    JsonObject wsServer = new JsonObject();
                    wsServer.addProperty("type", "websocket");
                    wsServer.add("targets", ProxyNode.array(wsTarget));
                    innerProto = wsServer;
                }
            } else if (type.equals("SSR-AuthTls") || type.equals("SSR-ChaChaHttp")) {
                nodeType = "ShadowsocksR";
                innerProto.addProperty("type", "ssr");
                innerProto.addProperty("password", id);
                if (type.equals("SSR-AuthTls")) {
                    innerProto.addProperty("method", "aes-256-cfb");
                    innerProto.addProperty("protocol", "auth_aes128_md5");
                    innerProto.addProperty("protocol_param", "1001:userpass");
                    innerProto.addProperty("obfs", "tls1.2_ticket_auth");
                    innerProto.addProperty("obfs_param", "localhost");
                } else {
                    innerProto.addProperty("method", "chacha20-ietf");
                    innerProto.addProperty("protocol", "origin");
                    innerProto.addProperty("obfs", "http_simple");
                    innerProto.addProperty("obfs_param", "localhost");
                }
            } else if (type.equals("SSH") || type.equals("SSH-Key")) {
                nodeType = "SSH";
                innerProto.addProperty("type", "ssh");
                innerProto.addProperty("username", "test");
                if (type.equals("SSH")) {
                    innerProto.addProperty("password", id);
                } else {
                    innerProto.addProperty("authorized_key", TEST_SSH_USER_PUB);
                }
                innerProto.addProperty("host_key", TEST_SSH_HOST_PRIV);
            } else if (type.equals("TrustTunnel-H2") || type.equals("TrustTunnel-H3")) {
                nodeType = "TrustTunnel";
                innerProto.addProperty(
                        "type", type.equals("TrustTunnel-H3") ? "trusttunnel_h3" : "trusttunnel");
                innerProto.addProperty("username", "test");
                innerProto.addProperty("password", id);
            } else if (type.equals("Sudoku-Pure") || type.equals("Sudoku-Packed")) {
                nodeType = "Sudoku";
                boolean pure = type.equals("Sudoku-Pure");
                innerProto.addProperty("type", "sudoku");
                innerProto.addProperty("key", id);
                innerProto.addProperty(
                        "aead_method", pure ? "chacha20-poly1305" : "aes-128-gcm");
                innerProto.addProperty(
                        "table_type", pure ? "prefer_entropy" : "prefer_ascii");
                innerProto.addProperty("padding_min", 2);
                innerProto.addProperty("padding_max", 8);
                innerProto.addProperty("enable_pure_downlink", pure);
                innerProto.addProperty("http_mask", pure);
            } else {
                innerProto.addProperty("type", "http");
                innerProto.addProperty("username", "test");
                innerProto.addProperty("password", id);
            }

            boolean quic =
                    type.equals("Juicity")
                            || type.equals("HTTP3")
                            || type.equals("MASQUE")
                            || type.equals("Hysteria")
                            || type.equals("TrustTunnel-H3");
            boolean h2 =
                    type.equals("HTTP2")
                            || type.equals("NaiveProxy")
                            || type.equals("VLESS-gRPC")
                            || type.equals("TrustTunnel-H2");
            boolean tls =
                    type.equals("HTTPS")
                            || h2
                            || type.equals("SS-WSS")
                            || type.equals("Brook-WSS")
                            || type.equals("VLESS-HTTPUpgrade")
                            || type.equals("Trojan")
                            || type.equals("Trojan-Go")
                            || type.equals("AnyTLS")
                            || type.equals("SOCKS5-TLS")
                            || type.equals("Relay-TLS");
            String pemCert = (tls || quic) ? testPem("loopback.crt") : null;
            JsonObject serverProto = innerProto;
            if (tls) {
                JsonObject defaultTarget = new JsonObject();
                defaultTarget.addProperty("cert", pemCert);
                defaultTarget.addProperty("key", testPem("loopback.key"));
                JsonArray alpn = new JsonArray();
                alpn.add(h2 ? "h2" : "http/1.1");
                defaultTarget.add("alpn_protocols", alpn);
                defaultTarget.add("protocol", innerProto);

                serverProto = new JsonObject();
                serverProto.addProperty("type", "tls");
                serverProto.add("default_tls_target", defaultTarget);
            }

            JsonObject directClient = new JsonObject();
            JsonObject directProto = new JsonObject();
            directProto.addProperty("type", "direct");
            directClient.add("protocol", directProto);
            JsonObject allowRule = new JsonObject();
            JsonObject anyDest = new JsonObject();
            anyDest.addProperty("any_destination", true);
            allowRule.add("conditions", anyDest);
            allowRule.addProperty("action", "allow");
            allowRule.add("client_chain", ProxyNode.array(directClient));

            JsonObject serverEntry = new JsonObject();
            serverEntry.addProperty("address", "127.0.0.1:" + serverPort);
            if (quic) {
                serverEntry.addProperty("transport", "quic");
                JsonObject serverQuic = new JsonObject();
                serverQuic.addProperty("cert", pemCert);
                serverQuic.addProperty("key", testPem("loopback.key"));
                JsonArray alpn = new JsonArray();
                alpn.add(type.equals("Hysteria") ? "hysteria" : "h3");
                serverQuic.add("alpn_protocols", alpn);
                serverEntry.add("quic_settings", serverQuic);
            }
            serverEntry.add("protocol", serverProto);
            serverEntry.add("rules", ProxyNode.array(allowRule));
            JsonArray serverConfig = ProxyNode.array(serverEntry);

            java.util.Map<String, String> fields = new java.util.HashMap<>();
            fields.put("address", "127.0.0.1");
            fields.put("port", String.valueOf(serverPort));
            fields.put("uuid", id);
            fields.put("password", id);
            fields.put("user", "test");
            fields.put("security", tls ? "tls" : "none");
            if (type.equals("Juicity")) {
                fields.put("pinnedSha256", certSha256Hex(pemCert));
                fields.put("insecure", "true");
            }
            if (type.equals("MASQUE")) {
                fields.remove("user");
                fields.remove("password");
                fields.put("token", id);
                fields.put("localAddress", "172.16.0.2/32");
                fields.put("mtu", "1280");
                fields.put("pinnedSha256", certSha256Hex(pemCert));
                fields.put("insecure", "true");
            }
            if (type.equals("Hysteria")) {
                fields.put("upMbps", "20");
                fields.put("downMbps", "50");
                fields.put("alpn", "hysteria");
            }
            if (type.equals("Brook-WSS")) {
                fields.put("network", "ws");
                fields.put("path", "/bws");
                fields.put("host", "localhost");
            }
            if (type.equals("SSR-AuthTls")) {
                fields.put("method", "aes-256-cfb");
                fields.put("protocol", "auth_aes128_md5");
                fields.put("protocolParam", "1001:userpass");
                fields.put("obfs", "tls1.2_ticket_auth");
                fields.put("obfsParam", "localhost");
            }
            if (type.equals("SSR-ChaChaHttp")) {
                fields.put("method", "chacha20-ietf");
                fields.put("protocol", "origin");
                fields.put("obfs", "http_simple");
                fields.put("obfsParam", "localhost");
            }
            if (type.equals("SSH") || type.equals("SSH-Key")) {
                fields.put("hostKey", TEST_SSH_HOST_PUB);
                if (type.equals("SSH-Key")) {
                    fields.remove("password");
                    fields.put("sshPrivateKey", TEST_SSH_USER_PRIV);
                }
            }
            if (type.equals("TrustTunnel-H2") || type.equals("TrustTunnel-H3")) {
                fields.put("network", type.equals("TrustTunnel-H3") ? "http3" : "http2");
                fields.put("alpn", type.equals("TrustTunnel-H3") ? "h3" : "h2");
            }
            if (type.equals("Sudoku-Pure") || type.equals("Sudoku-Packed")) {
                boolean pure = type.equals("Sudoku-Pure");
                fields.put("method", pure ? "chacha20-poly1305" : "aes-128-gcm");
                fields.put("tableType", pure ? "prefer_entropy" : "prefer_ascii");
                fields.put("paddingMin", "2");
                fields.put("paddingMax", "8");
                fields.put("pureDownlink", pure ? "true" : "false");
                fields.put("httpMask", pure ? "true" : "false");
            }
            if (type.equals("HTTP3")) {
                fields.put("padding", "true");
            }
            if (type.equals("SS-WSS")) {
                fields.put("plugin", "v2ray-plugin");
                fields.put("path", "/ssws");
                fields.put("host", "localhost");
            }
            if (type.equals("Trojan-Go")) {
                fields.put("ssMethod", "aes-256-gcm");
                fields.put("ssPassword", "tg-" + id);
                fields.put("h2mux", "true");
                fields.put("muxPadding", "true");
            }
            if (type.equals("VLESS-HTTPUpgrade")) {
                fields.put("network", "httpupgrade");
                fields.put("path", "/up");
                fields.put("host", "localhost");
            }
            if (type.equals("VLESS-gRPC")) {
                fields.put("network", "grpc");
                fields.put("serviceName", "gun.svc");
                fields.put("host", "localhost");
            }
            if (type.equals("VLESS-ENC")) {
                fields.put(
                        "encryption",
                        "mlkem768x25519plus.native.0rtt.KjMKlkHxbs2nFyfvxcVAilQmTR3aD7jHjp5E6Rwa80I");
                fields.put("flow", "xtls-rprx-vision");
            }
            if (tls || quic) fields.put("sni", "localhost");
            if (useSkipCertVerify) fields.put("insecure", "true");
            String link = NodeLinks.fromFields(nodeType, fields);
            JsonArray clientConfig =
                    JsonParser.parseString(ProxyNode.parse(link).config()).getAsJsonArray();
            if ((tls || quic)
                    && !useSkipCertVerify
                    && !type.equals("Juicity")
                    && !type.equals("MASQUE")) {
                // Pin this loopback certificate only inside this synthetic test configuration.
                JsonObject clientEntry =
                        clientConfig
                                .get(0)
                                .getAsJsonObject()
                                .getAsJsonArray("client_chains")
                                .get(0)
                                .getAsJsonArray()
                                .get(0)
                                .getAsJsonObject();
                JsonObject tlsTarget =
                        quic
                                ? clientEntry.getAsJsonObject("quic_settings")
                                : clientEntry.getAsJsonObject("protocol");
                tlsTarget.addProperty("verify", false);
                JsonArray fps = new JsonArray();
                fps.add(certSha256Hex(pemCert));
                tlsTarget.add("server_fingerprints", fps);
            }

            String started = ShoesNative.startServer(serverConfig.toString());
            assertTrue("Server failed to start: " + started, started != null && started.startsWith("OK:"));
            serverHandle = Long.parseLong(started.substring(3));

            if (useSkipCertVerify) {
                // First verify that strict default (without skip-cert-verify) rejects the self-signed cert.
                java.util.Map<String, String> strictFields = new java.util.HashMap<>(fields);
                strictFields.remove("insecure");
                String strictConfig = ProxyNode.parse(NodeLinks.fromFields(type, strictFields)).config();
                boolean strictRejected = false;
                try {
                    TunnelService.measureViaShoes(
                            strictConfig,
                            "PROXY",
                            "1.1.1.1",
                            "http://127.0.0.1:" + origin.getLocalPort() + path);
                } catch (Exception expected) {
                    strictRejected = true;
                }
                assertTrue("Strict TLS should reject self-signed cert by default", strictRejected);
            }

            long delay =
                    TunnelService.measureViaShoes(
                            clientConfig.toString(),
                            "PROXY",
                            "1.1.1.1",
                            "http://127.0.0.1:" + origin.getLocalPort() + path);
            assertTrue(delay >= 0);
            requests.get(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new AssertionError("Local forwarding failed for " + type, e);
        } finally {
            try {
                if (serverHandle > 0) ShoesNative.stopServer(serverHandle);
            } finally {
                executor.shutdownNow();
            }
        }
    }
}
