package dev.shadowicbm;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.VibrationAttributes;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.os.VibratorManager;

import java.io.File;
import java.io.IOException;
import java.net.ConnectException;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.shoesproxy.ShoesNative;

public final class TunnelService extends VpnService {
    static final String CONNECT = "dev.shadowicbm.CONNECT";
    static final String DEFAULT_DNS = "1.1.1.1,2606:4700:4700::1111";
    static final String CHECK = "dev.shadowicbm.CHECK";
    static final String STOP = "dev.shadowicbm.STOP";
    static final String PROBE = "https://www.gstatic.com/generate_204";
    private static final String CHANNEL = "vpn";
    private static final int NOTIFICATION = 1;
    private static final ExecutorService CORE = Executors.newSingleThreadExecutor();
    private static final ExecutorService PROBES = Executors.newFixedThreadPool(2);
    private static final ExecutorService EVENTS = Executors.newSingleThreadExecutor();

    enum Phase { IDLE, CHECKING, STARTING, CONNECTED, UNVERIFIED, STOPPING, FAILED }
    // Service and activities share one process. Only the main looper mutates observable state.
    static volatile Phase phase = Phase.IDLE;
    static String detail = "";
    static volatile String nodeName = "";
    static volatile String activeNodeKey;
    static final Set<Runnable> listeners = new LinkedHashSet<>();
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile long generation;
    private boolean finishing;
    private volatile ProxyNode activeNode;
    private RouteProfile activeProfile;
    private String activeMode;
    private volatile String resolverDns;
    private String geoipCnPath;
    private volatile String probePolicy;
    private int mtu;
    private String[] dns;
    // Accessed exclusively on CORE, including teardown after service destruction.
    private long shoesHandle;
    private ParcelFileDescriptor tunnel;

    private static final class VpnProtector implements ShoesNative.ProtectCallback {
        private final VpnService service;

        VpnProtector(VpnService service) {
            this.service = service;
        }

        @Override
        public boolean protect(int fd) {
            return service.protect(fd);
        }
    }

    static boolean busy() {
        return phase != Phase.IDLE && phase != Phase.FAILED;
    }

    static boolean shouldVibrateOnConnect(Phase previousPhase) {
        return previousPhase != Phase.CONNECTED;
    }

    static boolean isNodeInUse(String key, String fallbackSelectedKey) {
        if (key == null || !busy()) return false;
        String active = activeNodeKey;
        return active != null ? key.equals(active) : key.equals(fallbackSelectedKey);
    }

    static void publish(Phase next, String message) {
        phase = next;
        detail = message;
        if (next == Phase.IDLE || next == Phase.FAILED) activeNodeKey = null;
        for (Runnable listener : listeners) listener.run();
        TunnelTileService.sync(ClientApp.appContext);
    }

    private void ensureChannel() {
        NotificationChannel channel =
                new NotificationChannel(
                        CHANNEL,
                        getString(R.string.notification_channel_vpn),
                        NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(channel);
    }

    @Override public void onCreate() {
        super.onCreate();
        ensureChannel();
    }

    @Override public void onConfigurationChanged(android.content.res.Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        ensureChannel();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && CHECK.equals(intent.getAction())) {
            if ((phase == Phase.UNVERIFIED || phase == Phase.CONNECTED) && activeNode != null)
                checkExit(generation, activeNode, shouldVibrateOnConnect(phase));
            else if (!busy()) stopSelf();
            return START_NOT_STICKY;
        }
        if (intent != null && STOP.equals(intent.getAction())) {
            stopConnection(null);
            return START_NOT_STICKY;
        }
        if (intent == null || !CONNECT.equals(intent.getAction())) {
            if (!busy()) stopSelf();
            return START_NOT_STICKY;
        }
        boolean switching = busy() || finishing;
        finishing = false;

        final String requestedKey = intent.getStringExtra("node");
        final String requestedName = intent.getStringExtra("nodeName");
        if (requestedName != null && !requestedName.isEmpty()) nodeName = requestedName;
        try {
            startForeground(
                    NOTIFICATION,
                    notification(
                            getString(
                                    switching
                                            ? R.string.notification_switching_node
                                            : R.string.state_connecting_vpn)));
        } catch (SecurityException denied) {
            stopConnection(getString(R.string.tunnel_vpn_start_denied));
            return START_NOT_STICKY;
        }
        if (requestedKey == null || requestedKey.isEmpty()) {
            stopConnection(getString(R.string.tunnel_selected_node_changed));
            return START_NOT_STICKY;
        }

        activeNodeKey = requestedKey;
        long attempt = ++generation;
        String label = nodeName.isEmpty() ? getString(R.string.tunnel_new_node) : nodeName;
        publish(
                Phase.STARTING,
                switching
                        ? getString(R.string.tunnel_switching_to, label)
                        : getString(R.string.tunnel_starting_core));
        CORE.execute(() -> connectOnCore(attempt, requestedKey, switching));
        return START_NOT_STICKY;
    }

    private void connectOnCore(long attempt, String requestedKey, boolean switching) {
        if (attempt != generation) return;
        closeCore();
        if (attempt != generation) return;

        final ProxyNode node;
        try (NodeStore store = new NodeStore(this)) {
            node = store.selected();
            if (node == null || !node.key.equals(requestedKey)) {
                fail(attempt, getString(R.string.tunnel_selected_node_changed));
                return;
            }
            activeNode = node;
            nodeName = node.name;
            activeProfile = RouteProfile.parse(store.activeConfig().body);
            activeMode = store.preferences.getString("route", RouteProfile.CONFIG);
            mtu = store.preferences.getInt("mtu", 1500);
            dns = store.preferences.getString("dns", DEFAULT_DNS).split(",");
            resolverDns = resolveLocalDns(this, dns);
            geoipCnPath = new File(getFilesDir(), "geoip-cn.srs").getAbsolutePath();
            probePolicy = activeProfile.policyFor("www.gstatic.com", activeMode);
        } catch (IllegalArgumentException e) {
            fail(attempt, getString(R.string.tunnel_invalid_route_config, e.getMessage()));
            return;
        } catch (RuntimeException e) {
            fail(attempt, diagnostic(e, false));
            return;
        }
        event(
                "代理",
                getString(
                        switching ? R.string.tunnel_log_switching : R.string.tunnel_log_connecting,
                        node.name,
                        MainActivity.routeLabel(this, activeMode)));
        establish(attempt, node);
    }

    private static boolean initialized;
    private synchronized static void initCore(android.content.Context context) {
        if (initialized) return;
        ensureGeoIp(context);
        ShoesNative.init(BuildConfig.DEBUG ? "warn" : "off");
        initialized = true;
    }

    private static void ensureGeoIp(android.content.Context context) {
        File target = new File(context.getFilesDir(), "geoip-cn.srs");
        if (target.exists() && target.length() > 0) return;
        File tmp = new File(context.getFilesDir(), "geoip-cn.srs.tmp");
        try (java.io.InputStream in = context.getAssets().open("geoip-cn.srs");
             java.io.FileOutputStream out = new java.io.FileOutputStream(tmp)) {
            byte[] buf = new byte[32768];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            out.getFD().sync();
            if (!tmp.renameTo(target)) tmp.delete();
        } catch (IOException ignored) {
            tmp.delete();
        }
    }

    private static String resolveLocalDns(android.content.Context context, String[] configuredDns) {
        try {
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            if (cm != null) {
                Network target = null;
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null
                            && caps.hasCapability(
                                    android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        target = active;
                    }
                }
                if (target == null) {
                    for (Network net : cm.getAllNetworks()) {
                        android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                        if (caps != null
                                && caps.hasCapability(
                                        android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                                && caps.hasCapability(
                                        android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                            target = net;
                            break;
                        }
                    }
                }
                LinkProperties props = target == null ? null : cm.getLinkProperties(target);
                if (props != null) {
                    String fallbackIp = null;
                    for (InetAddress addr : props.getDnsServers()) {
                        String host = addr.getHostAddress();
                        if (host == null || host.isEmpty()) continue;
                        if (addr instanceof Inet4Address) return host;
                        if (fallbackIp == null) fallbackIp = host;
                    }
                    if (fallbackIp != null) return fallbackIp;
                }
            }
        } catch (RuntimeException ignored) {
        }
        if (configuredDns != null && configuredDns.length > 0 && !configuredDns[0].trim().isEmpty()) {
            return configuredDns[0].trim();
        }
        return "1.1.1.1";
    }

    static long measureViaShoes(
            String baseConfig, String policy, String dnsServer, String probeUrl) throws Exception {
        int localPort;
        try (ServerSocket reserve = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            localPort = reserve.getLocalPort();
        }
        String cfg = RouteProfile.probeServerConfig(baseConfig, policy, localPort, dnsServer);
        String started = ShoesNative.startServer(cfg);
        if (started == null || !started.startsWith("OK:")) {
            throw new IOException(
                    started != null && started.startsWith("ERR:")
                            ? started.substring(4)
                            : "shoes probe server failed to start");
        }
        long handle = Long.parseLong(started.substring(3));
        try {
            Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", localPort));
            long start = android.os.SystemClock.elapsedRealtime();
            HttpURLConnection conn = (HttpURLConnection) new URL(probeUrl).openConnection(proxy);
            try {
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestMethod("GET");
                int code = conn.getResponseCode();
                if (code < 200 || code >= 400) throw new IOException("probe returned HTTP " + code);
                return android.os.SystemClock.elapsedRealtime() - start;
            } finally {
                conn.disconnect();
            }
        } finally {
            ShoesNative.stopServer(handle);
        }
    }

    static long measureNode(android.content.Context context, ProxyNode node, boolean https) throws Exception {
        if (https) {
            android.content.Context app = context.getApplicationContext();
            initCore(app);
            String localDns = resolveLocalDns(app, DEFAULT_DNS.split(","));
            return measureViaShoes(node.config(), "PROXY", localDns, PROBE);
        }
        long start = android.os.SystemClock.elapsedRealtime();
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            socket.connect(new InetSocketAddress(node.address, node.port), 3500);
        }
        return android.os.SystemClock.elapsedRealtime() - start;
    }

    private void event(String kind, String message) {
        final android.content.Context app = getApplicationContext();
        EVENTS.execute(() -> {
            try (NodeStore store = new NodeStore(app)) {
                store.log(kind, message);
            } catch (RuntimeException ignored) {
            }
        });
    }

    private void checkExit(long attempt, ProxyNode node, boolean vibrateOnConnect) {
        if (probePolicy.equals("REJECT")) {
            String reason = getString(R.string.tunnel_probe_rejected);
            event("代理", reason);
            publish(Phase.UNVERIFIED, getString(R.string.tunnel_vpn_still_running, reason));
            getSystemService(NotificationManager.class)
                    .notify(NOTIFICATION, notification(getString(R.string.notification_exit_blocked)));
            return;
        }
        publish(Phase.CHECKING, getString(R.string.tunnel_checking_site));
        getSystemService(NotificationManager.class)
                .notify(NOTIFICATION, notification(getString(R.string.state_checking_exit)));
        String baseConfig = node.config();
        boolean direct = probePolicy.equals("DIRECT");
        String policy = direct ? "DIRECT" : "PROXY";
        String dnsServer = resolverDns;
        PROBES.execute(() -> probe(attempt, node, baseConfig, policy, dnsServer, direct, vibrateOnConnect));
    }

    private void probe(
            long attempt,
            ProxyNode node,
            String baseConfig,
            String policy,
            String dnsServer,
            boolean direct,
            boolean vibrateOnConnect) {
        if (attempt != generation) return;
        try {
            // The probe uses an isolated short-lived shoes instance so disconnect can
            // tear down the real TUN immediately even while the HTTPS check is running.
            long ms = measureViaShoes(baseConfig, policy, dnsServer, PROBE);
            if (ms < 0) throw new IOException("probe failed");
            main.post(() -> {
                if (attempt != generation) return;
                event("代理", getString(R.string.tunnel_log_exit_probe_ms, node.name, ms));
                publish(Phase.CONNECTED, getString(R.string.tunnel_exit_probe_ms, ms));
                if (vibrateOnConnect) vibrateConnected();
                getSystemService(NotificationManager.class)
                        .notify(NOTIFICATION, notification(getString(R.string.state_connected)));
            });
        } catch (Exception | LinkageError error) {
            if (attempt != generation) return;
            if (BuildConfig.DEBUG) {
                android.util.Log.w("TunnelService", "exit probe failed: " + error);
            }
            String reason =
                    direct
                            ? getString(R.string.tunnel_direct_probe_failed)
                            : probeFailure(error, node);
            main.post(() -> {
                if (attempt != generation) return;
                event("代理", node.name + " · " + reason);
                publish(Phase.UNVERIFIED, getString(R.string.tunnel_vpn_still_running, reason));
                getSystemService(NotificationManager.class)
                        .notify(NOTIFICATION, notification(getString(R.string.state_exit_check_failed)));
            });
        }
    }

    private void establish(long attempt, ProxyNode node) {
        if (attempt != generation) return;
        try {
            initCore(getApplicationContext());
            Builder builder = new Builder().setSession(node.name).setConfigureIntent(openApp())
                    .setMtu(mtu).addAddress("10.86.0.1", 32).addAddress("fd86:7368::1", 128)
                    .addRoute("0.0.0.0", 0).addRoute("::", 0)
                    .addDisallowedApplication(getPackageName()).setMetered(false);
            for (String server : dns) builder.addDnsServer(server);
            tunnel = builder.establish();
            if (tunnel == null) throw new SecurityException("VPN permission revoked");
            String finalConfig =
                    activeProfile.apply(
                            node.config(),
                            activeMode,
                            mtu,
                            resolverDns,
                            geoipCnPath,
                            tunnel.getFd());
            long handle = ShoesNative.start(finalConfig, new VpnProtector(this));
            if (handle <= 0) throw new IOException("shoes failed to start TUN");
            shoesHandle = handle;
            event("DNS", getString(R.string.tunnel_log_dns, String.join(" / ", dns)));
            main.post(() -> { if (attempt == generation) checkExit(attempt, node, true); });
        } catch (Exception | LinkageError error) {
            closeCore();
            fail(attempt, diagnostic(error, false));
        }
    }

    private void vibrateConnected() {
        if (!getSharedPreferences("client", MODE_PRIVATE).getBoolean("haptics", true)) return;
        try {
            VibratorManager manager = getSystemService(VibratorManager.class);
            Vibrator vibrator = manager == null ? null : manager.getDefaultVibrator();
            if (vibrator == null || !vibrator.hasVibrator()) return;
            VibrationEffect effect =
                    VibrationEffect.createPredefined(VibrationEffect.EFFECT_DOUBLE_CLICK);
            if (Build.VERSION.SDK_INT >= 33) {
                vibrator.vibrate(
                        effect,
                        VibrationAttributes.createForUsage(VibrationAttributes.USAGE_TOUCH));
            } else {
                vibrator.vibrate(effect);
            }
        } catch (RuntimeException ignored) {
        }
    }

    private void fail(long attempt, String message) {
        main.post(() -> { if (attempt == generation) stopConnection(message); });
    }

    private String probeFailure(Throwable error, ProxyNode node) {
        String reason = diagnostic(error, true);
        if (reason != null) return reason;
        // Core probes can report EOF without the underlying dial error. Check the node's TCP port
        // only on an inconclusive failure, from this app's VPN-excluded UID.
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            socket.connect(new InetSocketAddress(node.address, node.port), 2500);
            return getString(R.string.tunnel_probe_port_ok_exit_failed);
        } catch (UnknownHostException e) {
            return getString(R.string.tunnel_probe_unknown_host);
        } catch (ConnectException e) {
            return getString(R.string.tunnel_probe_connect_failed);
        } catch (NoRouteToHostException e) {
            return getString(R.string.tunnel_probe_no_route);
        } catch (SocketTimeoutException e) {
            return getString(R.string.tunnel_probe_timeout);
        } catch (IOException e) {
            return getString(R.string.tunnel_probe_io_error);
        }
    }

    private String diagnostic(Throwable error, boolean checking) {
        if (error instanceof LinkageError) return getString(R.string.tunnel_diag_linkage);
        if (error instanceof SecurityException) return getString(R.string.tunnel_diag_security);
        String message = String.valueOf(error.getMessage()).toLowerCase(Locale.ROOT);
        if (message.contains("vless without tls")) return getString(R.string.tunnel_diag_vless_tls);
        if (message.contains("trojan without tls")) return getString(R.string.tunnel_diag_trojan_tls);
        if (message.contains("certificate") || message.contains("x509")) return getString(R.string.tunnel_diag_cert);
        if (message.contains("no such host")) return getString(R.string.tunnel_diag_dns);
        if (message.contains("refused")) return getString(R.string.tunnel_diag_refused);
        if (message.contains("timeout") || message.contains("deadline")) return getString(R.string.tunnel_diag_timeout);
        if (message.contains("handshake")) return getString(R.string.tunnel_diag_handshake);
        return checking ? null : getString(R.string.tunnel_diag_tun_failed);
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private Notification notification(String state) {
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, TunnelService.class).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_icbm)
                .setContentTitle(state).setContentText(nodeName).setContentIntent(openApp())
                .setOngoing(true).setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE)
                .addAction(
                        new Notification.Action.Builder(
                                        null, getString(R.string.notification_disconnect), stop)
                                .build())
                .build();
    }

    private void stopConnection(String error) {
        if (finishing) return;
        finishing = true;
        activeNode = null;
        activeNodeKey = null;
        event("代理", error == null ? getString(R.string.tunnel_log_disconnected) : error);
        long attempt = ++generation;
        publish(Phase.STOPPING, getString(R.string.tunnel_releasing_vpn));
        CORE.execute(() -> {
            closeCore();
            main.post(() -> {
                if (attempt != generation) return;
                stopForeground(STOP_FOREGROUND_REMOVE);
                publish(error == null ? Phase.IDLE : Phase.FAILED, error == null ? "" : error);
                finishing = false;
                stopSelf();
            });
        });
    }

    private void closeCore() {
        if (shoesHandle > 0) {
            try { ShoesNative.stop(shoesHandle); } catch (Exception ignored) { /* Always release the app-owned FD. */ }
            shoesHandle = 0;
        }
        if (tunnel != null) {
            try { tunnel.close(); } catch (IOException ignored) { }
            tunnel = null;
        }
    }

    @Override public void onRevoke() {
        main.post(() -> stopConnection(getString(R.string.tunnel_vpn_revoked)));
    }

    @Override public void onDestroy() {
        generation++;
        activeNodeKey = null;
        CORE.execute(this::closeCore);
        if (busy()) publish(Phase.IDLE, "");
        super.onDestroy();
    }
}
