package dev.shadowicbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
import android.net.VpnService;
import android.os.SystemClock;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.google.gson.JsonObject;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;
import org.junit.runner.RunWith;

/** Opt in on a test device after the user has granted ShadowIcbm Android VPN permission. */
@RunWith(AndroidJUnit4.class)
public class TunnelServiceDeviceTest {
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();

    @Test public void unreachableNodeShowsPortFailureAndDisconnects() throws Exception {
        assumeTrue("Opt-in system VPN test", "true".equals(
                InstrumentationRegistry.getArguments().getString("testSystemVpn")));
        Context context = instrumentation.getTargetContext();
        assumeTrue("Grant VPN consent in the app first", VpnService.prepare(context) == null);
        assumeTrue("An existing session is active", !TunnelService.busy());

        JsonObject share = new JsonObject();
        share.addProperty("add", "127.0.0.1");
        // Keep a bound, non-listening TCP socket on this port until the check finishes.
        try (java.nio.channels.SocketChannel blockedPort = java.nio.channels.SocketChannel.open();
             NodeStore store = new NodeStore(context)) {
            blockedPort.bind(new java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
            share.addProperty("port", ((java.net.InetSocketAddress) blockedPort.getLocalAddress()).getPort());
            share.addProperty("id", UUID.randomUUID().toString());
            String link = "vmess://" + Base64.getEncoder().encodeToString(share.toString().getBytes(StandardCharsets.UTF_8));
            ProxyNode node = VmessNode.parse(link);
            ProxyNode previous = store.selected();
            store.importLinks(link);
            store.select(node.key);
            try {
                context.startForegroundService(new Intent(context, TunnelService.class).setAction(TunnelService.CONNECT)
                        .putExtra("node", node.key));
                String detail = await(TunnelService.Phase.UNVERIFIED);
                assertTrue(
                        detail,
                        detail.contains("端口")
                                || detail.toLowerCase(java.util.Locale.ROOT).contains("port"));
            } finally {
                context.startService(new Intent(context, TunnelService.class).setAction(TunnelService.STOP));
                try {
                    await(TunnelService.Phase.IDLE);
                } finally {
                    SQLiteDatabase db = store.getWritableDatabase();
                    db.beginTransaction();
                    try {
                        if (previous != null && store.selected() != null && store.selected().key.equals(node.key)) {
                            store.select(previous.key);
                        }
                        db.delete("selection", "node=?", new String[]{node.key});
                        db.delete("nodes", "key=?", new String[]{node.key});
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                }
            }
        }
    }

    private String await(TunnelService.Phase expected) {
        AtomicReference<TunnelService.Phase> phase = new AtomicReference<>();
        AtomicReference<String> detail = new AtomicReference<>();
        long deadline = SystemClock.elapsedRealtime() + 45000;
        do {
            instrumentation.runOnMainSync(() -> {
                phase.set(TunnelService.phase);
                detail.set(TunnelService.detail);
            });
            if (phase.get() == expected) return detail.get();
            SystemClock.sleep(150);
        } while (SystemClock.elapsedRealtime() < deadline);
        assertEquals(detail.get(), expected, phase.get());
        return detail.get();
    }
}
