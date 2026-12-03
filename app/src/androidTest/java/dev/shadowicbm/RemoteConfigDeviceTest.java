package dev.shadowicbm;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.navigation.NavigationBarView;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Scanner;
import java.util.concurrent.atomic.AtomicReference;

/** Opt-in real-device test that adds a Shadowrocket .conf via URL and verifies routing. */
@RunWith(AndroidJUnit4.class)
public final class RemoteConfigDeviceTest {
    private final Instrumentation inst = InstrumentationRegistry.getInstrumentation();
    private final Context ctx = inst.getTargetContext();

    private String shell(String command) {
        ParcelFileDescriptor fd = inst.getUiAutomation().executeShellCommand(command);
        try (Scanner out =
                new Scanner(new ParcelFileDescriptor.AutoCloseInputStream(fd)).useDelimiter("\\A")) {
            return out.hasNext() ? out.next() : "";
        }
    }

    private MainActivity launch() {
        String res = shell("am start --user 0 -W -f 0x10008000 -n dev.shadowicbm/dev.shadowicbm.MainActivity");
        assertTrue(res, res.contains("Status: ok"));
        AtomicReference<MainActivity> hit = new AtomicReference<>();
        for (int i = 0; i < 40; i++) {
            inst.runOnMainSync(
                    () -> {
                        for (Activity a :
                                ActivityLifecycleMonitorRegistry.getInstance()
                                        .getActivitiesInStage(Stage.RESUMED)) {
                            if (a instanceof MainActivity) hit.set((MainActivity) a);
                        }
                    });
            if (hit.get() != null) return hit.get();
            SystemClock.sleep(100);
        }
        throw new AssertionError("MainActivity did not resume");
    }

    private void capture(View root, String name) {
        Bitmap bmp = Bitmap.createBitmap(root.getWidth(), root.getHeight(), Bitmap.Config.ARGB_8888);
        try (FileOutputStream out = new FileOutputStream(new File(ctx.getCacheDir(), name + ".png"))) {
            root.draw(new Canvas(bmp));
            assertTrue(bmp.compress(Bitmap.CompressFormat.PNG, 100, out));
        } catch (Exception e) {
            throw new AssertionError(e);
        } finally {
            bmp.recycle();
        }
    }

    private static MaterialSwitch findSwitch(View v) {
        if (v instanceof MaterialSwitch) return (MaterialSwitch) v;
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                MaterialSwitch found = findSwitch(g.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
    }

    @Test
    public void importsRealShadowrocketBypassCnConfAndVerifiesVpnRouting() throws Exception {
        String url = InstrumentationRegistry.getArguments().getString("configUrl");
        assumeTrue("Pass -e configUrl https://...", url != null && !url.isEmpty());

        // 1. Download & validate real remote Shadowrocket .conf via RouteProfile.fetch
        RouteProfile.RemoteConfig remote = RouteProfile.fetch(url);
        assertTrue("Expected >100 rules in " + remote.name, remote.profile.ruleCount() > 100);
        assertEquals("PROXY", remote.profile.policyFor("t.me", RouteProfile.CONFIG));
        assertEquals("PROXY", remote.profile.policyFor("www.gstatic.com", RouteProfile.CONFIG));

        try (NodeStore store = new NodeStore(ctx)) {
            if (TunnelService.busy()) {
                ctx.startService(new Intent(ctx, TunnelService.class).setAction(TunnelService.STOP));
                awaitPhase(TunnelService.Phase.IDLE, 15000);
            }
            store.importConfig(remote.name, remote.body, remote.url);
            store.preferences
                    .edit()
                    .putString("config", remote.name)
                    .putString("route", RouteProfile.CONFIG)
                    .apply();

            MainActivity activity = launch();
            try {
                // Capture Config tab showing active remote sr_cnip.conf
                inst.runOnMainSync(
                        () ->
                                ((NavigationBarView) activity.findViewById(R.id.navigation))
                                        .setSelectedItemId(R.id.config_tab));
                inst.waitForIdleSync();
                SystemClock.sleep(400);
                inst.runOnMainSync(() -> capture(activity.findViewById(R.id.page), "config-remote"));

                // Also verify Config tab top-right action is QR scan
                inst.runOnMainSync(
                        () -> {
                            MaterialToolbar bar = activity.findViewById(R.id.topbar);
                            assertTrue(bar.getMenu().size() > 0);
                            assertEquals(
                                    ctx.getString(R.string.scan_config_qr),
                                    bar.getMenu().getItem(0).getTitle().toString());
                        });

                // Switch back to Home and test live VPN connection if consent + node exist
                inst.runOnMainSync(
                        () ->
                                ((NavigationBarView) activity.findViewById(R.id.navigation))
                                        .setSelectedItemId(R.id.home_tab));
                inst.waitForIdleSync();
                SystemClock.sleep(300);

                if (VpnService.prepare(ctx) == null && store.selected() != null) {
                    inst.runOnMainSync(
                            () -> {
                                MaterialSwitch sw = findSwitch(activity.findViewById(R.id.content));
                                assertNotNull(sw);
                                sw.performClick();
                            });
                    awaitPhase(TunnelService.Phase.CONNECTED, 45000);
                    inst.waitForIdleSync();
                    SystemClock.sleep(400);
                    inst.runOnMainSync(() -> capture(activity.findViewById(R.id.page), "home-connected"));

                    File geoip = new File(ctx.getFilesDir(), "geoip-cn.srs");
                    assertTrue("geoip-cn.srs extracted for GEOIP,CN", geoip.exists() && geoip.length() > 10000);

                    String gstatic =
                            shell("curl --noproxy '*' --max-time 15 -s -o /dev/null -w %{http_code} https://www.gstatic.com/generate_204").trim();
                    assertEquals("Overseas proxy probe", "204", gstatic);

                    String cn =
                            shell("curl --noproxy '*' --max-time 15 -s -o /dev/null -w %{http_code} https://www.baidu.com").trim();
                    assertEquals("Mainland CN direct probe", "200", cn);

                    // Disconnect cleanly when test finishes
                    ctx.startService(new Intent(ctx, TunnelService.class).setAction(TunnelService.STOP));
                    awaitPhase(TunnelService.Phase.IDLE, 15000);
                }
            } finally {
                inst.runOnMainSync(activity::finish);
            }
        }
    }

    private void awaitPhase(TunnelService.Phase expected, long timeoutMs) {
        long deadline = SystemClock.elapsedRealtime() + timeoutMs;
        AtomicReference<TunnelService.Phase> current = new AtomicReference<>();
        do {
            inst.runOnMainSync(() -> current.set(TunnelService.phase));
            if (current.get() == expected) return;
            SystemClock.sleep(150);
        } while (SystemClock.elapsedRealtime() < deadline);
        fail("Expected " + expected + ", got " + current.get() + " (" + TunnelService.detail + ")");
    }
}
