package dev.shadowicbm;

import static org.junit.Assert.*;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.navigation.NavigationBarView;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.FileOutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(AndroidJUnit4.class)
public class AddNodeDeviceTest {
    private final Instrumentation inst = InstrumentationRegistry.getInstrumentation();
    private final Context ctx = inst.getTargetContext();

    private <T extends Activity> T await(Class<T> type) {
        AtomicReference<T> hit = new AtomicReference<>();
        long until = SystemClock.elapsedRealtime() + 6000;
        do {
            inst.runOnMainSync(
                    () -> {
                        for (Activity a :
                                ActivityLifecycleMonitorRegistry.getInstance()
                                        .getActivitiesInStage(Stage.RESUMED))
                            if (type.isInstance(a) && !a.isFinishing()) hit.set(type.cast(a));
                    });
            if (hit.get() != null) return hit.get();
            SystemClock.sleep(60);
        } while (SystemClock.elapsedRealtime() < until);
        throw new AssertionError("Expected foreground " + type.getSimpleName());
    }

    private static View find(View v, String name) {
        if (name.contentEquals(v.getContentDescription() == null ? "" : v.getContentDescription())
                || (v instanceof TextView && name.contentEquals(((TextView) v).getText())))
            return v;
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                View child = find(g.getChildAt(i), name);
                if (child != null) return child;
            }
        }
        return null;
    }

    private void click(Activity a, String text) {
        inst.runOnMainSync(
                () -> {
                    View v = find(a.findViewById(R.id.page), text);
                    assertNotNull(text, v);
                    while (!v.isClickable() && v.getParent() instanceof View)
                        v = (View) v.getParent();
                    assertTrue(v.performClick());
                });
    }

    private void field(Activity a, String key, String value) {
        inst.runOnMainSync(
                () ->
                        ((EditText) a.findViewById(R.id.add_content).findViewWithTag(key))
                                .setText(value));
    }

    private void save(Activity a) {
        inst.runOnMainSync(
                () -> {
                    MaterialToolbar toolbar = a.findViewById(R.id.toolbar);
                    MenuItem save = toolbar.getMenu().getItem(0);
                    assertTrue(save.isEnabled());
                    toolbar.getMenu().performIdentifierAction(save.getItemId(), 0);
                });
    }

    private void capture(Activity a, String name) {
        if (!"true".equals(InstrumentationRegistry.getArguments().getString("capturePages")))
            return;
        inst.waitForIdleSync();
        SystemClock.sleep(250);
        inst.runOnMainSync(
                () -> {
                    View root = a.findViewById(R.id.page);
                    Bitmap bitmap =
                            Bitmap.createBitmap(
                                    root.getWidth(), root.getHeight(), Bitmap.Config.ARGB_8888);
                    try (FileOutputStream out =
                            new FileOutputStream(
                                    new File(ctx.getCacheDir(), "add-" + name + ".png"))) {
                        root.draw(new Canvas(bitmap));
                        assertTrue(bitmap.compress(Bitmap.CompressFormat.PNG, 100, out));
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    } finally {
                        bitmap.recycle();
                    }
                });
    }

    private FutureTask<Void> serve(ServerSocket server, String token, String status, String body) {
        FutureTask<Void> response =
                new FutureTask<>(
                        () -> {
                            try (Socket sock = server.accept()) {
                                sock.setSoTimeout(5000);
                                java.io.BufferedReader request =
                                        new java.io.BufferedReader(
                                                new java.io.InputStreamReader(
                                                        sock.getInputStream()));
                                assertTrue(request.readLine().startsWith("GET /" + token + " "));
                                String h;
                                while ((h = request.readLine()) != null && !h.isEmpty()) {}
                                byte[] yaml = body.getBytes(StandardCharsets.UTF_8);
                                sock.getOutputStream()
                                        .write(
                                                ("HTTP/1.1 "
                                                                + status
                                                                + "\r\nContent-Length: "
                                                                + yaml.length
                                                                + "\r\nConnection: close\r\n\r\n")
                                                        .getBytes(StandardCharsets.US_ASCII));
                                sock.getOutputStream().write(yaml);
                            }
                            return null;
                        });
        new Thread(response).start();
        return response;
    }

    private void awaitText(Activity screen, String text) {
        java.util.concurrent.atomic.AtomicBoolean visible =
                new java.util.concurrent.atomic.AtomicBoolean();
        long deadline = SystemClock.uptimeMillis() + 6000;
        do {
            inst.runOnMainSync(
                    () -> {
                        View result = find(screen.findViewById(R.id.page), text);
                        visible.set(result != null && result.isShown());
                    });
            if (visible.get()) return;
            SystemClock.sleep(40);
        } while (SystemClock.uptimeMillis() < deadline);
        fail("Expected " + text);
    }

    @Test
    public void addsManualNodeAndDownloadsRealSubscriptionFromHomePlus() throws Exception {
        String token = UUID.randomUUID().toString();
        String manual = "socks5://" + token + "@127.0.0.1:19000";
        // Use the same canonical credentials as the manual form for cleanup.
        String manualKey = ProxyNode.parse(manual).key;
        String feedKey = ProxyNode.parse("http://" + token + "@127.0.0.1:19001").key;
        try (NodeStore store = new NodeStore(ctx);
                ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            String url = "http://127.0.0.1:" + server.getLocalPort() + "/" + token;
            ProxyNode original = store.selected();
            MainActivity home = null;
            try {
                try (ParcelFileDescriptor.AutoCloseInputStream in =
                        new ParcelFileDescriptor.AutoCloseInputStream(
                                inst.getUiAutomation()
                                        .executeShellCommand(
                                                "am start -W -f 0x10008000 -n"
                                                        + " dev.shadowicbm/.MainActivity"))) {
                    byte[] data = new byte[1024];
                    while (in.read(data) != -1) {}
                }
                home = await(MainActivity.class);
                click(home, ctx.getString(R.string.add_node));
                AddNodeActivity add = await(AddNodeActivity.class);
                capture(add, "subscription");
                click(add, ctx.getString(R.string.type_selector_desc, "Subscribe"));
                capture(add, "types");
                click(add, "SOCKS5");
                capture(add, "manual");
                field(add, "address", "127.0.0.1");
                click(add, ctx.getString(R.string.type_selector_desc, "SOCKS5"));
                AddNodeActivity form = add;
                inst.runOnMainSync(() -> form.getOnBackPressedDispatcher().onBackPressed());
                awaitText(add, "127.0.0.1");
                field(add, "port", "19000");
                field(add, "user", token);
                save(add);
                home = await(MainActivity.class);
                assertTrue(store.nodes().stream().anyMatch(n -> n.key.equals(manualKey)));
                String body =
                        "proxies:\n"
                                + "  - {name: Test, type: http, server: 127.0.0.1, port: 19001,"
                                + " username: "
                                + token
                                + "}\n";
                server.setSoTimeout(10000);
                FutureTask<Void> response = serve(server, token, "200 OK", body);
                click(home, ctx.getString(R.string.add_node));
                add = await(AddNodeActivity.class);
                field(add, "url", url);
                field(add, "name", "Test " + token);
                save(add);
                home = await(MainActivity.class);
                response.get(10, java.util.concurrent.TimeUnit.SECONDS);
                assertTrue(store.subscriptions().stream().anyMatch(s -> s.url.equals(url)));
                assertTrue(store.nodes().stream().anyMatch(n -> n.key.equals(feedKey)));
                store.select(feedKey);
                SubscriptionFeed replacement = SubscriptionFeed.parse(manual);
                assertThrows(
                        IllegalArgumentException.class,
                        () -> store.saveSubscription(url, "Updated", replacement, true));
                assertEquals(feedKey, store.selected().key);
                store.select(original != null ? original.key : manualKey);
                MainActivity subscriptionList = home;
                inst.runOnMainSync(
                        () ->
                                ((NavigationBarView) subscriptionList.findViewById(R.id.navigation))
                                        .setSelectedItemId(R.id.data_tab));
                response = serve(server, token, "503 Service Unavailable", "");
                click(home, "Test " + token);
                response.get(10, TimeUnit.SECONDS);
                long deadline = SystemClock.uptimeMillis() + 5000;
                while (SystemClock.uptimeMillis() < deadline) {
                    java.util.concurrent.atomic.AtomicBoolean done =
                            new java.util.concurrent.atomic.AtomicBoolean();
                    inst.runOnMainSync(() -> done.set(!subscriptionList.isRefreshingSubscription(url)));
                    if (done.get()) break;
                    SystemClock.sleep(50);
                }
                assertTrue(store.nodes().stream().anyMatch(n -> n.key.equals(feedKey)));
                inst.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK);
                inst.waitForIdleSync();
                response = serve(server, token, "200 OK", manual);
                click(home, "Test " + token);
                response.get(10, TimeUnit.SECONDS);
                deadline = SystemClock.uptimeMillis() + 5000;
                while (SystemClock.uptimeMillis() < deadline) {
                    java.util.concurrent.atomic.AtomicBoolean done =
                            new java.util.concurrent.atomic.AtomicBoolean();
                    inst.runOnMainSync(() -> done.set(!subscriptionList.isRefreshingSubscription(url)));
                    if (done.get()) break;
                    SystemClock.sleep(50);
                }
                assertFalse(store.nodes().stream().anyMatch(n -> n.key.equals(feedKey)));
                store.removeSubscription(url);
                assertTrue(store.nodes().stream().anyMatch(n -> n.key.equals(manualKey)));
            } finally {
                store.removeSubscription(url);
                store.removeNodes(manualKey);
                if (original != null) store.select(original.key);
                if (home != null) {
                    Activity last = home;
                    inst.runOnMainSync(last::finish);
                }
            }
        }
    }

    @Test
    public void editsExistingNodeFromInfoButtonPreservingAllFields() throws Exception {
        String token = UUID.randomUUID().toString();
        String initialName = "EditTest-" + token.substring(0, 8);
        String updatedName = "Edited-" + token.substring(0, 8);
        String link =
                "vless://"
                        + token
                        + "@127.0.0.1:19443?security=tls&type=ws&path=%2Fws-path&host=ws.example.org&sni=sni.example.org&fp=chrome&alpn=h2#"
                        + initialName;
        ProxyNode initial = ProxyNode.parse(link);
        String editedKey = null;
        try (NodeStore store = new NodeStore(ctx)) {
            ProxyNode original = store.selected();
            MainActivity home = null;
            try {
                store.importLinks(link);
                store.select(initial.key);
                try (ParcelFileDescriptor.AutoCloseInputStream in =
                        new ParcelFileDescriptor.AutoCloseInputStream(
                                inst.getUiAutomation()
                                        .executeShellCommand(
                                                "am start -W -f 0x10008000 -n"
                                                        + " dev.shadowicbm/.MainActivity"))) {
                    byte[] data = new byte[1024];
                    while (in.read(data) != -1) {}
                }
                home = await(MainActivity.class);
                click(home, ctx.getString(R.string.edit_node_desc, initialName));
                AddNodeActivity edit = await(AddNodeActivity.class);
                capture(edit, "edit");
                inst.runOnMainSync(
                        () -> {
                            View root = edit.findViewById(R.id.add_content);
                            assertEquals("127.0.0.1", ((EditText) root.findViewWithTag("address")).getText().toString());
                            assertEquals("19443", ((EditText) root.findViewWithTag("port")).getText().toString());
                            assertEquals(token, ((EditText) root.findViewWithTag("uuid")).getText().toString());
                            assertEquals("/ws-path", ((EditText) root.findViewWithTag("path")).getText().toString());
                            assertEquals("ws.example.org", ((EditText) root.findViewWithTag("host")).getText().toString());
                            assertEquals("sni.example.org", ((EditText) root.findViewWithTag("sni")).getText().toString());
                            assertEquals("chrome", ((EditText) root.findViewWithTag("fp")).getText().toString());
                            assertEquals("h2", ((EditText) root.findViewWithTag("alpn")).getText().toString());
                            assertEquals(initialName, ((EditText) root.findViewWithTag("name")).getText().toString());
                        });
                field(edit, "port", "19444");
                field(edit, "name", updatedName);
                save(edit);
                home = await(MainActivity.class);
                ProxyNode selected = store.selected();
                assertNotNull(selected);
                editedKey = selected.key;
                assertEquals(updatedName, selected.name);
                assertEquals(19444, selected.port);
                assertEquals("/ws-path", selected.toFields().get("path"));
                assertEquals("ws.example.org", selected.toFields().get("host"));
                assertEquals("sni.example.org", selected.toFields().get("sni"));
                assertEquals("chrome", selected.toFields().get("fp"));
                assertEquals("h2", selected.toFields().get("alpn"));
                assertNull(store.findNode(initial.key));
            } finally {
                store.removeNodes(initial.key);
                if (editedKey != null) store.removeNodes(editedKey);
                if (original != null) store.select(original.key);
                if (home != null) {
                    Activity last = home;
                    inst.runOnMainSync(last::finish);
                }
            }
        }
    }

    @Test
    public void sharesNodeViaUrlAndQrCodeFromEditScreen() throws Exception {
        String token = UUID.randomUUID().toString();
        String nodeName = "ShareTest-" + token.substring(0, 8);
        String link =
                "vless://"
                        + token
                        + "@127.0.0.1:19445?security=tls&type=tcp&sni=share.example.org#"
                        + nodeName;
        ProxyNode initial = ProxyNode.parse(link);
        try (NodeStore store = new NodeStore(ctx)) {
            ProxyNode original = store.selected();
            MainActivity home = null;
            AddNodeActivity edit = null;
            try {
                store.importLinks(link);
                store.select(initial.key);
                try (ParcelFileDescriptor.AutoCloseInputStream in =
                        new ParcelFileDescriptor.AutoCloseInputStream(
                                inst.getUiAutomation()
                                        .executeShellCommand(
                                                "am start -W -f 0x10008000 -n"
                                                        + " dev.shadowicbm/.MainActivity"))) {
                    byte[] data = new byte[1024];
                    while (in.read(data) != -1) {}
                }
                home = await(MainActivity.class);
                click(home, ctx.getString(R.string.edit_node_desc, nodeName));
                edit = await(AddNodeActivity.class);
                AddNodeActivity screen = edit;

                // Verify Share node row appears directly before Delete node row.
                inst.runOnMainSync(
                        () -> {
                            View root = screen.findViewById(R.id.add_content);
                            View shareText = find(root, ctx.getString(R.string.share_node));
                            View deleteText = find(root, ctx.getString(R.string.delete_node));
                            assertNotNull(shareText);
                            assertNotNull(deleteText);
                            View shareRow = (View) shareText.getParent();
                            View deleteRow = (View) deleteText.getParent();
                            ViewGroup group = (ViewGroup) shareRow.getParent();
                            assertSame(group, deleteRow.getParent());
                            assertTrue(group.indexOfChild(shareRow) < group.indexOfChild(deleteRow));
                        });

                // Open bottom sheet and test Cancel option.
                click(screen, ctx.getString(R.string.share_node));
                inst.waitForIdleSync();
                inst.runOnMainSync(
                        () -> {
                            assertNotNull(screen.activeDialog);
                            assertTrue(screen.activeDialog.isShowing());
                            View sheetRoot = screen.activeDialog.getWindow().getDecorView();
                            assertNotNull(find(sheetRoot, ctx.getString(R.string.share_option_url)));
                            assertNotNull(find(sheetRoot, ctx.getString(R.string.share_option_qr_code)));
                            View cancelBtn = find(sheetRoot, ctx.getString(R.string.cancel));
                            assertNotNull(cancelBtn);
                            assertTrue(cancelBtn.performClick());
                        });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> assertNull(screen.activeDialog));

                // Open bottom sheet and test URL option copies share URL to clipboard.
                click(screen, ctx.getString(R.string.share_node));
                inst.waitForIdleSync();
                inst.runOnMainSync(
                        () -> {
                            View sheetRoot = screen.activeDialog.getWindow().getDecorView();
                            View urlOption = find(sheetRoot, ctx.getString(R.string.share_option_url));
                            while (!urlOption.isClickable() && urlOption.getParent() instanceof View) {
                                urlOption = (View) urlOption.getParent();
                            }
                            assertTrue(urlOption.performClick());
                        });
                inst.waitForIdleSync();
                AtomicReference<String> copiedRef = new AtomicReference<>();
                long clipDeadline = SystemClock.uptimeMillis() + 3000;
                while (SystemClock.uptimeMillis() < clipDeadline && copiedRef.get() == null) {
                    inst.runOnMainSync(
                            () -> {
                                ClipboardManager cm =
                                        screen.getSystemService(ClipboardManager.class);
                                if (cm != null && cm.hasPrimaryClip()) {
                                    ClipData clip = cm.getPrimaryClip();
                                    if (clip != null && clip.getItemCount() > 0) {
                                        copiedRef.set(clip.getItemAt(0).coerceToText(screen).toString());
                                    }
                                }
                            });
                    if (copiedRef.get() == null) SystemClock.sleep(50);
                }
                String copied = copiedRef.get();
                assertNotNull("Expected share URL in clipboard", copied);
                ProxyNode parsed = ProxyNode.parse(copied);
                assertEquals(initial.key, parsed.key);
                assertEquals(nodeName, parsed.name);

                // Open bottom sheet and test QR code display page + Save to gallery.
                click(screen, ctx.getString(R.string.share_node));
                inst.waitForIdleSync();
                inst.runOnMainSync(
                        () -> {
                            View sheetRoot = screen.activeDialog.getWindow().getDecorView();
                            View qrOption = find(sheetRoot, ctx.getString(R.string.share_option_qr_code));
                            while (!qrOption.isClickable() && qrOption.getParent() instanceof View) {
                                qrOption = (View) qrOption.getParent();
                            }
                            assertTrue(qrOption.performClick());
                        });
                inst.waitForIdleSync();
                inst.runOnMainSync(
                        () -> {
                            assertNotNull(screen.activeDialog);
                            assertTrue(screen.activeDialog.isShowing());
                            View qrRoot = screen.activeDialog.getWindow().getDecorView();
                            View qrView = find(qrRoot, ctx.getString(R.string.share_qr_code_desc));
                            assertTrue(qrView instanceof ImageView);
                            assertTrue(((ImageView) qrView).getDrawable() instanceof BitmapDrawable);
                            Bitmap bmp = ((BitmapDrawable) ((ImageView) qrView).getDrawable()).getBitmap();
                            assertNotNull(bmp);
                            assertEquals(NodeShareQr.QR_SIZE_PX, bmp.getWidth());
                            View saveBtn = find(qrRoot, ctx.getString(R.string.save_to_gallery));
                            assertNotNull(saveBtn);
                            assertTrue(saveBtn.performClick());
                        });

                // Poll MediaStore until the saved QR PNG appears, then clean it up.
                Uri savedUri = null;
                long deadline = SystemClock.uptimeMillis() + 6000;
                String pattern = "ShadowICBM_" + nodeName + "_%";
                while (SystemClock.uptimeMillis() < deadline && savedUri == null) {
                    try (Cursor cursor =
                            ctx.getContentResolver()
                                    .query(
                                            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                                            new String[] {MediaStore.Images.Media._ID},
                                            MediaStore.Images.Media.DISPLAY_NAME + " LIKE ?",
                                            new String[] {pattern},
                                            null)) {
                        if (cursor != null && cursor.moveToFirst()) {
                            long id = cursor.getLong(0);
                            savedUri =
                                    Uri.withAppendedPath(
                                            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                                            String.valueOf(id));
                        }
                    }
                    if (savedUri == null) SystemClock.sleep(80);
                }
                assertNotNull("Expected QR PNG in MediaStore gallery", savedUri);
                ctx.getContentResolver().delete(savedUri, null, null);
            } finally {
                store.removeNodes(initial.key);
                if (original != null) store.select(original.key);
                if (edit != null) {
                    Activity lastEdit = edit;
                    inst.runOnMainSync(lastEdit::finish);
                }
                if (home != null) {
                    Activity last = home;
                    inst.runOnMainSync(last::finish);
                }
            }
        }
    }
}
