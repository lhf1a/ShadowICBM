package dev.shadowicbm;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import android.app.Instrumentation;
import android.content.Context;
import android.app.Activity;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.google.android.material.navigation.NavigationBarView;
import com.google.android.material.navigationrail.NavigationRailView;
import com.google.android.material.materialswitch.MaterialSwitch;
import java.io.File;
import java.io.FileOutputStream;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class NavigationDeviceTest {
    private final Instrumentation inst = InstrumentationRegistry.getInstrumentation();
    private final Context context = inst.getTargetContext();

    private String shell(String command) {
        ParcelFileDescriptor fd = inst.getUiAutomation().executeShellCommand(command);
        try (java.util.Scanner output = new java.util.Scanner(new ParcelFileDescriptor.AutoCloseInputStream(fd)).useDelimiter("\\A")) {
            return output.hasNext() ? output.next() : "";
        }
    }

    private MainActivity launch() {
        String result = shell("am start -W -f 0x10008000 -n dev.shadowicbm/.MainActivity");
        assertTrue(result, result.contains("Status: ok"));
        AtomicReference<MainActivity> foreground = new AtomicReference<>();
        for (int attempt = 0; attempt < 40; attempt++) {
            inst.runOnMainSync(() -> {
                for (Activity visible : ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED))
                    if (visible instanceof MainActivity) foreground.set((MainActivity)visible);
            });
            if (foreground.get() != null) return foreground.get();
            SystemClock.sleep(100);
        }
        throw new AssertionError("Unlock and wake the device for the foreground UI test");
    }

    @Test public void selectsNavigationAndPanesAtWindowBoundaries() {
        inst.runOnMainSync(() -> {
            for (int width : new int[]{599, 600, 839, 840}) {
                android.content.res.Configuration override = new android.content.res.Configuration();
                override.screenWidthDp = width;
                Context window = context.createConfigurationContext(override);
                Context themed = new androidx.appcompat.view.ContextThemeWrapper(window, R.style.Theme_ShadowIcbm);
                View page = android.view.LayoutInflater.from(themed).inflate(R.layout.activity_main, null);
                boolean rail = page.findViewById(R.id.navigation) instanceof NavigationRailView;
                android.widget.LinearLayout sections = page.findViewById(R.id.content);
                assertEquals("Navigation at " + width, width >= 600, rail);
                assertEquals("Panes at " + width, width >= 840,
                        sections.getOrientation() == android.widget.LinearLayout.HORIZONTAL);
            }
        });
    }

    @Test public void navigatesFourPagesAndReturnsHome() {
        int originalMode = androidx.appcompat.app.AppCompatDelegate.getDefaultNightMode();
        boolean dark = "true".equals(InstrumentationRegistry.getArguments().getString("captureDark"));
        boolean light = "true".equals(InstrumentationRegistry.getArguments().getString("captureLight"));
        if (dark || light) inst.runOnMainSync(() -> androidx.appcompat.app.AppCompatDelegate.setDefaultNightMode(
                dark ? androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_YES : androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_NO));
        MainActivity activity = launch();
        try {
            destination(activity, R.id.home_tab, context.getString(R.string.local_nodes), "home");
            destination(activity, R.id.config_tab, context.getString(R.string.test_rule), "config");
            inst.runOnMainSync(() -> {
                com.google.android.material.appbar.MaterialToolbar bar = activity.findViewById(R.id.topbar);
                assertEquals(1, bar.getMenu().size());
                assertEquals(context.getString(R.string.scan_config_qr), bar.getMenu().getItem(0).getTitle().toString());
            });
            try {
                android.content.pm.ActivityInfo scanInfo = context.getPackageManager().getActivityInfo(
                        new android.content.ComponentName(context, com.journeyapps.barcodescanner.CaptureActivity.class), 0);
                assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_PORTRAIT, scanInfo.screenOrientation);
            } catch (android.content.pm.PackageManager.NameNotFoundException e) {
                throw new AssertionError(e);
            }
            destination(activity, R.id.data_tab, context.getString(R.string.export_nodes), "data");
            destination(activity, R.id.settings_tab, context.getString(R.string.latency_test_method), "settings");
            shell("input keyevent KEYCODE_BACK");
            // On devices with predictive back, the callback follows the system animation.
            long deadline = SystemClock.uptimeMillis() + 3000;
            java.util.concurrent.atomic.AtomicBoolean atHome = new java.util.concurrent.atomic.AtomicBoolean();
            do {
                inst.runOnMainSync(() -> atHome.set(((NavigationBarView)activity.findViewById(R.id.navigation))
                        .getSelectedItemId() == R.id.home_tab));
                if (atHome.get()) break;
                SystemClock.sleep(32);
            } while (SystemClock.uptimeMillis() < deadline);
            inst.runOnMainSync(() -> {
                assertEquals(R.id.home_tab, ((NavigationBarView)activity.findViewById(R.id.navigation)).getSelectedItemId());
                assertTrue(activity.findViewById(R.id.node_section).performClick());
                assertEquals(
                        context.getString(R.string.state_collapsed),
                        activity.findViewById(R.id.node_section).getStateDescription());
            });
        } finally {
            inst.runOnMainSync(() -> {
                activity.finish();
                if (dark || light) androidx.appcompat.app.AppCompatDelegate.setDefaultNightMode(originalMode);
            });
        }
    }

    @Test public void animatesNodeGroupCollapseAndExpand() {
        MainActivity activity = launch();
        try {
            destination(activity, R.id.home_tab, context.getString(R.string.local_nodes), "home-group");
            AtomicReference<ViewGroup> headerRef = new AtomicReference<>();
            AtomicReference<ViewGroup> bodyRef = new AtomicReference<>();
            AtomicReference<View> arrowRef = new AtomicReference<>();
            inst.runOnMainSync(() -> {
                ViewGroup supporting = activity.findViewById(R.id.supporting_pane);
                assertNotNull(supporting);
                // Prefer the first collapsible section that actually has child rows; fallback to local_nodes.
                ViewGroup chosenHeader = activity.findViewById(R.id.node_section);
                ViewGroup chosenBody = null;
                for (int i = 0; i + 1 < supporting.getChildCount(); i++) {
                    View child = supporting.getChildAt(i);
                    View next = supporting.getChildAt(i + 1);
                    if (child instanceof ViewGroup && next instanceof ViewGroup
                            && child.isAccessibilityHeading() && next.getClass().getSimpleName().equals("CollapsibleLayout")) {
                        ViewGroup bodyGroup = (ViewGroup) next;
                        View inner = bodyGroup.getChildCount() > 0 ? bodyGroup.getChildAt(0) : null;
                        if (chosenBody == null || (inner instanceof ViewGroup && ((ViewGroup) inner).getChildCount() > 0)) {
                            chosenHeader = (ViewGroup) child;
                            chosenBody = bodyGroup;
                            if (inner instanceof ViewGroup && ((ViewGroup) inner).getChildCount() > 0) break;
                        }
                    }
                }
                assertNotNull("Expected a collapsible section header", chosenHeader);
                assertNotNull("Expected a collapsible section body", chosenBody);
                headerRef.set(chosenHeader);
                bodyRef.set(chosenBody);
                arrowRef.set(chosenHeader.getChildAt(chosenHeader.getChildCount() - 1));
                assertEquals(context.getString(R.string.state_expanded), chosenHeader.getStateDescription());
                assertEquals(View.VISIBLE, chosenBody.getVisibility());
                assertEquals(0f, arrowRef.get().getRotation(), 0.01f);
            });

            boolean rtl =
                    context.getResources().getConfiguration().getLayoutDirection()
                            == View.LAYOUT_DIRECTION_RTL;
            float collapsedDeg = GroupMotion.collapsedArrowRotation(rtl);

            // Collapse and wait for animation to settle.
            inst.runOnMainSync(() -> {
                assertTrue(headerRef.get().performClick());
                assertEquals(context.getString(R.string.state_collapsed), headerRef.get().getStateDescription());
            });
            SystemClock.sleep(500);
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                assertEquals(View.GONE, bodyRef.get().getVisibility());
                assertEquals(collapsedDeg, arrowRef.get().getRotation(), 0.5f);
            });

            // Expand, interrupt mid-flight to collapse, then expand again and verify clean settle.
            inst.runOnMainSync(() -> {
                assertTrue(headerRef.get().performClick());
                assertEquals(context.getString(R.string.state_expanded), headerRef.get().getStateDescription());
            });
            SystemClock.sleep(80);
            inst.runOnMainSync(() -> {
                assertTrue(headerRef.get().performClick());
                assertEquals(context.getString(R.string.state_collapsed), headerRef.get().getStateDescription());
            });
            SystemClock.sleep(80);
            inst.runOnMainSync(() -> {
                assertTrue(headerRef.get().performClick());
                assertEquals(context.getString(R.string.state_expanded), headerRef.get().getStateDescription());
            });
            SystemClock.sleep(550);
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                ViewGroup body = bodyRef.get();
                assertEquals(View.VISIBLE, body.getVisibility());
                assertEquals(0f, arrowRef.get().getRotation(), 0.5f);
                if (body.getChildCount() > 0) {
                    View inner = body.getChildAt(0);
                    assertEquals(1f, inner.getAlpha(), 0.01f);
                    assertEquals(0f, inner.getTranslationY(), 0.5f);
                }
            });
        } finally {
            inst.runOnMainSync(activity::finish);
        }
    }

    @Test public void longPressDeletesNodeLocalGroupNodesAndSubscriptionGroup() {
        String token = java.util.UUID.randomUUID().toString();
        String nameA = "LocalA-" + token;
        String nameB = "LocalB-" + token;
        String subName = "SubGroup-" + token;
        String subNodeName = "SubNode-" + token;
        String linkA = "socks5://127.0.0.1:19101#" + nameA;
        String linkB = "socks5://127.0.0.1:19102#" + nameB;
        String subNodeLink = "socks5://127.0.0.1:19103#" + subNodeName;
        String keyA = ProxyNode.parse(linkA).key;
        String keyB = ProxyNode.parse(linkB).key;
        String subNodeKey = ProxyNode.parse(subNodeLink).key;
        String subUrl = "https://127.0.0.1:19104/" + token;
        try (NodeStore store = new NodeStore(context)) {
            java.util.List<String[]> savedLocal = new java.util.ArrayList<>();
            try (android.database.Cursor c =
                    store.getReadableDatabase()
                            .rawQuery(
                                    "SELECT n.key, n.link FROM nodes n JOIN local_nodes l ON"
                                            + " n.key=l.node ORDER BY n.rowid",
                                    null)) {
                while (c.moveToNext()) savedLocal.add(new String[] {c.getString(0), c.getString(1)});
            }
            ProxyNode original = store.selected();
            MainActivity activity = null;
            try {
                store.importLinks(linkA + "\n" + linkB);
                store.saveSubscription(subUrl, subName, SubscriptionFeed.parse(subNodeLink), false);
                activity = launch();
                MainActivity home = activity;
                destination(home, R.id.home_tab, nameA, "home-long-press");

                // 1. Long-press individual node row -> Delete -> Confirm
                inst.runOnMainSync(() -> {
                    TextView nameView = label(home.findViewById(R.id.supporting_pane), nameA);
                    assertNotNull(nameView);
                    View row = clickableParent(nameView);
                    assertTrue(row.performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertNull(store.findNode(keyA));
                assertNotNull(store.findNode(keyB));
                assertNotNull(store.findNode(subNodeKey));

                // 2. Long-press local group header -> Delete -> Confirm
                inst.runOnMainSync(() -> {
                    View localHeader = home.findViewById(R.id.node_section);
                    assertNotNull(localHeader);
                    assertTrue(localHeader.performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertTrue(store.localNodes().isEmpty());
                assertNotNull(store.findNode(subNodeKey));
                assertTrue(store.subscriptions().stream().anyMatch(s -> s.url.equals(subUrl)));
                inst.runOnMainSync(() -> {
                    View localHeader = home.findViewById(R.id.node_section);
                    assertNotNull(localHeader);
                    assertTrue(localHeader.isShown());
                });

                // 3. Long-press subscription group header -> Delete -> Confirm
                inst.runOnMainSync(() -> {
                    TextView subTitle = label(home.findViewById(R.id.supporting_pane), subName);
                    assertNotNull(subTitle);
                    View subHeader = clickableParent(subTitle);
                    assertTrue(subHeader.performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertTrue(store.subscriptions().stream().noneMatch(s -> s.url.equals(subUrl)));
                assertNull(store.findNode(subNodeKey));
                inst.runOnMainSync(() -> assertNull(label(home.findViewById(R.id.supporting_pane), subName)));
            } finally {
                if (activity != null) {
                    MainActivity toFinish = activity;
                    inst.runOnMainSync(toFinish::finish);
                }
                store.removeNodes(keyA);
                store.removeNodes(keyB);
                store.removeSubscription(subUrl);
                if (!savedLocal.isEmpty()) {
                    android.database.sqlite.SQLiteDatabase db = store.getWritableDatabase();
                    db.beginTransaction();
                    try {
                        for (String[] row : savedLocal) {
                            android.content.ContentValues values = new android.content.ContentValues();
                            values.put("key", row[0]);
                            values.put("link", row[1]);
                            db.insertWithOnConflict(
                                    "nodes",
                                    null,
                                    values,
                                    android.database.sqlite.SQLiteDatabase.CONFLICT_IGNORE);
                            db.execSQL(
                                    "INSERT OR IGNORE INTO local_nodes VALUES (?)",
                                    new Object[] {row[0]});
                        }
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                }
                if (original != null && store.findNode(original.key) != null) {
                    store.getWritableDatabase()
                            .execSQL(
                                    "INSERT OR REPLACE INTO selection VALUES (1, ?)",
                                    new Object[] {original.key});
                }
            }
        }
    }

    @Test public void allowsDeletingInactiveNodeAndGroupWhileVpnBusyButBlocksActiveOnes() {
        assumeTrue("Disconnect the existing session first", !TunnelService.busy());
        String token = java.util.UUID.randomUUID().toString();
        String nameActive = "LocalActive-" + token;
        String nameIdle = "LocalIdle-" + token;
        String subIdleName = "SubIdle-" + token;
        String subActiveName = "SubActive-" + token;
        String subIdleNodeName = "SubIdleNode-" + token;
        String subActiveNodeName = "SubActiveNode-" + token;
        String linkActive = "socks5://127.0.0.1:19201#" + nameActive;
        String linkIdle = "socks5://127.0.0.1:19202#" + nameIdle;
        String subIdleLink = "socks5://127.0.0.1:19203#" + subIdleNodeName;
        String subActiveLink = "socks5://127.0.0.1:19204#" + subActiveNodeName;
        String keyLocalActive = ProxyNode.parse(linkActive).key;
        String keyLocalIdle = ProxyNode.parse(linkIdle).key;
        String keySubIdle = ProxyNode.parse(subIdleLink).key;
        String keySubActive = ProxyNode.parse(subActiveLink).key;
        String subIdleUrl = "https://127.0.0.1:19205/" + token;
        String subActiveUrl = "https://127.0.0.1:19206/" + token;
        try (NodeStore store = new NodeStore(context)) {
            java.util.List<String[]> savedLocal = new java.util.ArrayList<>();
            try (android.database.Cursor c =
                    store.getReadableDatabase()
                            .rawQuery(
                                    "SELECT n.key, n.link FROM nodes n JOIN local_nodes l ON"
                                            + " n.key=l.node ORDER BY n.rowid",
                                    null)) {
                while (c.moveToNext()) savedLocal.add(new String[] {c.getString(0), c.getString(1)});
            }
            ProxyNode original = store.selected();
            MainActivity activity = null;
            try {
                store.importLinks(linkActive + "\n" + linkIdle);
                store.saveSubscription(subIdleUrl, subIdleName, SubscriptionFeed.parse(subIdleLink), false);
                store.saveSubscription(subActiveUrl, subActiveName, SubscriptionFeed.parse(subActiveLink), false);
                store.select(keyLocalActive);
                inst.runOnMainSync(() -> {
                    TunnelService.activeNodeKey = keyLocalActive;
                    TunnelService.publish(TunnelService.Phase.CONNECTED, "42 ms");
                });
                activity = launch();
                MainActivity home = activity;
                destination(home, R.id.home_tab, nameActive, "home-busy-delete");

                // 1. Long-press active node -> blocked
                inst.runOnMainSync(() -> {
                    TextView nameView = label(home.findViewById(R.id.supporting_pane), nameActive);
                    assertNotNull(nameView);
                    assertTrue(clickableParent(nameView).performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> assertNull(home.activeDialog));
                assertNotNull(store.findNode(keyLocalActive));

                // 2. Long-press local group containing active node -> blocked
                inst.runOnMainSync(() -> {
                    View localHeader = home.findViewById(R.id.node_section);
                    assertNotNull(localHeader);
                    assertTrue(localHeader.performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> assertNull(home.activeDialog));
                assertNotNull(store.findNode(keyLocalIdle));

                // 3. Long-press inactive local node -> allowed and deleted without dropping VPN
                inst.runOnMainSync(() -> {
                    TextView nameView = label(home.findViewById(R.id.supporting_pane), nameIdle);
                    assertNotNull(nameView);
                    assertTrue(clickableParent(nameView).performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertNull(store.findNode(keyLocalIdle));
                assertNotNull(store.findNode(keyLocalActive));
                assertEquals(TunnelService.Phase.CONNECTED, TunnelService.phase);

                // 4. Long-press inactive subscription group -> allowed and deleted without dropping VPN
                inst.runOnMainSync(() -> {
                    TextView subTitle = label(home.findViewById(R.id.supporting_pane), subIdleName);
                    assertNotNull(subTitle);
                    assertTrue(clickableParent(subTitle).performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertTrue(store.subscriptions().stream().noneMatch(s -> s.url.equals(subIdleUrl)));
                assertNull(store.findNode(keySubIdle));
                assertEquals(TunnelService.Phase.CONNECTED, TunnelService.phase);

                // 5. Switch active node to subActiveNode -> subActive group blocked, local group now allowed
                store.select(keySubActive);
                inst.runOnMainSync(() -> {
                    TunnelService.activeNodeKey = keySubActive;
                    home.render();
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    TextView subTitle = label(home.findViewById(R.id.supporting_pane), subActiveName);
                    assertNotNull(subTitle);
                    assertTrue(clickableParent(subTitle).performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> assertNull(home.activeDialog));
                assertNotNull(store.findNode(keySubActive));

                inst.runOnMainSync(() -> {
                    View localHeader = home.findViewById(R.id.node_section);
                    assertNotNull(localHeader);
                    assertTrue(localHeader.performLongClick());
                    assertNotNull(home.activeMenu);
                    assertTrue(home.activeMenu.getMenu().performIdentifierAction(android.view.Menu.FIRST, 0));
                });
                inst.waitForIdleSync();
                inst.runOnMainSync(() -> {
                    assertNotNull(home.activeDialog);
                    assertTrue(home.activeDialog.isShowing());
                    assertTrue(home.activeDialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
                });
                inst.waitForIdleSync();
                assertTrue(store.localNodes().isEmpty());
                assertNotNull(store.findNode(keySubActive));
                assertEquals(TunnelService.Phase.CONNECTED, TunnelService.phase);
                inst.runOnMainSync(() -> {
                    View localHeader = home.findViewById(R.id.node_section);
                    assertNotNull(localHeader);
                    assertTrue(localHeader.isShown());
                });
            } finally {
                inst.runOnMainSync(() -> {
                    TunnelService.activeNodeKey = null;
                    TunnelService.publish(TunnelService.Phase.IDLE, "");
                });
                if (activity != null) {
                    MainActivity toFinish = activity;
                    inst.runOnMainSync(toFinish::finish);
                }
                store.removeNodes(keyLocalActive);
                store.removeNodes(keyLocalIdle);
                store.removeSubscription(subIdleUrl);
                store.removeSubscription(subActiveUrl);
                if (!savedLocal.isEmpty()) {
                    android.database.sqlite.SQLiteDatabase db = store.getWritableDatabase();
                    db.beginTransaction();
                    try {
                        for (String[] row : savedLocal) {
                            android.content.ContentValues values = new android.content.ContentValues();
                            values.put("key", row[0]);
                            values.put("link", row[1]);
                            db.insertWithOnConflict(
                                    "nodes",
                                    null,
                                    values,
                                    android.database.sqlite.SQLiteDatabase.CONFLICT_IGNORE);
                            db.execSQL(
                                    "INSERT OR IGNORE INTO local_nodes VALUES (?)",
                                    new Object[] {row[0]});
                        }
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                }
                if (original != null && store.findNode(original.key) != null) {
                    store.getWritableDatabase()
                            .execSQL(
                                    "INSERT OR REPLACE INTO selection VALUES (1, ?)",
                                    new Object[] {original.key});
                }
            }
        }
    }

    @Test public void animatesHeroCardHeightOnConnectAndDisconnect() {
        MainActivity activity = launch();
        try {
            destination(activity, R.id.home_tab, context.getString(R.string.local_nodes), "home-hero");
            AtomicReference<android.widget.FrameLayout> slotRef = new AtomicReference<>();
            int[] heights = new int[3];
            inst.runOnMainSync(() -> {
                ViewGroup primary = activity.findViewById(R.id.primary_pane);
                assertNotNull(primary);
                assertTrue(primary.getChildCount() > 0);
                assertTrue(primary.getChildAt(0) instanceof android.widget.FrameLayout);
                android.widget.FrameLayout slot = (android.widget.FrameLayout) primary.getChildAt(0);
                slotRef.set(slot);
                MaterialSwitch idleSwitch = new MaterialSwitch(activity);
                idleSwitch.setChecked(false);
                activity.list.connection(
                        slot,
                        ConnectionVisual.of(TunnelService.Phase.IDLE, false, false, ""),
                        "Test Node",
                        "VLESS · example.com:443",
                        idleSwitch,
                        null,
                        null);
            });
            SystemClock.sleep(360);
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                heights[0] = slotRef.get().getHeight();
                assertTrue("Idle hero card should have positive height", heights[0] > 0);

                MaterialSwitch connectedSwitch = new MaterialSwitch(activity);
                connectedSwitch.setChecked(true);
                activity.list.connection(
                        slotRef.get(),
                        ConnectionVisual.of(TunnelService.Phase.CONNECTED, false, false, "42 ms"),
                        "Test Node",
                        "VLESS · example.com:443",
                        connectedSwitch,
                        () -> {},
                        null);
            });
            SystemClock.sleep(420);
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                heights[1] = slotRef.get().getHeight();
                assertTrue(
                        "Connected hero card (" + heights[1] + ") should grow taller than idle (" + heights[0] + ")",
                        heights[1] > heights[0]);

                MaterialSwitch backIdleSwitch = new MaterialSwitch(activity);
                backIdleSwitch.setChecked(false);
                activity.list.connection(
                        slotRef.get(),
                        ConnectionVisual.of(TunnelService.Phase.IDLE, false, false, ""),
                        "Test Node",
                        "VLESS · example.com:443",
                        backIdleSwitch,
                        null,
                        null);
            });
            SystemClock.sleep(380);
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                heights[2] = slotRef.get().getHeight();
                assertEquals("Hero card should return to idle height after disconnect", heights[0], heights[2]);
            });
        } finally {
            inst.runOnMainSync(() -> {
                activity.render();
                activity.finish();
            });
        }
    }

    private void destination(MainActivity activity, int id, String marker, String filename) {
        inst.runOnMainSync(() -> ((NavigationBarView)activity.findViewById(R.id.navigation)).setSelectedItemId(id));
        long deadline = SystemClock.uptimeMillis() + 5000;
        java.util.concurrent.atomic.AtomicBoolean laidOut = new java.util.concurrent.atomic.AtomicBoolean();
        do {
            inst.waitForIdleSync();
            inst.runOnMainSync(() -> {
                TextView row = label(activity.findViewById(R.id.content), marker);
                laidOut.set(row != null && row.getWidth() > 0 && row.getHeight() > 0);
            });
            if (laidOut.get()) break;
            SystemClock.sleep(32);
        } while (SystemClock.uptimeMillis() < deadline);
        // Capture the checked icon together with its settled Material selection indicator.
        if ("true".equals(InstrumentationRegistry.getArguments().getString("capturePages"))) {
            SystemClock.sleep(500);
            inst.waitForIdleSync();
        }
        inst.runOnMainSync(() -> {
            View root = activity.findViewById(R.id.page);
            int width = activity.getResources().getConfiguration().screenWidthDp;
            assertEquals(width >= 600, activity.findViewById(R.id.navigation) instanceof NavigationRailView);
            View first = activity.findViewById(R.id.primary_pane);
            View second = activity.findViewById(R.id.supporting_pane);
            if (width >= 840) {
                assertEquals(first.getTop(), second.getTop());
                assertTrue(first.getRight() <= second.getLeft() || second.getRight() <= first.getLeft());
            } else {
                assertTrue(first.getBottom() <= second.getTop());
            }
            TextView entry = label(activity.findViewById(R.id.content), marker);
            assertNotNull(marker, entry);
            assertTrue(marker + " has been laid out on screen", entry.getWidth() > 0 && entry.getHeight() > 0);
            if (!"true".equals(InstrumentationRegistry.getArguments().getString("capturePages"))) return;
            assertTrue("Activity window has been measured", root.getWidth() > 0 && root.getHeight() > 0);
            Bitmap bitmap = Bitmap.createBitmap(root.getWidth(), root.getHeight(), Bitmap.Config.ARGB_8888);
            try (FileOutputStream file = new FileOutputStream(new File(context.getCacheDir(), "redesign-" + filename + ".png"))) {
                root.draw(new Canvas(bitmap));
                assertTrue(bitmap.compress(Bitmap.CompressFormat.PNG, 100, file));
            } catch (java.io.IOException e) { throw new AssertionError(e); }
            finally { bitmap.recycle(); }
        });
    }

    // Explicit opt-in. Uses the phone's existing selected node and Android VPN consent.
    @Test public void homeSwitchForwardsHttpsThroughSelectedNode() throws Exception {
        assumeTrue("Opt-in live node test", "true".equals(InstrumentationRegistry.getArguments().getString("testSelectedNode")));
        assumeTrue("Grant VPN consent on this phone first", VpnService.prepare(context) == null);
        try (NodeStore store = new NodeStore(context)) {
            assumeTrue("Select a node first", store.selected() != null);
            assumeTrue("Disconnect the existing session first", !TunnelService.busy());
            String prior = store.selected().key;
            MainActivity activity = launch();
            try {
                inst.runOnMainSync(() -> {
                    ((NavigationBarView)activity.findViewById(R.id.navigation)).setSelectedItemId(R.id.home_tab);
                    MaterialSwitch toggle = connectionSwitch(activity.findViewById(R.id.content));
                    assertNotNull(toggle);
                    toggle.performClick();
                });
                await(TunnelService.Phase.CONNECTED);
                // This request uses the shell UID, included in the system VPN.
                try (ParcelFileDescriptor pfd = inst.getUiAutomation().executeShellCommand(
                        "curl --noproxy '*' --max-time 15 -s -o /dev/null -w %{http_code} https://www.gstatic.com/generate_204");
                     java.io.InputStream response = new ParcelFileDescriptor.AutoCloseInputStream(pfd)) {
                    java.util.Scanner scanner = new java.util.Scanner(response).useDelimiter("\\A");
                    assertEquals("204", scanner.hasNext() ? scanner.next().trim() : "");
                }
            } finally {
                inst.runOnMainSync(() -> {
                    if (TunnelService.busy())
                        context.startService(new Intent(context, TunnelService.class).setAction(TunnelService.STOP));
                    activity.finish();
                });
                await(TunnelService.Phase.IDLE);
                assertEquals(prior, store.selected().key);
            }
        }
    }

    private void await(TunnelService.Phase phase) {
        long end = SystemClock.elapsedRealtime() + 48000;
        AtomicReference<TunnelService.Phase> observed = new AtomicReference<>();
        do {
            inst.runOnMainSync(() -> observed.set(TunnelService.phase));
            if (observed.get() == phase) return;
            SystemClock.sleep(150);
        } while (SystemClock.elapsedRealtime() < end);
        fail("Expected " + phase + ", got " + observed.get() + " · " + TunnelService.detail);
    }

    private static View clickableParent(View view) {
        View current = view;
        while (!current.isClickable() && current.getParent() instanceof View) {
            current = (View) current.getParent();
        }
        return current;
    }

    private static TextView label(View view, String text) {
        if (view instanceof TextView && text.contentEquals(((TextView)view).getText())) return (TextView)view;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup)view;
            for (int i = 0; i < group.getChildCount(); i++) {
                TextView found = label(group.getChildAt(i), text);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static MaterialSwitch connectionSwitch(View view) {
        if (view instanceof MaterialSwitch) return (MaterialSwitch)view;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup)view;
            for (int i = 0; i < group.getChildCount(); i++) {
                MaterialSwitch found = connectionSwitch(group.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
    }
}
