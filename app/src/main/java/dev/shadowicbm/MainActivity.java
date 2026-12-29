package dev.shadowicbm;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.HapticFeedbackConstants;
import android.view.MenuItem;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Toast;
import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.navigation.NavigationBarView;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.IntConsumer;

public final class MainActivity extends AppScreen {
    NodeStore store;
    PageList list;
    private LibraryPages library;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private LatencyViewModel latency;
    private final java.util.Map<String, java.util.List<android.widget.TextView>> latencyChips =
            new java.util.HashMap<>();
    private PageList.TileHandle latencyTile;
    private android.widget.FrameLayout heroHost;
    private TunnelTarget.ResolvedTarget heroTarget;
    private String selectedNodeKey;
    private String pendingNode;
    private String pendingNodeName;
    private String requestedNodeKey;
    private boolean startRequested;
    private final java.util.Set<String> collapsed = new java.util.LinkedHashSet<>();
    private final java.util.Set<String> sortedByLatency = new java.util.LinkedHashSet<>();
    private final java.util.Set<String> sortingPending = new java.util.LinkedHashSet<>();
    private final java.util.Set<String> refreshingSubs = new java.util.LinkedHashSet<>();
    private int tab = R.id.home_tab;
    private final Bundle positions = new Bundle();
    private MaterialToolbar toolbar;
    private NavigationBarView navigation;
    private LinearLayout content;
    private ScrollView scroll;
    androidx.appcompat.widget.PopupMenu activeMenu;
    androidx.appcompat.app.AlertDialog activeDialog;
    private final OnBackPressedCallback back = new OnBackPressedCallback(false) {
        @Override public void handleOnBackPressed() { navigation.setSelectedItemId(R.id.home_tab); }
    };
    private final Runnable onSession = () -> {
        if (startRequested) {
            String active = TunnelService.activeNodeKey;
            if (requestedNodeKey == null
                    || active == null
                    || requestedNodeKey.equals(active)
                    || !TunnelService.busy()) {
                startRequested = false;
                requestedNodeKey = null;
            }
        }
        if (tab == R.id.home_tab && heroHost != null) {
            renderHeroCard(heroTarget);
        } else {
            render();
        }
    };
    private final ActivityResultLauncher<Intent> consent = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == RESULT_OK) startVpn();
                else {
                    pendingNode = null;
                    TunnelService.publish(TunnelService.Phase.FAILED, getString(R.string.vpn_consent_cancelled));
                }
            });
    private final ActivityResultLauncher<String> notifications = registerForActivityResult(
            new ActivityResultContracts.RequestPermission(), granted -> { });
    private final ActivityResultLauncher<String> scanner = registerForActivityResult(new ScanActivity.Contract(), result -> {
        if (result.contents != null) {
            String text = result.contents;
            SubscriptionFeed.ScannedSubscription sub = SubscriptionFeed.parseScanLink(text);
            if (sub != null) {
                Intent add = new Intent(this, AddNodeActivity.class).putExtra("url", sub.url);
                if (!sub.name.isEmpty()) add.putExtra("name", sub.name);
                startActivity(add);
            } else {
                openImport(NodeLinks.unwrapScanLink(text));
            }
        }
        else if (result.missingCameraPermission)
            message(getString(R.string.scan_title), getString(R.string.scan_camera_permission_node));
    });
    private final ActivityResultLauncher<String> configScanner = registerForActivityResult(new ScanActivity.Contract(), result -> {
        if (result.contents != null) {
            handleConfigScan(result.contents);
        } else if (result.missingCameraPermission) {
            message(getString(R.string.scan_title), getString(R.string.scan_camera_permission_config));
        }
    });
    private final ActivityResultLauncher<String[]> configPicker = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::readConfig);
    private final ActivityResultLauncher<String> exportPicker = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("text/plain"), this::writeExport);
    private final ActivityResultLauncher<Intent> nodeEditor = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                    String editedKey = result.getData().getStringExtra("editedKey");
                    String updatedKey = result.getData().getStringExtra("updatedKey");
                    if (editedKey != null) latency.forget(editedKey);
                    if (updatedKey != null && !updatedKey.equals(editedKey)) {
                        latency.forget(updatedKey);
                        if (isConnectionInProgress() && isNodeInUse(editedKey)) {
                            TunnelTarget.ResolvedTarget activeTarget =
                                    store.resolveTarget(TunnelService.activeNodeKey);
                            if (activeTarget != null) {
                                switchToTarget(activeTarget);
                                return;
                            }
                            ProxyNode updated = store.findNode(updatedKey);
                            if (updated != null) {
                                store.select(updated.key);
                                switchToTarget(TunnelTarget.ResolvedTarget.ofNode(updated));
                                return;
                            }
                        }
                    }
                    render();
                }
            });

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        showLayout(R.layout.activity_main);
        store = new NodeStore(this);
        toolbar = findViewById(R.id.topbar);
        navigation = findViewById(R.id.navigation);
        content = findViewById(R.id.content);
        scroll = findViewById(R.id.scroll);
        list = new PageList(content);
        library = new LibraryPages(this);
        latency = new androidx.lifecycle.ViewModelProvider(this).get(LatencyViewModel.class);
        latency.updates.observe(this, this::applyLatencyUpdate);
        if (state != null) {
            tab = state.getInt("tab", tab);
            java.util.ArrayList<String> savedCollapsed = state.getStringArrayList("collapsed");
            if (savedCollapsed != null) collapsed.addAll(savedCollapsed);
            java.util.ArrayList<String> savedSorted = state.getStringArrayList("sorted");
            if (savedSorted != null) sortedByLatency.addAll(savedSorted);
            java.util.ArrayList<String> savedPendingSort = state.getStringArrayList("sortingPending");
            if (savedPendingSort != null && latency.progress.getValue() != null) {
                sortingPending.addAll(savedPendingSort);
            }
            pendingNode = state.getString("pendingNode");
            if (state.getBundle("positions") != null) positions.putAll(state.getBundle("positions"));
        }
        navigation.setSelectedItemId(tab);
        navigation.setOnItemSelectedListener(item -> {
            if (tab != item.getItemId()) {
                positions.putInt(String.valueOf(tab), scroll.getScrollY());
                tab = item.getItemId();
                feedback();
                render();
                restoreScroll();
            }
            return true;
        });
        navigation.setOnItemReselectedListener(item -> scroll.smoothScrollTo(0, 0));
        getOnBackPressedDispatcher().addCallback(this, back);
        restoreScroll();
        handleIncomingIntent(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        if (Intent.ACTION_VIEW.equals(intent.getAction()) && intent.getData() != null) {
            Uri data = intent.getData();
            intent.setData(null);
            if (GroupEditors.handleDeepLink(this, data)) return;
        }
        handleAutoConnect(intent);
    }

    void selectTab(int tabId) {
        if (tab != tabId && navigation != null) {
            navigation.setSelectedItemId(tabId);
        }
    }

    void runIo(Runnable task) {
        io.execute(task);
    }

    private void handleAutoConnect(Intent intent) {
        if (intent == null || !intent.getBooleanExtra(TunnelTileService.EXTRA_AUTO_CONNECT, false)) return;
        intent.removeExtra(TunnelTileService.EXTRA_AUTO_CONNECT);
        if (TunnelService.busy() || startRequested || pendingNode != null) return;
        TunnelTarget.ResolvedTarget selected = store.selectedTarget();
        if (selected != null) requestConnection(selected.key, selected.title);
    }

    private void restoreScroll() {
        final int dest = tab, y = positions.getInt(String.valueOf(tab));
        scroll.post(() -> { if (tab == dest) scroll.scrollTo(0, y); });
    }
    @Override protected void onStart() {
        super.onStart();
        TunnelService.listeners.add(onSession);
        render();
    }
    @Override protected void onResume() {
        super.onResume();
        if (tab == R.id.settings_tab) render();
    }
    void feedback() {
        if (store.preferences.getBoolean("haptics", true))
            content.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
    }
    void render() {
        if (isFinishing() || isDestroyed()) return;
        back.setEnabled(tab != R.id.home_tab);
        dismissActiveMenu();
        list.reset();
        latencyChips.clear();
        latencyTile = null;
        heroHost = null;
        heroTarget = null;
        toolbar.getMenu().clear();
        boolean home = tab == R.id.home_tab;
        toolbar.setTitle(home ? getString(R.string.app_name) : navigation.getMenu().findItem(tab).getTitle());
        toolbar.setTitleMarginStart(home ? list.dp(8) : 0);
        if (home) {
            android.graphics.drawable.Drawable logo = getDrawable(R.drawable.ic_icbm).mutate();
            logo.setTint(list.color(androidx.appcompat.R.attr.colorPrimary));
            toolbar.setLogo(logo);
            toolbarAction(getString(R.string.scan_node_qr), R.drawable.ic_scan, () -> {
                if (getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY))
                    scanner.launch(getString(R.string.scan_node_prompt));
                else message(getString(R.string.scan_title), getString(R.string.scan_no_camera_node));
            });
            toolbarAction(getString(R.string.add_node), R.drawable.ic_add, this::openAdd);
        } else {
            toolbar.setLogo(null);
            if (tab == R.id.config_tab) {
                toolbarAction(getString(R.string.scan_config_qr), R.drawable.ic_scan, () -> {
                    if (!canChangeTunnel()) return;
                    if (getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
                        configScanner.launch(getString(R.string.scan_config_prompt));
                    } else {
                        message(getString(R.string.scan_title), getString(R.string.scan_no_camera_config));
                    }
                });
            }
        }
        if (home) home();
        else if (tab == R.id.config_tab) library.configs();
        else if (tab == R.id.data_tab) library.data();
        else library.settings();
    }

    private void toolbarAction(String title, int icon, Runnable action) {
        MenuItem item = toolbar.getMenu().add(title).setIcon(icon);
        item.setIconTintList(android.content.res.ColorStateList.valueOf(list.color(com.google.android.material.R.attr.colorOnSurface)));
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        item.setOnMenuItemClickListener(ignored -> { action.run(); return true; });
    }

    static String routeLabel(android.content.Context context, String mode) {
        if (RouteProfile.PROXY.equals(mode)) return context.getString(R.string.route_proxy);
        if (RouteProfile.DIRECT.equals(mode)) return context.getString(R.string.route_direct);
        return context.getString(R.string.route_config);
    }

    private void home() {
        TunnelTarget.ResolvedTarget selected = store.selectedTarget();
        selectedNodeKey = selected == null ? null : selected.key;
        heroTarget = selected;
        heroHost = list.connectionSlot();
        renderHeroCard(selected);

        String mode = store.preferences.getString("route", RouteProfile.CONFIG);
        String modeLabel = routeLabel(this, mode);
        String progress = latency.progress.getValue();
        String method = store.preferences.getString("method", "TCP");
        latencyTile =
                list.quickTiles(
                        R.drawable.ic_routes,
                        getString(R.string.global_routing),
                        modeLabel,
                        () -> {
                            if (!canChangeTunnel()) return;
                            String[] modes = {RouteProfile.CONFIG, RouteProfile.PROXY, RouteProfile.DIRECT};
                            String[] labels = {
                                getString(R.string.route_config),
                                getString(R.string.route_proxy),
                                getString(R.string.route_direct)
                            };
                            choose(
                                    getString(R.string.global_routing),
                                    labels,
                                    modeLabel,
                                    i -> {
                                        if (canChangeTunnel())
                                            store.preferences.edit().putString("route", modes[i]).apply();
                                        render();
                                    });
                        },
                        R.drawable.ic_timer,
                        getString(R.string.connectivity_test),
                        progress != null ? progress : method,
                        progress != null,
                        () -> testNodes(store.nodes()));

        List<TunnelTarget.Balancer> balancers = store.balancers();
        List<TunnelTarget.ProxyChain> chains = store.proxyChains();
        list.quickTiles(
                R.drawable.ic_pulse,
                getString(R.string.balancers),
                balancers.isEmpty()
                        ? getString(R.string.balancer_tile_empty)
                        : getString(R.string.balancer_tile_count, balancers.size()),
                () -> GroupEditors.showBalancerEditor(this, null),
                R.drawable.ic_link,
                getString(R.string.proxy_chains),
                chains.isEmpty()
                        ? getString(R.string.proxy_chain_tile_empty)
                        : getString(R.string.proxy_chain_tile_count, chains.size()),
                false,
                () -> GroupEditors.showProxyChainEditor(this, null));

        list.supportingPane();

        if (!balancers.isEmpty()) {
            boolean balExpanded = !collapsed.contains("balancers");
            View addBal =
                    list.action(
                            R.drawable.ic_add,
                            getString(R.string.balancer_create),
                            () -> GroupEditors.showBalancerEditor(this, null));
            list.sectionHeading(
                    View.NO_ID,
                    getString(R.string.balancers),
                    balancers.size(),
                    balExpanded,
                    expanded -> onGroupToggled("balancers", expanded),
                    addBal);
            for (TunnelTarget.Balancer bal : balancers) renderBalancerRow(bal, selectedNodeKey);
        }

        if (!chains.isEmpty()) {
            boolean chainExpanded = !collapsed.contains("chains");
            View addChain =
                    list.action(
                            R.drawable.ic_add,
                            getString(R.string.proxy_chain_create),
                            () -> GroupEditors.showProxyChainEditor(this, null));
            list.sectionHeading(
                    View.NO_ID,
                    getString(R.string.proxy_chains),
                    chains.size(),
                    chainExpanded,
                    expanded -> onGroupToggled("chains", expanded),
                    addChain);
            for (TunnelTarget.ProxyChain chain : chains) renderChainRow(chain, selectedNodeKey);
        }

        List<ProxyNode> local = store.localNodes();
        List<NodeStore.Subscription> subscriptions = store.subscriptions();
        boolean localExpanded = !collapsed.contains("local");
        String localTitle = getString(R.string.local_nodes);
        View localSort = local.size() > 1 ? sortButton("local", localTitle) : null;
        PageList.SectionHandle localSection =
                list.sectionHeading(
                        R.id.node_section,
                        localTitle,
                        local.size(),
                        localExpanded,
                        expanded -> onGroupToggled("local", expanded),
                        localSort);
        attachDeleteLongPress(localSection.header(), () -> confirmDeleteLocalGroup(localTitle));
        if (local.isEmpty() && subscriptions.isEmpty()) {
            list.link(R.drawable.ic_add, getString(R.string.add_first_node), null, this::openAdd);
        } else if (!local.isEmpty()) {
            for (ProxyNode node : ordered("local", local)) renderNodeRow(node, selectedNodeKey);
        }
        for (NodeStore.Subscription sub : subscriptions) {
            List<ProxyNode> groupNodes = store.subscriptionNodes(sub.url);
            if (groupNodes.isEmpty()) continue;
            boolean subExpanded = !collapsed.contains(sub.url);
            View sort = groupNodes.size() > 1 ? sortButton(sub.url, sub.label()) : null;
            View refresh =
                    sub.isRemote()
                            ? (refreshingSubs.contains(sub.url)
                                    ? list.loadingAction(
                                            getString(R.string.refreshing_subscription_desc, sub.label()),
                                            null)
                                    : list.action(
                                            R.drawable.ic_refresh,
                                            getString(R.string.refresh_subscription_desc, sub.label()),
                                            () -> refreshSubscription(sub)))
                            : null;
            PageList.SectionHandle subSection =
                    list.sectionHeading(
                            View.NO_ID,
                            sub.label(),
                            groupNodes.size(),
                            subExpanded,
                            expanded -> onGroupToggled(sub.url, expanded),
                            sort,
                            refresh);
            attachDeleteLongPress(subSection.header(), () -> confirmDeleteSubscriptionGroup(sub));
            for (ProxyNode node : ordered(sub.url, groupNodes)) renderNodeRow(node, selectedNodeKey);
        }
    }

    boolean isRefreshingSubscription(String url) {
        return refreshingSubs.contains(url);
    }

    void refreshSubscription(NodeStore.Subscription sub) {
        if (sub == null || !sub.isRemote() || refreshingSubs.contains(sub.url)) return;
        refreshingSubs.add(sub.url);
        feedback();
        render();
        io.execute(
                () -> {
                    try {
                        SubscriptionFeed feed = SubscriptionFeed.fetch(getApplicationContext(), sub.url);
                        runOnUiThread(
                                () -> {
                                    if (!refreshingSubs.remove(sub.url)) return;
                                    if (isDestroyed() || isFinishing()) return;
                                    try {
                                        String prevActiveKey = TunnelService.activeNodeKey;
                                        String prevActiveName = TunnelService.nodeName;
                                        boolean wasConnected = isConnectionInProgress();
                                        int count =
                                                store.saveSubscription(
                                                        sub.url,
                                                        sub.name,
                                                        feed,
                                                        false);
                                        sortingPending.clear();
                                        latency.clear();
                                        String toastText =
                                                feed.skipped > 0
                                                        ? getString(
                                                                R.string.subscription_updated_nodes_skipped,
                                                                sub.label(),
                                                                count,
                                                                feed.skipped)
                                                        : getString(
                                                                R.string.subscription_updated_nodes,
                                                                sub.label(),
                                                                count);
                                        toast(toastText);
                                        if (wasConnected
                                                && prevActiveKey != null
                                                && store.findNode(prevActiveKey) == null) {
                                            ProxyNode replacement = null;
                                            if (prevActiveName != null && !prevActiveName.isEmpty()) {
                                                for (ProxyNode candidate : store.subscriptionNodes(sub.url)) {
                                                    if (prevActiveName.equals(candidate.name)) {
                                                        replacement = candidate;
                                                        break;
                                                    }
                                                }
                                            }
                                            if (replacement != null) {
                                                store.select(replacement.key);
                                                switchToNode(replacement);
                                                return;
                                            }
                                            startService(
                                                    new Intent(this, TunnelService.class)
                                                            .setAction(TunnelService.STOP));
                                        }
                                        render();
                                    } catch (RuntimeException e) {
                                        render();
                                        String msg = e.getMessage();
                                        message(
                                                getString(R.string.update_failed_title),
                                                msg == null || msg.isEmpty()
                                                        ? getString(R.string.subscription_save_failed)
                                                        : msg);
                                    }
                                });
                    } catch (IOException | RuntimeException e) {
                        String msg = e.getMessage();
                        runOnUiThread(
                                () -> {
                                    if (!refreshingSubs.remove(sub.url)) return;
                                    if (isDestroyed() || isFinishing()) return;
                                    render();
                                    message(
                                            getString(R.string.update_failed_title),
                                            msg == null || msg.isEmpty()
                                                    ? getString(R.string.subscription_fetch_failed)
                                                    : msg);
                                });
                    }
                });
    }

    private View sortButton(String groupKey, String label) {
        if (sortingPending.contains(groupKey)) {
            return list.loadingAction(
                    getString(R.string.sort_latency_testing_desc, label),
                    () -> toggleLatencySort(groupKey));
        }
        boolean active = sortedByLatency.contains(groupKey);
        return list.toggleAction(
                R.drawable.ic_sort,
                getString(
                        active
                                ? R.string.sort_latency_cancel_desc
                                : R.string.sort_latency_asc_desc,
                        label),
                active,
                () -> toggleLatencySort(groupKey));
    }

    private void toggleLatencySort(String groupKey) {
        if (sortedByLatency.remove(groupKey)) {
            sortingPending.remove(groupKey);
            feedback();
            render();
            return;
        }
        sortedByLatency.add(groupKey);
        feedback();
        List<ProxyNode> groupNodes =
                "local".equals(groupKey)
                        ? store.localNodes()
                        : store.subscriptionNodes(groupKey);
        boolean hasAnyReading = false;
        for (ProxyNode node : groupNodes) {
            if (latency.result(node.key) != null) {
                hasAnyReading = true;
                break;
            }
        }
        if (!hasAnyReading) {
            sortingPending.add(groupKey);
            if (latency.progress.getValue() == null) {
                testNodes(store.nodes());
            }
        }
        render();
    }

    private List<ProxyNode> ordered(String groupKey, List<ProxyNode> nodes) {
        if (!sortedByLatency.contains(groupKey) || nodes.size() <= 1) return nodes;
        List<ProxyNode> copy = new java.util.ArrayList<>(nodes);
        copy.sort(java.util.Comparator.comparingLong(n -> LatencyBand.sortKey(latency.result(n.key))));
        return copy;
    }

    private void onGroupToggled(String key, boolean expanded) {
        if (expanded) collapsed.remove(key);
        else collapsed.add(key);
        feedback();
    }

    private void renderBalancerRow(TunnelTarget.Balancer bal, String selectedKey) {
        String key = bal.key();
        boolean active = key.equals(selectedKey);
        List<ProxyNode> members = store.resolveBalancerMembers(bal);
        String subtitle =
                GroupEditors.strategyLabel(this, bal.strategy)
                        + " · "
                        + getString(R.string.balancer_members_count, members.size());
        if (active
                && key.equals(TunnelService.activeNodeKey)
                && !TunnelService.activeSubNodeName.isEmpty()) {
            subtitle =
                    GroupEditors.strategyLabel(this, bal.strategy)
                            + " · "
                            + TunnelService.activeSubNodeName;
        }
        View edit =
                list.action(
                        R.drawable.ic_edit,
                        getString(R.string.edit_node_desc, bal.name),
                        active,
                        () -> GroupEditors.showBalancerEditor(this, bal));
        LinearLayout row =
                list.selectableRow(
                        active ? R.drawable.ic_check : R.drawable.ic_pulse,
                        bal.name,
                        subtitle,
                        null,
                        edit,
                        active,
                        () -> selectAndMaybeSwitch(TunnelTarget.ResolvedTarget.ofBalancer(bal, members), active));
        row.setStateDescription(getString(active ? R.string.state_selected : R.string.state_unselected));
        attachDeleteLongPress(row, () -> confirmDeleteBalancer(bal));
    }

    private void renderChainRow(TunnelTarget.ProxyChain chain, String selectedKey) {
        String key = chain.key();
        boolean active = key.equals(selectedKey);
        List<ProxyNode> hops = store.resolveChainHops(chain.hopKeys);
        String subtitle = chainSubtitle(chain, hops);
        View edit =
                list.action(
                        R.drawable.ic_edit,
                        getString(R.string.edit_node_desc, chain.name),
                        active,
                        () -> GroupEditors.showProxyChainEditor(this, chain));
        LinearLayout row =
                list.selectableRow(
                        active ? R.drawable.ic_check : R.drawable.ic_link,
                        chain.name.isEmpty() ? subtitle : chain.name,
                        subtitle,
                        null,
                        edit,
                        active,
                        () -> selectAndMaybeSwitch(TunnelTarget.ResolvedTarget.ofChain(chain, hops), active));
        row.setStateDescription(getString(active ? R.string.state_selected : R.string.state_unselected));
        attachDeleteLongPress(row, () -> confirmDeleteProxyChain(chain));
    }

    private String chainSubtitle(TunnelTarget.ProxyChain chain, List<ProxyNode> hops) {
        String summary = chain.summary(hops);
        if (!summary.isEmpty() && !summary.equals(chain.name)) return summary;
        int count = hops.isEmpty() ? chain.hopKeys.size() : hops.size();
        String hopsLabel = getString(R.string.proxy_chain_hops_count, count);
        if (hops.isEmpty()) return hopsLabel;
        StringBuilder protos = new StringBuilder();
        for (int i = 0; i < hops.size(); i++) {
            if (i > 0) protos.append(" → ");
            protos.append(hops.get(i).protocol);
        }
        return hopsLabel + " · " + protos;
    }

    private void selectAndMaybeSwitch(TunnelTarget.ResolvedTarget target, boolean active) {
        if (active && isNodeInUse(target.key)) return;
        boolean shouldSwitch = isConnectionInProgress();
        store.selectKey(target.key);
        feedback();
        if (shouldSwitch) {
            switchToTarget(target);
        } else {
            if (TunnelService.phase != TunnelService.Phase.STOPPING) {
                TunnelService.publish(TunnelService.Phase.IDLE, "");
            }
            render();
        }
    }

    private void renderNodeRow(ProxyNode node, String selectedKey) {
        boolean active = node.key.equals(selectedKey);
        View edit = list.action(R.drawable.ic_edit, getString(R.string.edit_node_desc, node.name), active, () -> nodeInfo(node));
        LinearLayout row =
                list.selectableRow(
                        active ? R.drawable.ic_check : AddNodeActivity.typeIcon(node.protocol),
                        displayName(node),
                        node.description(),
                        latency.result(node.key),
                        edit,
                        active,
                        () -> selectAndMaybeSwitch(TunnelTarget.ResolvedTarget.ofNode(node), active));
        android.widget.TextView chip = list.lastValueChip();
        if (chip != null) {
            latencyChips.computeIfAbsent(node.key, k -> new java.util.ArrayList<>()).add(chip);
        }
        row.setStateDescription(getString(active ? R.string.state_selected : R.string.state_unselected));
        attachDeleteLongPress(row, () -> confirmDeleteNode(node));
    }

    void confirmDeleteBalancer(TunnelTarget.Balancer bal) {
        if (!canDeleteNode(bal.key())) return;
        confirm(
                getString(R.string.balancer_delete_title),
                bal.name,
                getString(R.string.delete),
                () -> {
                    if (!canDeleteNode(bal.key())) return;
                    store.removeBalancer(bal.id);
                    syncTunnelAfterNodeRemoval();
                    feedback();
                    toast(getString(R.string.balancer_deleted));
                    render();
                });
    }

    void confirmDeleteProxyChain(TunnelTarget.ProxyChain chain) {
        if (!canDeleteNode(chain.key())) return;
        confirm(
                getString(R.string.proxy_chain_delete_title),
                chain.name,
                getString(R.string.delete),
                () -> {
                    if (!canDeleteNode(chain.key())) return;
                    store.removeProxyChain(chain.id);
                    syncTunnelAfterNodeRemoval();
                    feedback();
                    toast(getString(R.string.proxy_chain_deleted));
                    render();
                });
    }

    private void attachDeleteLongPress(View target, Runnable onDelete) {
        target.setHapticFeedbackEnabled(store.preferences.getBoolean("haptics", true));
        target.setOnLongClickListener(v -> {
            showDeleteMenu(v, onDelete);
            return true;
        });
    }

    private void showDeleteMenu(View anchor, Runnable onDelete) {
        dismissActiveMenu();
        androidx.appcompat.widget.PopupMenu popup =
                new androidx.appcompat.widget.PopupMenu(this, anchor, android.view.Gravity.END);
        int errorColor = list.color(androidx.appcompat.R.attr.colorError);
        android.text.SpannableString label =
                new android.text.SpannableString(getString(R.string.delete));
        label.setSpan(
                new android.text.style.ForegroundColorSpan(errorColor),
                0,
                label.length(),
                android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        MenuItem item =
                popup.getMenu()
                        .add(
                                android.view.Menu.NONE,
                                android.view.Menu.FIRST,
                                android.view.Menu.NONE,
                                label);
        android.graphics.drawable.Drawable icon = getDrawable(R.drawable.ic_trash);
        if (icon != null) {
            icon = icon.mutate();
            icon.setTint(errorColor);
            item.setIcon(icon);
        }
        popup.setForceShowIcon(true);
        popup.setOnMenuItemClickListener(
                ignored -> {
                    onDelete.run();
                    return true;
                });
        popup.setOnDismissListener(
                d -> {
                    if (activeMenu == d) activeMenu = null;
                });
        activeMenu = popup;
        popup.show();
    }

    private void dismissActiveMenu() {
        if (activeMenu != null) {
            androidx.appcompat.widget.PopupMenu menu = activeMenu;
            activeMenu = null;
            menu.dismiss();
        }
    }

    private void dismissActiveDialog() {
        if (activeDialog != null) {
            androidx.appcompat.app.AlertDialog dialog = activeDialog;
            activeDialog = null;
            if (dialog.isShowing()) dialog.dismiss();
        }
    }

    private boolean isTunnelActive() {
        return TunnelService.busy() || startRequested || pendingNode != null;
    }

    boolean isConnectionInProgress() {
        return TunnelService.hasActiveConnection() || startRequested || pendingNode != null;
    }

    void switchToTarget(TunnelTarget.ResolvedTarget target) {
        pendingNode = target.key;
        pendingNodeName = target.title;
        render();
        requestConnection(target.key, target.title);
    }

    private void switchToNode(ProxyNode node) {
        switchToTarget(TunnelTarget.ResolvedTarget.ofNode(node));
    }

    boolean isNodeInUse(String key) {
        if (key == null || !isTunnelActive()) return false;
        if (key.equals(pendingNode)) return true;
        if (key.equals(TunnelService.activeNodeKey)) return true;
        if (TunnelService.activeNodeKey != null
                && (TunnelTarget.isChainKey(TunnelService.activeNodeKey)
                        || TunnelTarget.isBalancerKey(TunnelService.activeNodeKey))) {
            TunnelTarget.ResolvedTarget activeTarget =
                    store.resolveTarget(TunnelService.activeNodeKey);
            if (activeTarget != null && activeTarget.usesNodeKey(key)) return true;
        }
        if (startRequested || TunnelService.activeNodeKey == null) {
            String selKey = store.selectedKey();
            if (key.equals(selKey)) return true;
            if (key.equals(selectedNodeKey)) return true;
        }
        return false;
    }

    private boolean isGroupInUse(List<ProxyNode> groupNodes) {
        if (!isTunnelActive()) return false;
        for (ProxyNode node : groupNodes) {
            if (isNodeInUse(node.key)) return true;
        }
        return false;
    }

    boolean canDeleteNode(String key) {
        if (!isNodeInUse(key)) return true;
        toast(getString(R.string.disconnect_vpn_first));
        return false;
    }

    boolean canDeleteLocalGroup() {
        if (!isGroupInUse(store.localNodes())) return true;
        toast(getString(R.string.disconnect_vpn_first));
        return false;
    }

    boolean canDeleteSubscription(String url) {
        if (!isGroupInUse(store.subscriptionNodes(url))) return true;
        toast(getString(R.string.disconnect_vpn_first));
        return false;
    }

    private void confirmDeleteNode(ProxyNode node) {
        if (!canDeleteNode(node.key)) return;
        confirm(
                getString(R.string.delete_node_title),
                displayName(node),
                getString(R.string.delete),
                () -> deleteNode(node));
    }

    private void deleteNode(ProxyNode node) {
        if (!canDeleteNode(node.key)) return;
        store.removeNodes(node.key);
        if (store.nodes().isEmpty()) {
            latency.clear();
        } else {
            latency.forget(node.key);
        }
        syncTunnelAfterNodeRemoval();
        feedback();
        toast(getString(R.string.node_deleted));
        render();
    }

    private void confirmDeleteLocalGroup(String title) {
        if (!canDeleteLocalGroup()) return;
        confirm(
                getString(R.string.delete_node_group_title),
                getString(R.string.delete_node_group_message, title),
                getString(R.string.delete),
                this::deleteLocalGroup);
    }

    private void deleteLocalGroup() {
        if (!canDeleteLocalGroup()) return;
        List<ProxyNode> removed = store.localNodes();
        store.removeLocalNodes();
        collapsed.remove("local");
        sortedByLatency.remove("local");
        sortingPending.remove("local");
        pruneLatencyAfterRemoval(removed);
        syncTunnelAfterNodeRemoval();
        feedback();
        render();
    }

    private void confirmDeleteSubscriptionGroup(NodeStore.Subscription sub) {
        if (!canDeleteSubscription(sub.url)) return;
        confirm(
                getString(R.string.delete_node_group_title),
                getString(R.string.delete_node_group_message, sub.label()),
                getString(R.string.delete),
                () -> deleteSubscription(sub.url));
    }

    void deleteSubscription(String url) {
        if (!canDeleteSubscription(url)) return;
        List<ProxyNode> removed = store.subscriptionNodes(url);
        store.removeSubscription(url);
        refreshingSubs.remove(url);
        collapsed.remove(url);
        sortedByLatency.remove(url);
        sortingPending.remove(url);
        pruneLatencyAfterRemoval(removed);
        syncTunnelAfterNodeRemoval();
        feedback();
        render();
    }

    private void pruneLatencyAfterRemoval(List<ProxyNode> removed) {
        if (store.nodes().isEmpty()) {
            latency.clear();
            return;
        }
        for (ProxyNode node : removed) {
            if (store.findNode(node.key) == null) {
                latency.forget(node.key);
            }
        }
    }

    private void syncTunnelAfterNodeRemoval() {
        if (isTunnelActive()) return;
        String nextSelected = store.selectedKey();
        if ((selectedNodeKey != null
                        && (nextSelected == null || !selectedNodeKey.equals(nextSelected)))
                || nextSelected == null) {
            TunnelService.publish(TunnelService.Phase.IDLE, "");
        }
    }

    private void applyLatencyUpdate(LatencyViewModel.Event event) {
        if (event == null || tab != R.id.home_tab || isFinishing() || isDestroyed()) return;
        String method = store.preferences.getString("method", "TCP");
        if (latencyTile != null) {
            boolean busy = event.progress != null;
            latencyTile.update(busy ? event.progress : method, busy);
        }
        if (event.reset) {
            boolean wasPending = !sortingPending.isEmpty();
            if (event.progress == null) sortingPending.clear();
            for (java.util.List<android.widget.TextView> chips : latencyChips.values()) {
                for (android.widget.TextView chip : chips) {
                    list.updateValueChip(chip, null, false);
                }
            }
            if (wasPending && event.progress == null) render();
            return;
        }
        if (event.key != null) {
            java.util.List<android.widget.TextView> chips = latencyChips.get(event.key);
            if (chips != null) {
                boolean active = event.key.equals(selectedNodeKey);
                for (android.widget.TextView chip : chips) {
                    list.updateValueChip(chip, event.reading, active);
                }
            }
            if (event.progress == null) {
                boolean hadPending = !sortingPending.isEmpty();
                sortingPending.clear();
                if (hadPending || !sortedByLatency.isEmpty()) {
                    render();
                }
            }
        }
    }

    private static String displayName(ProxyNode node) {
        return node.name.equals(node.address) ? node.endpoint() : node.name;
    }

    private void nodeInfo(ProxyNode node) {
        nodeEditor.launch(new Intent(this, AddNodeActivity.class).putExtra("nodeKey", node.key));
    }

    void clearLatency() {
        latency.clear();
        render();
    }

    private void testNodes(List<ProxyNode> nodes) {
        if (nodes.isEmpty()) { openAdd(); return; }
        latency.measure(nodes, "HTTPS".equals(store.preferences.getString("method", "TCP")));
    }

    private void renderHeroCard(TunnelTarget.ResolvedTarget selected) {
        if (heroHost == null || isFinishing() || isDestroyed()) return;
        ConnectionVisual visual =
                ConnectionVisual.of(
                        TunnelService.phase,
                        pendingNode != null,
                        startRequested,
                        TunnelService.detail);
        MaterialSwitch toggle = new MaterialSwitch(this);
        toggle.setChecked(TunnelService.busy() || startRequested);
        toggle.setContentDescription(
                selected == null
                        ? getString(R.string.import_node)
                        : getString(
                                TunnelService.busy()
                                        ? R.string.vpn_switch_disconnect_desc
                                        : R.string.vpn_switch_connect_desc,
                                getString(visual.accessibilityStateRes)));
        toggle.setEnabled(
                pendingNode == null
                        && !startRequested
                        && (TunnelService.phase != TunnelService.Phase.STOPPING
                                || TunnelService.switchingNode));
        Runnable connect = () -> {
            if (!toggle.isEnabled()) return;
            feedback();
            if (TunnelService.busy())
                startService(new Intent(this, TunnelService.class).setAction(TunnelService.STOP));
            else if (selected == null) {
                toggle.setChecked(false);
                openAdd();
            } else requestConnection(selected.key, selected.title);
        };
        toggle.setOnClickListener(v -> connect.run());
        Runnable recheck =
                () ->
                        startService(
                                new Intent(this, TunnelService.class).setAction(TunnelService.CHECK));
        String subtitle = null;
        if (selected != null) {
            if (selected.kind == TunnelTarget.Kind.NODE) {
                subtitle = selected.node.description();
            } else if (selected.kind == TunnelTarget.Kind.CHAIN) {
                subtitle = chainSubtitle(selected.chain, selected.hops);
            } else {
                String strat = GroupEditors.strategyLabel(this, selected.balancer.strategy);
                String sub =
                        selected.key.equals(TunnelService.activeNodeKey)
                                        && !TunnelService.activeSubNodeName.isEmpty()
                                ? TunnelService.activeSubNodeName
                                : getString(R.string.balancer_members_count, selected.members.size());
                subtitle = strat + " · " + sub;
            }
        }
        list.connection(
                heroHost,
                visual,
                selected == null ? getString(R.string.no_node_selected) : selected.title,
                subtitle,
                toggle,
                recheck,
                selected == null ? this::openAdd : null);
    }

    private void refreshHero() {
        if (tab == R.id.home_tab && heroHost != null) renderHeroCard(heroTarget);
        else render();
    }

    private void requestConnection(String key, String name) {
        pendingNode = key;
        pendingNodeName = name;
        try {
            Intent intent = VpnService.prepare(this);
            if (intent == null) startVpn();
            else { refreshHero(); consent.launch(intent); }
        } catch (RuntimeException e) {
            pendingNode = null;
            pendingNodeName = null;
            TunnelService.publish(TunnelService.Phase.FAILED, getString(R.string.vpn_consent_open_failed));
        }
    }
    private void startVpn() {
        String key = pendingNode;
        String name = pendingNodeName;
        pendingNode = null;
        pendingNodeName = null;
        if (key == null) { refreshHero(); return; }
        try {
            startRequested = true;
            requestedNodeKey = key;
            refreshHero();
            Intent intent = new Intent(this, TunnelService.class)
                    .setAction(TunnelService.CONNECT)
                    .putExtra("node", key);
            if (name != null) intent.putExtra("nodeName", name);
            startForegroundService(intent);
        } catch (RuntimeException e) {
            startRequested = false;
            requestedNodeKey = null;
            TunnelService.publish(TunnelService.Phase.FAILED, getString(R.string.vpn_foreground_denied));
            return;
        }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED && !getPreferences(MODE_PRIVATE).getBoolean("asked", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked", true).apply();
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS);
        }
    }
    boolean canChangeTunnel() {
        boolean ready = !TunnelService.busy() && !startRequested && pendingNode == null;
        if (!ready) toast(getString(R.string.disconnect_vpn_first));
        return ready;
    }
    private void openAdd() { startActivity(new Intent(this, AddNodeActivity.class)); }

    void openImport(String link) {
        Intent intent = new Intent(this, ImportActivity.class);
        if (link != null) intent.putExtra("link", link);
        startActivity(intent);
    }
    void pickConfig() {
        if (canChangeTunnel()) configPicker.launch(new String[]{"*/*"});
    }

    private int syncConfigNodes(String name, String body, String url) {
        SubscriptionFeed feed = SubscriptionFeed.parseConfigProxies(body);
        if (feed == null || feed.links.isEmpty()) return 0;
        String subKey = NodeStore.configGroupKey(name, url);
        String label = NodeStore.configGroupLabel(name);
        return store.saveSubscription(subKey, label, feed, TunnelService.busy());
    }

    private String configImportSummary(RouteProfile profile, int nodeCount) {
        java.util.List<String> parts = new java.util.ArrayList<>();
        if (nodeCount > 0) parts.add(getString(R.string.config_summary_nodes, nodeCount));
        if (profile.skipped > 0) {
            parts.add(getString(R.string.config_summary_rules_skipped, profile.ruleCount(), profile.skipped));
        } else if (nodeCount > 0) {
            parts.add(getString(R.string.config_summary_rules, profile.ruleCount()));
        }
        return parts.isEmpty()
                ? ""
                : getString(
                        R.string.config_summary_wrap,
                        String.join(getString(R.string.config_summary_separator), parts));
    }

    void handleConfigScan(String raw) {
        if (!canChangeTunnel()) return;
        String candidate = raw == null ? "" : raw.trim();
        if (candidate.regionMatches(true, 0, "shadowrocket://config/add/", 0, 26)) {
            String inner = candidate.substring(26).trim();
            candidate =
                    (inner.regionMatches(true, 0, "http%3A", 0, 7)
                                    || inner.regionMatches(true, 0, "https%3A", 0, 8))
                            ? NodeLinks.decode(inner)
                            : inner;
        } else if (candidate.regionMatches(true, 0, "config://add/", 0, 13)) {
            String inner = candidate.substring(13).trim();
            candidate =
                    (inner.regionMatches(true, 0, "http%3A", 0, 7)
                                    || inner.regionMatches(true, 0, "https%3A", 0, 8))
                            ? NodeLinks.decode(inner)
                            : inner;
        } else if (candidate.regionMatches(true, 0, "clash://install-config", 0, 22)) {
            String qUrl = Uri.parse(candidate).getQueryParameter("url");
            if (qUrl != null && !qUrl.trim().isEmpty()) {
                candidate = qUrl.trim();
            }
        }
        final String text = candidate;
        if (text.isEmpty()) return;
        try {
            RouteProfile.configAddress(text);
            addConfigByUrl(text, true);
            return;
        } catch (IllegalArgumentException ignored) {
        }
        try {
            RouteProfile parsed = RouteProfile.parse(text);
            String name = parsed.isClashYaml() ? "scanned.yaml" : "scanned.conf";
            Runnable save = () -> {
                if (!canChangeTunnel()) return;
                try {
                    store.importConfig(name, text);
                    int nodeCount = syncConfigNodes(name, text, "");
                    store.preferences.edit().putString("config", name).apply();
                    if (parsed.hasExternalAssets()) {
                        io.execute(() -> GeoAssets.sync(getApplicationContext(), parsed, false));
                    }
                    toast(getString(R.string.config_enabled, name, configImportSummary(parsed, nodeCount)));
                    render();
                } catch (RuntimeException e) {
                    message(getString(R.string.import_failed_title), e.getMessage());
                }
            };
            if (store.configs().stream().anyMatch(c -> c.name.equals(name))) {
                confirm(getString(R.string.config_replace_title), name, getString(R.string.replace), save);
            } else {
                save.run();
            }
        } catch (IllegalArgumentException e) {
            message(getString(R.string.scan_title), getString(R.string.scan_invalid_config_qr));
        }
    }

    void addConfigByUrl() {
        addConfigByUrl(null, false);
    }

    private void addConfigByUrl(String initialUrl, boolean autoFetch) {
        if (!canChangeTunnel()) return;
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(list.dp(24), list.dp(8), list.dp(24), 0);

        com.google.android.material.textfield.TextInputLayout urlBox =
                (com.google.android.material.textfield.TextInputLayout)
                        getLayoutInflater().inflate(R.layout.add_field, form, false);
        urlBox.setHint(getString(R.string.config_url_hint));
        urlBox.setHelperText(getString(R.string.config_url_helper));
        android.widget.EditText urlInput = urlBox.getEditText();
        urlInput.setInputType(
                android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        if (initialUrl != null) urlInput.setText(initialUrl);
        form.addView(urlBox);

        com.google.android.material.textfield.TextInputLayout nameBox =
                (com.google.android.material.textfield.TextInputLayout)
                        getLayoutInflater().inflate(R.layout.add_field, form, false);
        nameBox.setHint(getString(R.string.config_filename_hint));
        android.widget.EditText nameInput = nameBox.getEditText();
        nameInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT);
        form.addView(nameBox);

        androidx.appcompat.app.AlertDialog dialog =
                new MaterialAlertDialogBuilder(this)
                        .setTitle(R.string.add_remote_config_title)
                        .setView(form)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.download, null)
                        .show();

        android.widget.Button download = dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE);
        download.setOnClickListener(
                v -> {
                    urlBox.setError(null);
                    nameBox.setError(null);
                    String rawUrl = String.valueOf(urlInput.getText()).trim();
                    String customName = String.valueOf(nameInput.getText()).trim();
                    try {
                        RouteProfile.configAddress(rawUrl);
                    } catch (IllegalArgumentException e) {
                        urlBox.setError(e.getMessage());
                        return;
                    }
                    if (!customName.isEmpty()
                            && customName.equalsIgnoreCase(RouteProfile.DEFAULT_NAME)) {
                        nameBox.setError(getString(R.string.config_reserved_name_error));
                        return;
                    }
                    download.setEnabled(false);
                    download.setText(R.string.downloading);
                    urlInput.setEnabled(false);
                    nameInput.setEnabled(false);
                    io.execute(
                            () -> {
                                try {
                                    RouteProfile.RemoteConfig remote =
                                            RouteProfile.fetch(getApplicationContext(), rawUrl);
                                    String finalName =
                                            customName.isEmpty()
                                                    ? remote.name
                                                    : RouteProfile.normalizeCustomName(
                                                            customName,
                                                            remote.profile.isClashYaml());
                                    if (finalName.equalsIgnoreCase(RouteProfile.DEFAULT_NAME)) {
                                        throw new IllegalArgumentException(
                                                getString(R.string.config_reserved_name_error));
                                    }
                                    runOnUiThread(
                                            () -> {
                                                if (isDestroyed() || isFinishing()) return;
                                                dialog.dismiss();
                                                if (!canChangeTunnel()) return;
                                                Runnable save =
                                                        () -> {
                                                            if (!canChangeTunnel()) return;
                                                            try {
                                                                store.importConfig(
                                                                        finalName,
                                                                        remote.body,
                                                                        remote.url);
                                                                int nodeCount =
                                                                        syncConfigNodes(
                                                                                finalName,
                                                                                remote.body,
                                                                                remote.url);
                                                                store.preferences
                                                                        .edit()
                                                                        .putString("config", finalName)
                                                                        .apply();
                                                                if (remote.profile.hasExternalAssets()) {
                                                                    io.execute(
                                                                            () ->
                                                                                    GeoAssets.sync(
                                                                                            getApplicationContext(),
                                                                                            remote.profile,
                                                                                            false));
                                                                }
                                                                toast(
                                                                        getString(
                                                                                R.string.config_enabled,
                                                                                finalName,
                                                                                configImportSummary(
                                                                                        remote.profile,
                                                                                        nodeCount)));
                                                                render();
                                                            } catch (RuntimeException e) {
                                                                message(
                                                                        getString(R.string.save_failed_title),
                                                                        e.getMessage());
                                                            }
                                                        };
                                                if (store.configs().stream()
                                                        .anyMatch(
                                                                c ->
                                                                        c.name.equals(finalName)
                                                                                && !finalName.equals(
                                                                                        RouteProfile
                                                                                                .DEFAULT_NAME))) {
                                                    confirm(
                                                            getString(R.string.config_replace_title),
                                                            finalName,
                                                            getString(R.string.replace),
                                                            save);
                                                } else save.run();
                                            });
                                } catch (IOException | RuntimeException e) {
                                    String msg = e.getMessage();
                                    runOnUiThread(
                                            () -> {
                                                if (isDestroyed() || isFinishing() || !dialog.isShowing())
                                                    return;
                                                download.setEnabled(true);
                                                download.setText(R.string.download);
                                                urlInput.setEnabled(true);
                                                nameInput.setEnabled(true);
                                                urlBox.setError(
                                                        msg == null || msg.isEmpty()
                                                                ? getString(R.string.config_download_failed)
                                                                : msg);
                                            });
                                }
                            });
                });
        if (autoFetch) download.performClick();
    }

    void updateRemoteConfig(NodeStore.Config file) {
        if (file.url.isEmpty() || !canChangeTunnel()) return;
        toast(getString(R.string.config_updating, file.name));
        io.execute(
                () -> {
                    try {
                        RouteProfile.RemoteConfig remote =
                                RouteProfile.fetch(getApplicationContext(), file.url);
                        runOnUiThread(
                                () -> {
                                    if (isDestroyed() || isFinishing() || !canChangeTunnel()) return;
                                    try {
                                        store.importConfig(file.name, remote.body, file.url);
                                        int nodeCount =
                                                syncConfigNodes(file.name, remote.body, file.url);
                                        if (remote.profile.hasExternalAssets()) {
                                            io.execute(
                                                    () ->
                                                            GeoAssets.sync(
                                                                    getApplicationContext(),
                                                                    remote.profile,
                                                                    true));
                                        }
                                        toast(
                                                getString(
                                                        R.string.config_updated,
                                                        file.name,
                                                        configImportSummary(
                                                                remote.profile, nodeCount)));
                                        render();
                                    } catch (RuntimeException e) {
                                        message(getString(R.string.update_failed_title), e.getMessage());
                                    }
                                });
                    } catch (IOException | RuntimeException e) {
                        postError(
                                getString(R.string.update_failed_title),
                                e.getMessage() == null
                                        ? getString(R.string.config_remote_download_failed)
                                        : e.getMessage());
                    }
                });
    }

    private void readConfig(Uri uri) {
        if (uri == null || !canChangeTunnel()) return;
        io.execute(() -> {
            try {
                String body = ClientFiles.read(this, uri, RouteProfile.MAX_BYTES);
                String name = ClientFiles.name(getContentResolver(), uri);
                RouteProfile parsed = RouteProfile.parse(body);
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing() || !canChangeTunnel()) return;
                    Runnable save = () -> {
                        if (!canChangeTunnel()) return;
                        try {
                            store.importConfig(name, body);
                            int nodeCount = syncConfigNodes(name, body, "");
                            store.preferences.edit().putString("config", name).apply();
                            if (parsed.hasExternalAssets()) {
                                io.execute(() -> GeoAssets.sync(getApplicationContext(), parsed, false));
                            }
                            toast(getString(R.string.config_enabled, name, configImportSummary(parsed, nodeCount)));
                            render();
                        } catch (RuntimeException e) { message(getString(R.string.import_failed_title), e.getMessage()); }
                    };
                    if (store.configs().stream().anyMatch(c -> c.name.equals(name) && !name.equals(RouteProfile.DEFAULT_NAME)))
                        confirm(getString(R.string.config_replace_title), name, getString(R.string.replace), save);
                    else save.run();
                });
            } catch (IOException | RuntimeException e) { postError(getString(R.string.import_failed_title), e.getMessage()); }
        });
    }
    void exportNodes() {
        if (store.nodes().isEmpty()) { toast(getString(R.string.no_nodes_to_export)); return; }
        confirm(
                getString(R.string.export_nodes),
                getString(R.string.export_nodes_message),
                getString(R.string.choose_location),
                () -> exportPicker.launch(getString(R.string.app_name) + "-nodes.txt"));
    }
    private void writeExport(Uri uri) {
        if (uri == null) return;
        io.execute(() -> {
            try (NodeStore db = new NodeStore(getApplicationContext());
                 OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                if (out == null) throw new IOException();
                out.write(db.exportNodes().getBytes(StandardCharsets.UTF_8));
            } catch (IOException | RuntimeException e) {
                postError(getString(R.string.export_failed_title), getString(R.string.export_write_failed));
                return;
            }
            runOnUiThread(() -> toast(getString(R.string.nodes_exported)));
        });
    }
    private void postError(String title, String text) {
        runOnUiThread(() -> { if (!isDestroyed() && !isFinishing()) message(title, text); });
    }
    void toast(String text) { Toast.makeText(this, text, Toast.LENGTH_SHORT).show(); }
    void message(String title, String text) {
        new MaterialAlertDialogBuilder(this).setTitle(title).setMessage(text).setPositiveButton(R.string.done, null).show();
    }
    void confirm(String title, String text, String action, Runnable run) {
        dismissActiveDialog();
        androidx.appcompat.app.AlertDialog dialog =
                new MaterialAlertDialogBuilder(this)
                        .setTitle(title)
                        .setMessage(text)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(action, (d, w) -> run.run())
                        .create();
        dialog.setOnDismissListener(
                d -> {
                    if (activeDialog == d) activeDialog = null;
                });
        activeDialog = dialog;
        dialog.show();
    }
    void choose(String title, String[] labels, String current, IntConsumer callback) {
        new MaterialAlertDialogBuilder(this).setTitle(title)
                .setSingleChoiceItems(labels, java.util.Arrays.asList(labels).indexOf(current), (dialog,i) -> {
                    dialog.dismiss(); feedback(); callback.accept(i);
                }).setNegativeButton(R.string.cancel, null).show();
    }
    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        positions.putInt(String.valueOf(tab), scroll.getScrollY());
        state.putBundle("positions", positions);
        state.putInt("tab", tab);
        state.putStringArrayList("collapsed", new java.util.ArrayList<>(collapsed));
        state.putStringArrayList("sorted", new java.util.ArrayList<>(sortedByLatency));
        state.putStringArrayList("sortingPending", new java.util.ArrayList<>(sortingPending));
        state.putString("pendingNode", pendingNode);
    }
    @Override protected void onStop() {
        TunnelService.listeners.remove(onSession);
        super.onStop();
    }
    @Override protected void onDestroy() {
        dismissActiveMenu();
        dismissActiveDialog();
        io.shutdown();
        store.close();
        super.onDestroy();
    }
}
