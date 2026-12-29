package dev.shadowicbm;

import android.content.Intent;
import android.net.Uri;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.google.android.material.R.attr;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Material 3 dialogs for Balancers, Proxy Chains, Remote Route Links, and Deep Links. */
final class GroupEditors {
    private GroupEditors() {}

    static String strategyLabel(MainActivity activity, String strategy) {
        if (TunnelTarget.STRATEGY_FAILOVER.equals(strategy)) {
            return activity.getString(R.string.balancer_strategy_failover);
        }
        if (TunnelTarget.STRATEGY_ROUND_ROBIN.equals(strategy)) {
            return activity.getString(R.string.balancer_strategy_round_robin);
        }
        return activity.getString(R.string.balancer_strategy_lowest_delay);
    }

    static String policyLabel(MainActivity activity, String policy) {
        String norm = RouteProfile.normalizeRoutePolicy(policy);
        if ("DIRECT".equals(norm)) return activity.getString(R.string.route_link_policy_direct);
        if ("REJECT".equals(norm)) return activity.getString(R.string.route_link_policy_reject);
        return activity.getString(R.string.route_link_policy_proxy);
    }

    static void showBalancerEditor(MainActivity activity, TunnelTarget.Balancer existing) {
        List<ProxyNode> allNodes = activity.store.nodes();
        if (allNodes.isEmpty()) {
            activity.message(
                    activity.getString(R.string.balancers),
                    activity.getString(R.string.balancer_need_nodes));
            return;
        }
        List<NodeStore.Subscription> subs = activity.store.subscriptions();

        final String[] strategy = {
            existing == null ? TunnelTarget.STRATEGY_LOWEST_DELAY : existing.strategy
        };
        final String[] scope = {existing == null ? TunnelTarget.SCOPE_ALL : existing.scope};
        final Set<String> customKeys =
                new LinkedHashSet<>(
                        existing == null ? java.util.Collections.emptyList() : existing.memberKeys);
        final int[] intervalSec = {existing == null ? 0 : existing.intervalSec};

        ScrollView scroll = new ScrollView(activity);
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(activity.list.dp(24), activity.list.dp(8), activity.list.dp(24), 0);
        scroll.addView(form);

        TextInputLayout nameBox =
                (TextInputLayout)
                        activity.getLayoutInflater().inflate(R.layout.add_field, form, false);
        nameBox.setHint(activity.getString(R.string.balancer_name_hint));
        EditText nameInput = nameBox.getEditText();
        nameInput.setInputType(InputType.TYPE_CLASS_TEXT);
        nameInput.setText(existing == null ? "Auto" : existing.name);
        form.addView(nameBox);

        MaterialButton strategyBtn = selectorButton(activity);
        MaterialButton scopeBtn = selectorButton(activity);
        MaterialButton intervalBtn = selectorButton(activity);
        form.addView(strategyBtn, buttonLp(activity));
        form.addView(scopeBtn, buttonLp(activity));
        form.addView(intervalBtn, buttonLp(activity));

        TextView errorView = new TextView(activity);
        errorView.setTextColor(activity.list.color(androidx.appcompat.R.attr.colorError));
        errorView.setPadding(0, activity.list.dp(8), 0, 0);
        errorView.setVisibility(View.GONE);
        form.addView(errorView);

        Runnable refreshLabels =
                () -> {
                    strategyBtn.setText(
                            activity.getString(R.string.balancer_strategy_label)
                                    + " · "
                                    + strategyLabel(activity, strategy[0]));
                    String scopeLabel;
                    if (TunnelTarget.SCOPE_ALL.equals(scope[0])) {
                        scopeLabel = activity.getString(R.string.balancer_scope_all);
                    } else if (TunnelTarget.SCOPE_LOCAL.equals(scope[0])) {
                        scopeLabel = activity.getString(R.string.balancer_scope_local);
                    } else if (TunnelTarget.SCOPE_CUSTOM.equals(scope[0])) {
                        scopeLabel =
                                activity.getString(R.string.balancer_scope_custom, customKeys.size());
                    } else if (scope[0].startsWith(TunnelTarget.SCOPE_SUB_PREFIX)) {
                        String subUrl = scope[0].substring(TunnelTarget.SCOPE_SUB_PREFIX.length());
                        scopeLabel = subUrl;
                        for (NodeStore.Subscription s : subs) {
                            if (s.url.equals(subUrl)) {
                                scopeLabel = s.label();
                                break;
                            }
                        }
                    } else {
                        scopeLabel = activity.getString(R.string.balancer_scope_all);
                    }
                    scopeBtn.setText(
                            activity.getString(R.string.balancer_scope_label) + " · " + scopeLabel);

                    boolean showInterval = !TunnelTarget.STRATEGY_ROUND_ROBIN.equals(strategy[0]);
                    intervalBtn.setVisibility(showInterval ? View.VISIBLE : View.GONE);
                    String ivText =
                            intervalSec[0] <= 0
                                    ? activity.getString(R.string.balancer_interval_off)
                                    : activity.getString(
                                            R.string.balancer_interval_min, intervalSec[0] / 60);
                    intervalBtn.setText(
                            activity.getString(R.string.balancer_interval_label) + " · " + ivText);
                };
        refreshLabels.run();

        strategyBtn.setOnClickListener(
                v -> {
                    String[] values = {
                        TunnelTarget.STRATEGY_LOWEST_DELAY,
                        TunnelTarget.STRATEGY_FAILOVER,
                        TunnelTarget.STRATEGY_ROUND_ROBIN
                    };
                    String[] labels = {
                        activity.getString(R.string.balancer_strategy_lowest_delay),
                        activity.getString(R.string.balancer_strategy_failover),
                        activity.getString(R.string.balancer_strategy_round_robin)
                    };
                    activity.choose(
                            activity.getString(R.string.balancer_strategy_label),
                            labels,
                            strategyLabel(activity, strategy[0]),
                            i -> {
                                strategy[0] = values[i];
                                if (existing == null) {
                                    String cur = String.valueOf(nameInput.getText()).trim();
                                    if (cur.isEmpty()
                                            || "Auto".equals(cur)
                                            || "Failover".equals(cur)
                                            || "Round-Robin".equals(cur)) {
                                        nameInput.setText(
                                                TunnelTarget.STRATEGY_FAILOVER.equals(strategy[0])
                                                        ? "Failover"
                                                        : TunnelTarget.STRATEGY_ROUND_ROBIN.equals(
                                                                        strategy[0])
                                                                ? "Round-Robin"
                                                                : "Auto");
                                    }
                                }
                                refreshLabels.run();
                            });
                });

        scopeBtn.setOnClickListener(
                v -> {
                    List<String> values = new ArrayList<>();
                    List<String> labels = new ArrayList<>();
                    values.add(TunnelTarget.SCOPE_ALL);
                    labels.add(activity.getString(R.string.balancer_scope_all));
                    if (!activity.store.localNodes().isEmpty()) {
                        values.add(TunnelTarget.SCOPE_LOCAL);
                        labels.add(activity.getString(R.string.balancer_scope_local));
                    }
                    for (NodeStore.Subscription s : subs) {
                        if (!activity.store.subscriptionNodes(s.url).isEmpty()) {
                            values.add(TunnelTarget.SCOPE_SUB_PREFIX + s.url);
                            labels.add(s.label());
                        }
                    }
                    values.add(TunnelTarget.SCOPE_CUSTOM);
                    labels.add(activity.getString(R.string.balancer_scope_custom, customKeys.size()));

                    int currentIdx = Math.max(0, values.indexOf(scope[0]));
                    new MaterialAlertDialogBuilder(activity)
                            .setTitle(R.string.balancer_scope_label)
                            .setSingleChoiceItems(
                                    labels.toArray(new String[0]),
                                    currentIdx,
                                    (d, which) -> {
                                        d.dismiss();
                                        scope[0] = values.get(which);
                                        if (TunnelTarget.SCOPE_CUSTOM.equals(scope[0])) {
                                            pickCustomMembers(
                                                    activity, allNodes, customKeys, refreshLabels);
                                        } else {
                                            refreshLabels.run();
                                        }
                                    })
                            .setNegativeButton(R.string.cancel, null)
                            .show();
                });

        intervalBtn.setOnClickListener(
                v -> {
                    int[] secs = {0, 300, 900, 1800};
                    String[] labels = {
                        activity.getString(R.string.balancer_interval_off),
                        activity.getString(R.string.balancer_interval_min, 5),
                        activity.getString(R.string.balancer_interval_min, 15),
                        activity.getString(R.string.balancer_interval_min, 30)
                    };
                    String current =
                            intervalSec[0] <= 0
                                    ? labels[0]
                                    : activity.getString(
                                            R.string.balancer_interval_min, intervalSec[0] / 60);
                    activity.choose(
                            activity.getString(R.string.balancer_interval_label),
                            labels,
                            current,
                            i -> {
                                intervalSec[0] = secs[i];
                                refreshLabels.run();
                            });
                });

        MaterialAlertDialogBuilder builder =
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(
                                existing == null
                                        ? R.string.balancer_create
                                        : R.string.balancer_edit)
                        .setView(scroll)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.save, null);
        if (existing != null) {
            builder.setNeutralButton(
                    R.string.delete, (d, w) -> activity.confirmDeleteBalancer(existing));
        }
        AlertDialog dialog = builder.show();
        Button saveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        saveBtn.setOnClickListener(
                v -> {
                    errorView.setVisibility(View.GONE);
                    if (TunnelTarget.SCOPE_CUSTOM.equals(scope[0]) && customKeys.isEmpty()) {
                        errorView.setText(R.string.balancer_need_custom_nodes);
                        errorView.setVisibility(View.VISIBLE);
                        return;
                    }
                    String name = String.valueOf(nameInput.getText()).trim();
                    TunnelTarget.Balancer saved =
                            activity.store.saveBalancer(
                                    existing == null ? null : existing.id,
                                    name,
                                    strategy[0],
                                    scope[0],
                                    new ArrayList<>(customKeys),
                                    TunnelTarget.STRATEGY_ROUND_ROBIN.equals(strategy[0])
                                            ? 0
                                            : intervalSec[0]);
                    dialog.dismiss();
                    activity.toast(activity.getString(R.string.balancer_saved));
                    if (existing != null
                            && activity.isConnectionInProgress()
                            && activity.isNodeInUse(saved.key())) {
                        TunnelTarget.ResolvedTarget resolved =
                                activity.store.resolveTarget(saved.key());
                        if (resolved != null) {
                            activity.switchToTarget(resolved);
                            return;
                        }
                    }
                    activity.render();
                });
    }

    private static void pickCustomMembers(
            MainActivity activity,
            List<ProxyNode> allNodes,
            Set<String> selectedKeys,
            Runnable onUpdated) {
        String[] labels = new String[allNodes.size()];
        boolean[] checked = new boolean[allNodes.size()];
        for (int i = 0; i < allNodes.size(); i++) {
            ProxyNode n = allNodes.get(i);
            labels[i] = n.name + " (" + n.protocol + ")";
            checked[i] = selectedKeys.contains(n.key);
        }
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.balancer_pick_members)
                .setMultiChoiceItems(labels, checked, (d, which, isChecked) -> checked[which] = isChecked)
                .setNegativeButton(R.string.cancel, null)
                .setPositiveButton(
                        R.string.done,
                        (d, w) -> {
                            selectedKeys.clear();
                            for (int i = 0; i < allNodes.size(); i++) {
                                if (checked[i]) selectedKeys.add(allNodes.get(i).key);
                            }
                            onUpdated.run();
                        })
                .show();
    }

    static void showProxyChainEditor(MainActivity activity, TunnelTarget.ProxyChain existing) {
        List<ProxyNode> allNodes = activity.store.nodes();
        if (allNodes.size() < 2) {
            activity.message(
                    activity.getString(R.string.proxy_chains),
                    activity.getString(R.string.proxy_chain_need_two_nodes));
            return;
        }
        List<String> hopKeys = new ArrayList<>();
        if (existing != null) {
            for (String key : existing.hopKeys) {
                if (activity.store.findNode(key) != null) hopKeys.add(key);
            }
        }
        while (hopKeys.size() < 2) {
            ProxyNode fallback = allNodes.get(hopKeys.size() % allNodes.size());
            hopKeys.add(fallback.key);
        }

        ScrollView scroll = new ScrollView(activity);
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(activity.list.dp(24), activity.list.dp(8), activity.list.dp(24), 0);
        scroll.addView(form);

        TextInputLayout nameBox =
                (TextInputLayout)
                        activity.getLayoutInflater().inflate(R.layout.add_field, form, false);
        nameBox.setHint(activity.getString(R.string.proxy_chain_name_hint));
        EditText nameInput = nameBox.getEditText();
        nameInput.setInputType(InputType.TYPE_CLASS_TEXT);
        if (existing != null) nameInput.setText(existing.name);
        form.addView(nameBox);

        LinearLayout hopsContainer = new LinearLayout(activity);
        hopsContainer.setOrientation(LinearLayout.VERTICAL);
        form.addView(hopsContainer);

        MaterialButton addHopBtn = selectorButton(activity);
        addHopBtn.setText("+ " + activity.getString(R.string.proxy_chain_add_hop));
        form.addView(addHopBtn, buttonLp(activity));

        TextView errorView = new TextView(activity);
        errorView.setTextColor(activity.list.color(androidx.appcompat.R.attr.colorError));
        errorView.setPadding(0, activity.list.dp(8), 0, 0);
        errorView.setVisibility(View.GONE);
        form.addView(errorView);

        String[] nodeLabels = new String[allNodes.size()];
        for (int i = 0; i < allNodes.size(); i++) {
            ProxyNode n = allNodes.get(i);
            nodeLabels[i] = n.name + " · " + n.protocol;
        }

        Runnable[] rebuildHops = new Runnable[1];
        rebuildHops[0] =
                () -> {
                    hopsContainer.removeAllViews();
                    for (int i = 0; i < hopKeys.size(); i++) {
                        final int index = i;
                        ProxyNode current = activity.store.findNode(hopKeys.get(i));
                        String role =
                                i == 0
                                        ? activity.getString(R.string.proxy_chain_hop_entry)
                                        : i == hopKeys.size() - 1
                                                ? activity.getString(
                                                        R.string.proxy_chain_hop_exit, i + 1)
                                                : activity.getString(
                                                        R.string.proxy_chain_hop_label, i + 1);
                        String value =
                                current == null
                                        ? activity.getString(R.string.proxy_chain_select_node)
                                        : current.name + " (" + current.protocol + ")";

                        LinearLayout row = new LinearLayout(activity);
                        row.setOrientation(LinearLayout.HORIZONTAL);
                        row.setGravity(Gravity.CENTER_VERTICAL);
                        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(-1, -2);
                        rowLp.topMargin = activity.list.dp(8);

                        MaterialButton pickBtn = selectorButton(activity);
                        pickBtn.setText(role + " · " + value);
                        pickBtn.setOnClickListener(
                                v -> {
                                    int sel = 0;
                                    for (int j = 0; j < allNodes.size(); j++) {
                                        if (allNodes.get(j).key.equals(hopKeys.get(index))) {
                                            sel = j;
                                            break;
                                        }
                                    }
                                    new MaterialAlertDialogBuilder(activity)
                                            .setTitle(role)
                                            .setSingleChoiceItems(
                                                    nodeLabels,
                                                    sel,
                                                    (d, which) -> {
                                                        d.dismiss();
                                                        hopKeys.set(index, allNodes.get(which).key);
                                                        errorView.setVisibility(View.GONE);
                                                        rebuildHops[0].run();
                                                    })
                                            .setNegativeButton(R.string.cancel, null)
                                            .show();
                                });
                        row.addView(pickBtn, new LinearLayout.LayoutParams(0, -2, 1));

                        if (hopKeys.size() > 2) {
                            MaterialButton removeBtn = selectorButton(activity);
                            removeBtn.setText("×");
                            removeBtn.setMinWidth(activity.list.dp(44));
                            removeBtn.setPadding(
                                    activity.list.dp(8), 0, activity.list.dp(8), 0);
                            LinearLayout.LayoutParams rmLp =
                                    new LinearLayout.LayoutParams(
                                            activity.list.dp(44), -2);
                            rmLp.setMarginStart(activity.list.dp(6));
                            removeBtn.setOnClickListener(
                                    v -> {
                                        hopKeys.remove(index);
                                        errorView.setVisibility(View.GONE);
                                        rebuildHops[0].run();
                                    });
                            row.addView(removeBtn, rmLp);
                        }
                        hopsContainer.addView(row, rowLp);
                    }
                    addHopBtn.setVisibility(hopKeys.size() < 5 ? View.VISIBLE : View.GONE);
                };
        rebuildHops[0].run();

        addHopBtn.setOnClickListener(
                v -> {
                    if (hopKeys.size() >= 5) return;
                    hopKeys.add(allNodes.get(hopKeys.size() % allNodes.size()).key);
                    rebuildHops[0].run();
                });

        MaterialAlertDialogBuilder builder =
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(
                                existing == null
                                        ? R.string.proxy_chain_create
                                        : R.string.proxy_chain_edit)
                        .setView(scroll)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.save, null);
        if (existing != null) {
            builder.setNeutralButton(
                    R.string.delete, (d, w) -> activity.confirmDeleteProxyChain(existing));
        }
        AlertDialog dialog = builder.show();
        Button saveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        saveBtn.setOnClickListener(
                v -> {
                    errorView.setVisibility(View.GONE);
                    try {
                        String name = String.valueOf(nameInput.getText()).trim();
                        TunnelTarget.ProxyChain saved =
                                activity.store.saveProxyChain(
                                        existing == null ? null : existing.id, name, hopKeys);
                        dialog.dismiss();
                        activity.toast(activity.getString(R.string.proxy_chain_saved));
                        if (existing != null
                                && activity.isConnectionInProgress()
                                && activity.isNodeInUse(saved.key())) {
                            TunnelTarget.ResolvedTarget resolved =
                                    activity.store.resolveTarget(saved.key());
                            if (resolved != null) {
                                activity.switchToTarget(resolved);
                                return;
                            }
                        }
                        activity.render();
                    } catch (IllegalArgumentException e) {
                        errorView.setText(e.getMessage());
                        errorView.setVisibility(View.VISIBLE);
                    }
                });
    }

    static void showAddRouteLinkDialog(
            MainActivity activity,
            String initialUrl,
            String initialPolicy,
            String initialName,
            boolean autoFetch) {
        ScrollView scroll = new ScrollView(activity);
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(activity.list.dp(24), activity.list.dp(8), activity.list.dp(24), 0);
        scroll.addView(form);

        TextInputLayout urlBox =
                (TextInputLayout)
                        activity.getLayoutInflater().inflate(R.layout.add_field, form, false);
        urlBox.setHint(activity.getString(R.string.route_link_url_hint));
        urlBox.setHelperText(activity.getString(R.string.route_link_url_helper));
        EditText urlInput = urlBox.getEditText();
        urlInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        if (initialUrl != null) urlInput.setText(initialUrl);
        form.addView(urlBox);

        TextInputLayout nameBox =
                (TextInputLayout)
                        activity.getLayoutInflater().inflate(R.layout.add_field, form, false);
        nameBox.setHint(activity.getString(R.string.route_link_name_hint));
        EditText nameInput = nameBox.getEditText();
        nameInput.setInputType(InputType.TYPE_CLASS_TEXT);
        if (initialName != null) nameInput.setText(initialName);
        form.addView(nameBox);

        final String[] policy = {
            initialPolicy == null || initialPolicy.trim().isEmpty()
                    ? "PROXY"
                    : RouteProfile.normalizeRoutePolicy(initialPolicy)
        };
        final String[] behavior = {""};

        MaterialButton policyBtn = selectorButton(activity);
        MaterialButton behaviorBtn = selectorButton(activity);
        form.addView(policyBtn, buttonLp(activity));
        form.addView(behaviorBtn, buttonLp(activity));

        Runnable refresh =
                () -> {
                    policyBtn.setText(
                            activity.getString(R.string.route_link_policy_label)
                                    + " · "
                                    + policyLabel(activity, policy[0]));
                    String bLabel =
                            behavior[0].isEmpty()
                                    ? activity.getString(R.string.route_link_behavior_auto)
                                    : behavior[0];
                    behaviorBtn.setText(
                            activity.getString(R.string.route_link_behavior_label)
                                    + " · "
                                    + bLabel);
                };
        refresh.run();

        policyBtn.setOnClickListener(
                v -> {
                    String[] values = {"PROXY", "DIRECT", "REJECT"};
                    String[] labels = {
                        activity.getString(R.string.route_link_policy_proxy),
                        activity.getString(R.string.route_link_policy_direct),
                        activity.getString(R.string.route_link_policy_reject)
                    };
                    activity.choose(
                            activity.getString(R.string.route_link_policy_label),
                            labels,
                            policyLabel(activity, policy[0]),
                            i -> {
                                policy[0] = values[i];
                                refresh.run();
                            });
                });

        behaviorBtn.setOnClickListener(
                v -> {
                    String[] values = {"", "classical", "domain", "ipcidr"};
                    String[] labels = {
                        activity.getString(R.string.route_link_behavior_auto),
                        "classical",
                        "domain",
                        "ipcidr"
                    };
                    String cur = behavior[0].isEmpty() ? labels[0] : behavior[0];
                    activity.choose(
                            activity.getString(R.string.route_link_behavior_label),
                            labels,
                            cur,
                            i -> {
                                behavior[0] = values[i];
                                refresh.run();
                            });
                });

        AlertDialog dialog =
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(R.string.route_link_add)
                        .setView(scroll)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.download, null)
                        .show();

        Button download = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        download.setOnClickListener(
                v -> {
                    urlBox.setError(null);
                    String rawUrl = String.valueOf(urlInput.getText()).trim();
                    String customName = String.valueOf(nameInput.getText()).trim();
                    RouteProfile.DetectedRouteLink detected;
                    try {
                        detected = RouteProfile.detectRouteLink(rawUrl, behavior[0]);
                    } catch (IllegalArgumentException e) {
                        urlBox.setError(e.getMessage());
                        return;
                    }
                    String finalName = customName.isEmpty() ? detected.defaultName : customName;
                    NodeStore.RouteLink candidate =
                            new NodeStore.RouteLink(
                                    0,
                                    finalName,
                                    rawUrl,
                                    policy[0],
                                    detected.shoesFormat,
                                    detected.behavior,
                                    true,
                                    0);
                    download.setEnabled(false);
                    download.setText(R.string.downloading);
                    urlInput.setEnabled(false);
                    nameInput.setEnabled(false);
                    policyBtn.setEnabled(false);
                    behaviorBtn.setEnabled(false);
                    activity.runIo(
                            () -> {
                                try {
                                    GeoAssets.syncRouteLink(
                                            activity.getApplicationContext(), candidate);
                                    activity.runOnUiThread(
                                            () -> {
                                                if (activity.isDestroyed() || activity.isFinishing())
                                                    return;
                                                dialog.dismiss();
                                                activity.store.saveRouteLink(
                                                        finalName,
                                                        rawUrl,
                                                        policy[0],
                                                        detected.shoesFormat,
                                                        detected.behavior);
                                                activity.toast(
                                                        activity.getString(
                                                                R.string.route_link_added,
                                                                finalName));
                                                activity.render();
                                            });
                                } catch (IOException | RuntimeException e) {
                                    String msg = e.getMessage();
                                    activity.runOnUiThread(
                                            () -> {
                                                if (activity.isDestroyed()
                                                        || activity.isFinishing()
                                                        || !dialog.isShowing()) return;
                                                download.setEnabled(true);
                                                download.setText(R.string.download);
                                                urlInput.setEnabled(true);
                                                nameInput.setEnabled(true);
                                                policyBtn.setEnabled(true);
                                                behaviorBtn.setEnabled(true);
                                                urlBox.setError(
                                                        msg == null || msg.isEmpty()
                                                                ? activity.getString(
                                                                        R.string
                                                                                .route_link_download_failed)
                                                                : msg);
                                            });
                                }
                            });
                });
        if (autoFetch) download.performClick();
    }

    static void showRouteLinkDetailDialog(MainActivity activity, NodeStore.RouteLink link) {
        String fmt =
                link.behavior.isEmpty() ? link.format : link.format + " (" + link.behavior + ")";
        String status =
                activity.getString(
                        link.enabled ? R.string.status_enabled : R.string.status_disabled);
        String body =
                activity.getString(
                        R.string.route_link_detail_body,
                        policyLabel(activity, link.policy),
                        fmt,
                        status,
                        link.url);
        new MaterialAlertDialogBuilder(activity)
                .setTitle(link.name)
                .setMessage(body)
                .setPositiveButton(
                        R.string.update,
                        (d, w) -> {
                            activity.toast(activity.getString(R.string.config_updating, link.name));
                            activity.runIo(
                                    () -> {
                                        try {
                                            GeoAssets.syncRouteLink(
                                                    activity.getApplicationContext(), link);
                                            activity.runOnUiThread(
                                                    () -> {
                                                        if (activity.isDestroyed()
                                                                || activity.isFinishing()) return;
                                                        activity.store.touchRouteLink(link.id);
                                                        activity.toast(
                                                                activity.getString(
                                                                        R.string.route_link_updated,
                                                                        link.name));
                                                        activity.render();
                                                    });
                                        } catch (IOException | RuntimeException e) {
                                            String msg = e.getMessage();
                                            activity.runOnUiThread(
                                                    () -> {
                                                        if (activity.isDestroyed()
                                                                || activity.isFinishing()) return;
                                                        activity.message(
                                                                activity.getString(
                                                                        R.string
                                                                                .update_failed_title),
                                                                msg == null || msg.isEmpty()
                                                                        ? activity.getString(
                                                                                R.string
                                                                                        .route_link_download_failed)
                                                                        : msg);
                                                    });
                                        }
                                    });
                        })
                .setNeutralButton(
                        R.string.route_link_change_policy,
                        (d, w) -> {
                            String[] values = {"PROXY", "DIRECT", "REJECT"};
                            String[] labels = {
                                activity.getString(R.string.route_link_policy_proxy),
                                activity.getString(R.string.route_link_policy_direct),
                                activity.getString(R.string.route_link_policy_reject)
                            };
                            activity.choose(
                                    activity.getString(R.string.route_link_policy_label),
                                    labels,
                                    policyLabel(activity, link.policy),
                                    i -> {
                                        activity.store.updateRouteLinkPolicy(link.id, values[i]);
                                        activity.render();
                                    });
                        })
                .setNegativeButton(
                        R.string.delete,
                        (d, w) ->
                                activity.confirm(
                                        activity.getString(R.string.route_link_delete_title),
                                        link.name,
                                        activity.getString(R.string.delete),
                                        () -> {
                                            activity.store.removeRouteLink(link.id);
                                            activity.toast(
                                                    activity.getString(
                                                            R.string.route_link_deleted));
                                            activity.render();
                                        }))
                .show();
    }

    static boolean handleDeepLink(MainActivity activity, Uri uri) {
        if (uri == null || uri.getScheme() == null) return false;
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String raw = uri.toString().trim();
        if ("shadowicbm".equals(scheme)) {
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            String path = uri.getPath() == null ? "" : uri.getPath().toLowerCase(Locale.ROOT);
            if ("route".equals(host) || path.startsWith("/route")) {
                String url = uri.getQueryParameter("url");
                String policy = uri.getQueryParameter("policy");
                String name = uri.getQueryParameter("name");
                activity.selectTab(R.id.config_tab);
                showAddRouteLinkDialog(
                        activity, url, policy, name, url != null && !url.trim().isEmpty());
                return true;
            }
            if ("config".equals(host)) {
                String url = uri.getQueryParameter("url");
                if (url != null && !url.trim().isEmpty()) {
                    activity.selectTab(R.id.config_tab);
                    activity.handleConfigScan(url.trim());
                    return true;
                }
            }
            if ("sub".equals(host)) {
                String url = uri.getQueryParameter("url");
                if (url != null && !url.trim().isEmpty()) {
                    Intent add = new Intent(activity, AddNodeActivity.class).putExtra("url", url);
                    String name = uri.getQueryParameter("name");
                    if (name != null && !name.trim().isEmpty()) add.putExtra("name", name.trim());
                    activity.startActivity(add);
                    return true;
                }
            }
            return false;
        }
        if ("clash".equals(scheme)) {
            String url = uri.getQueryParameter("url");
            if (url != null && !url.trim().isEmpty()) {
                activity.selectTab(R.id.config_tab);
                activity.handleConfigScan(raw);
                return true;
            }
            return false;
        }
        if ("hiddify".equals(scheme)) {
            String target = uri.getQueryParameter("url");
            if (target == null || target.trim().isEmpty()) {
                String prefix = "hiddify://import/";
                if (raw.regionMatches(true, 0, prefix, 0, prefix.length())) {
                    target = raw.substring(prefix.length()).trim();
                }
            }
            if (target != null && !target.trim().isEmpty()) {
                String decoded =
                        (target.startsWith("http%3A") || target.startsWith("https%3A"))
                                ? NodeLinks.decode(target)
                                : target;
                Intent add = new Intent(activity, AddNodeActivity.class).putExtra("url", decoded);
                activity.startActivity(add);
                return true;
            }
            return false;
        }
        if ("shadowrocket".equals(scheme)) {
            if (raw.regionMatches(true, 0, "shadowrocket://config/add/", 0, 26)) {
                activity.selectTab(R.id.config_tab);
                activity.handleConfigScan(raw);
                return true;
            }
            SubscriptionFeed.ScannedSubscription sub = SubscriptionFeed.parseScanLink(raw);
            if (sub != null) {
                Intent add = new Intent(activity, AddNodeActivity.class).putExtra("url", sub.url);
                if (!sub.name.isEmpty()) add.putExtra("name", sub.name);
                activity.startActivity(add);
                return true;
            }
            String unwrapped = NodeLinks.unwrapScanLink(raw);
            if (!unwrapped.isEmpty() && !unwrapped.equals(raw)) {
                activity.openImport(unwrapped);
                return true;
            }
        }
        return false;
    }

    private static MaterialButton selectorButton(MainActivity activity) {
        MaterialButton btn =
                new MaterialButton(
                        activity, null, com.google.android.material.R.attr.materialButtonTonalStyle);
        btn.setAllCaps(false);
        btn.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        btn.setSingleLine(true);
        btn.setEllipsize(android.text.TextUtils.TruncateAt.END);
        return btn;
    }

    private static LinearLayout.LayoutParams buttonLp(MainActivity activity) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = activity.list.dp(8);
        return lp;
    }
}
