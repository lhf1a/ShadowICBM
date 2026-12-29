package dev.shadowicbm;

import android.app.NotificationManager;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.text.InputType;
import android.widget.FrameLayout;
import androidx.appcompat.app.AlertDialog;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.Date;
import java.util.List;

final class LibraryPages {
    private final MainActivity activity;
    private final NodeStore store;
    private final PageList page;
    private final SharedPreferences prefs;

    LibraryPages(MainActivity activity) {
        this.activity = activity;
        store = activity.store;
        page = activity.list;
        prefs = store.preferences;
    }

    private String str(int res, Object... args) {
        return args.length == 0 ? activity.getString(res) : activity.getString(res, args);
    }

    void configs() {
        NodeStore.Config current = store.activeConfig();
        page.heading(str(R.string.config_local_files));
        page.group();
        for (NodeStore.Config file : store.configs()) {
            boolean selected = current.name.equals(file.name);
            String stamp = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(new Date(file.modified));
            int size = file.body.getBytes(StandardCharsets.UTF_8).length;
            String sizeText = size < 1024 ? size + " B" : (size + 1023) / 1024 + " KiB";
            String metadata = (file.url.isEmpty() ? "" : str(R.string.config_remote_prefix)) + stamp + " · " + sizeText;
            page.selectableRow(
                            selected ? R.drawable.ic_check : (file.url.isEmpty() ? R.drawable.ic_file : R.drawable.ic_link),
                            file.name,
                            metadata,
                            null,
                            page.action(
                                    R.drawable.ic_info,
                                    str(R.string.config_view_desc, file.name),
                                    selected,
                                    () -> showConfigDetail(file, sizeText)),
                            selected,
                            () -> selectConfig(file.name))
                    .setStateDescription(str(selected ? R.string.config_state_active : R.string.state_unselected));
        }
        page.note(str(R.string.config_footer_note));
        List<NodeStore.RouteLink> routeLinks = store.routeLinks();
        if (!routeLinks.isEmpty()) {
            page.heading(str(R.string.route_links_heading));
            page.group();
            for (NodeStore.RouteLink link : routeLinks) {
                MaterialSwitch toggle = new MaterialSwitch(activity);
                toggle.setContentDescription(link.name);
                toggle.setChecked(link.enabled);
                toggle.setOnCheckedChangeListener(
                        (btn, on) -> {
                            ((MaterialSwitch) btn)
                                    .setThumbIconDrawable(
                                            on ? activity.getDrawable(R.drawable.ic_check) : null);
                            store.setRouteLinkEnabled(link.id, on);
                            activity.feedback();
                        });
                String sub = link.policy + " · " + link.format + " · " + link.url;
                page.row(
                        R.drawable.ic_rules,
                        link.name,
                        sub,
                        null,
                        toggle,
                        () -> GroupEditors.showRouteLinkDetailDialog(activity, link));
            }
        }
        page.supportingPane();
        page.heading(str(R.string.config_management));
        page.group();
        page.link(R.drawable.ic_link, str(R.string.config_add_by_url), null, activity::addConfigByUrl);
        page.link(
                R.drawable.ic_rules,
                str(R.string.route_link_add),
                null,
                () -> GroupEditors.showAddRouteLinkDialog(activity, null, null, null, false));
        page.link(R.drawable.ic_import_file, str(R.string.config_import_local), null, activity::pickConfig);
        page.link(R.drawable.ic_rules, str(R.string.test_rule), null, () -> testRule(current));
        page.link(R.drawable.ic_reset, str(R.string.restore_default_config), null, () -> {
            if (activity.canChangeTunnel())
                activity.confirm(
                        str(R.string.restore_default_config_title),
                        str(R.string.restore_default_config_message),
                        str(R.string.enable_default_config),
                        () -> selectConfig(RouteProfile.DEFAULT_NAME));
        });
    }

    private void showConfigDetail(NodeStore.Config file, String sizeText) {
        String preview =
                file.body.length() > 8000
                        ? file.body.substring(0, 8000) + str(R.string.config_preview_truncated, sizeText)
                        : file.body;
        if (!file.url.isEmpty()) preview = str(R.string.config_preview_source, file.url, preview);
        MaterialAlertDialogBuilder dialog =
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(file.name)
                        .setMessage(preview)
                        .setNegativeButton(R.string.close, null);
        if (!file.url.isEmpty()) {
            dialog.setPositiveButton(R.string.update, (d, w) -> activity.updateRemoteConfig(file));
        }
        if (!file.name.equalsIgnoreCase(RouteProfile.DEFAULT_NAME)) {
            dialog.setNeutralButton(
                    R.string.delete,
                    (d, w) -> {
                        if (activity.canChangeTunnel()) {
                            activity.confirm(
                                    str(R.string.delete_config_title),
                                    file.name,
                                    str(R.string.delete),
                                    () -> {
                                        if (activity.canChangeTunnel()) {
                                            store.removeConfig(file.name);
                                            activity.render();
                                        }
                                    });
                        }
                    });
        }
        dialog.show();
    }

    private void selectConfig(String name) {
        if (!activity.canChangeTunnel()) return;
        prefs.edit().putString("config", name).apply();
        activity.feedback();
        activity.render();
    }

    private void testRule(NodeStore.Config file) {
        FrameLayout frame = new FrameLayout(activity);
        frame.setPadding(page.dp(24), page.dp(12), page.dp(24), 0);
        TextInputLayout field = new TextInputLayout(activity);
        field.setHint(str(R.string.domain_or_ip_hint));
        field.setHelperText(file.name);
        TextInputEditText input = new TextInputEditText(field.getContext());
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        field.addView(input);
        frame.addView(field);
        AlertDialog dialog = new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.test_rule)
                .setView(frame)
                .setNegativeButton(R.string.close, null)
                .setPositiveButton(R.string.match, null)
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try {
                field.setError(null);
                field.setHelperText(RouteProfile.parse(file.body).explain(String.valueOf(input.getText())));
            } catch (IllegalArgumentException e) { field.setError(e.getMessage()); }
        });
    }

    void data() {
        page.heading(str(R.string.data_logs));
        page.group();
        int days = prefs.getInt("retention", 0);
        String[] labels = {
            str(R.string.retention_off),
            str(R.string.retention_1_day),
            str(R.string.retention_7_days),
            str(R.string.retention_30_days)
        };
        int[] values = {0, 1, 7, 30};
        String current =
                days == 0
                        ? labels[0]
                        : days == 1
                                ? labels[1]
                                : days == 7
                                        ? labels[2]
                                        : days == 30 ? labels[3] : str(R.string.retention_n_days, days);
        page.link(R.drawable.ic_clock, str(R.string.auto_delete), current, () ->
                activity.choose(str(R.string.auto_delete_logs), labels, current, i -> {
                    prefs.edit().putInt("retention", values[i]).apply();
                    store.pruneLogs();
                    activity.render();
                }));
        page.link(R.drawable.ic_nodes, str(R.string.log_proxy), null, () -> logs("代理"));
        page.link(R.drawable.ic_dns, str(R.string.log_dns), null, () -> logs("DNS"));
        page.supportingPane();
        List<NodeStore.Subscription> subscriptions = store.subscriptions();
        if (!subscriptions.isEmpty()) {
            page.heading(str(R.string.subscriptions));
            page.group();
            for (NodeStore.Subscription sub : subscriptions) {
                String subtitle =
                        !sub.isRemote()
                                ? str(R.string.subscription_from_config)
                                : activity.isRefreshingSubscription(sub.url)
                                        ? str(R.string.subscription_updating)
                                        : str(R.string.subscription_update_action);
                page.row(
                        R.drawable.ic_link,
                        sub.label(),
                        subtitle,
                        null,
                        page.action(
                                R.drawable.ic_trash,
                                str(R.string.delete_subscription_desc, sub.label()),
                                () -> {
                                    if (activity.canDeleteSubscription(sub.url))
                                        activity.confirm(
                                                str(R.string.delete_subscription_title),
                                                str(R.string.delete_subscription_message),
                                                str(R.string.delete),
                                                () -> activity.deleteSubscription(sub.url));
                                }),
                        sub.isRemote() ? () -> activity.refreshSubscription(sub) : null);
            }
        }
        page.heading(str(R.string.server_nodes));
        page.group();
        importOption("overwrite", str(R.string.overwrite_existing_nodes), R.drawable.ic_overwrite);
        importOption("rename", str(R.string.auto_rename_duplicate_nodes), R.drawable.ic_rename);
        page.link(R.drawable.ic_import_file, str(R.string.import_node), null, () -> activity.openImport(null));
        page.link(R.drawable.ic_export_file, str(R.string.export_nodes), null, activity::exportNodes);
        page.destructiveLink(R.drawable.ic_trash, str(R.string.delete_all_nodes), () -> {
            if (!activity.canChangeTunnel()) return;
            int count = store.nodes().size();
            if (count == 0) { activity.toast(str(R.string.no_nodes_to_delete)); return; }
            activity.confirm(
                    str(R.string.delete_all_nodes_title),
                    str(R.string.delete_all_nodes_message, count),
                    str(R.string.delete),
                    () -> {
                        if (activity.canChangeTunnel()) {
                            store.removeNodes(null);
                            TunnelService.publish(TunnelService.Phase.IDLE, "");
                            activity.toast(str(R.string.all_nodes_deleted));
                        }
                    });
        });
    }

    private void importOption(String key, String label, int icon) {
        MaterialSwitch toggle = new MaterialSwitch(activity);
        toggle.setContentDescription(label);
        toggle.setChecked(prefs.getBoolean(key, false));
        toggle.setOnCheckedChangeListener((button, on) -> {
            ((MaterialSwitch) button).setThumbIconDrawable(on ? activity.getDrawable(R.drawable.ic_check) : null);
            prefs.edit().putBoolean(key, on).apply();
            activity.feedback();
        });
        page.row(icon, label, null, null, toggle, toggle::toggle);
    }

    private void logs(String kind) {
        boolean dns = "DNS".equals(kind);
        String title = str(dns ? R.string.log_dns_title : R.string.log_proxy_title);
        List<String> events = store.logs(kind);
        if (events.isEmpty()) {
            activity.message(title, str(dns ? R.string.log_dns_empty : R.string.log_proxy_empty));
            return;
        }
        new MaterialAlertDialogBuilder(activity)
                .setTitle(title)
                .setItems(events.toArray(new String[0]), null)
                .setPositiveButton(R.string.done, null)
                .show();
    }

    void settings() {
        page.heading(str(R.string.settings_advanced));
        page.group();
        String method = prefs.getString("method", "TCP");
        page.link(R.drawable.ic_timer, str(R.string.latency_test_method), method, () -> {
            String[] options = {"TCP", "HTTPS"};
            activity.choose(str(R.string.latency_test_method), options, method, i -> {
                prefs.edit().putString("method", options[i]).apply();
                activity.clearLatency();
            });
        });
        page.link(R.drawable.ic_pulse, str(R.string.diagnostics), null, () -> activity.message(
                str(R.string.diagnostics),
                str(
                        R.string.diagnostics_body,
                        Build.MANUFACTURER,
                        Build.MODEL,
                        Build.VERSION.RELEASE,
                        Build.VERSION.SDK_INT,
                        store.activeConfig().name,
                        MainActivity.routeLabel(
                                activity, prefs.getString("route", RouteProfile.CONFIG)))));
        String themeKey = ClientApp.normalizeTheme(prefs.getString("theme", ClientApp.THEME_SYSTEM));
        String[] themeKeys = {ClientApp.THEME_SYSTEM, ClientApp.THEME_LIGHT, ClientApp.THEME_DARK};
        String[] themeLabels = {
            str(R.string.theme_system),
            str(R.string.theme_light),
            str(R.string.theme_dark)
        };
        String themeLabel =
                ClientApp.THEME_LIGHT.equals(themeKey)
                        ? themeLabels[1]
                        : ClientApp.THEME_DARK.equals(themeKey) ? themeLabels[2] : themeLabels[0];
        page.link(R.drawable.ic_palette, str(R.string.appearance), themeLabel, () ->
                activity.choose(str(R.string.appearance), themeLabels, themeLabel, i -> {
                    prefs.edit().putString("theme", themeKeys[i]).apply();
                    ClientApp.applyTheme(themeKeys[i]);
                    activity.render();
                }));
        String langKey = ClientApp.currentLanguage();
        String[] langKeys = {ClientApp.LANG_SYSTEM, ClientApp.LANG_EN, ClientApp.LANG_ZH};
        String[] langLabels = {
            str(R.string.language_follow_system),
            str(R.string.language_en),
            str(R.string.language_zh)
        };
        String langLabel =
                ClientApp.LANG_EN.equals(langKey)
                        ? langLabels[1]
                        : ClientApp.LANG_ZH.equals(langKey) ? langLabels[2] : langLabels[0];
        page.link(R.drawable.ic_language, str(R.string.settings_language), langLabel, () ->
                activity.choose(str(R.string.settings_language), langLabels, langLabel, i ->
                        ClientApp.applyLanguage(langKeys[i])));
        boolean hwidOn = DeviceHwid.isEnabled(prefs);
        String hwidValue = DeviceHwid.getOrCreate(activity);
        MaterialSwitch hwidSwitch = new MaterialSwitch(activity);
        hwidSwitch.setContentDescription(str(R.string.hwid_send_title));
        hwidSwitch.setChecked(hwidOn);
        hwidSwitch.setOnCheckedChangeListener(
                (button, checked) -> {
                    ((MaterialSwitch) button)
                            .setThumbIconDrawable(
                                    checked ? activity.getDrawable(R.drawable.ic_check) : null);
                    DeviceHwid.setEnabled(prefs, checked);
                    activity.feedback();
                    activity.render();
                });
        page.row(R.drawable.ic_vpn_key, str(R.string.hwid_send_title), null, null, hwidSwitch, hwidSwitch::toggle);
        page.linkWithSubtitle(
                R.drawable.ic_info,
                str(R.string.hwid_device_title),
                hwidValue,
                () -> showHwidDialog(hwidValue));
        page.heading(str(R.string.settings_tunnel));
        page.group();
        String dns = prefs.getString("dns", TunnelService.DEFAULT_DNS);
        String[] dnsNames = {"Cloudflare", "Google", "Quad9"};
        String[] dnsValues = {TunnelService.DEFAULT_DNS, "8.8.8.8,2001:4860:4860::8888", "9.9.9.9,2620:fe::fe"};
        int index = java.util.Arrays.asList(dnsValues).indexOf(dns);
        String dnsName = index >= 0 ? dnsNames[index] : dns;
        page.link(R.drawable.ic_dns, str(R.string.dns_server), dnsName, () -> {
            if (activity.canChangeTunnel()) activity.choose(str(R.string.dns_server), dnsNames, dnsName, i -> {
                if (activity.canChangeTunnel()) prefs.edit().putString("dns", dnsValues[i]).apply();
                activity.render();
            });
        });
        String mtu = String.valueOf(prefs.getInt("mtu", 1500));
        String[] sizes = {"1280", "1400", "1500"};
        page.link(R.drawable.ic_mtu, str(R.string.mtu), mtu, () -> {
            if (activity.canChangeTunnel()) activity.choose(str(R.string.tunnel_mtu), sizes, mtu, i -> {
                if (activity.canChangeTunnel()) prefs.edit().putInt("mtu", Integer.parseInt(sizes[i])).apply();
                activity.render();
            });
        });
        page.supportingPane();
        page.heading(str(R.string.settings_permissions));
        page.group();
        boolean notify = activity.getSystemService(NotificationManager.class).areNotificationsEnabled();
        page.link(
                R.drawable.ic_bell,
                str(R.string.notifications),
                str(notify ? R.string.status_enabled : R.string.status_disabled),
                () ->
                        system(
                                new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                        .putExtra(Settings.EXTRA_APP_PACKAGE, activity.getPackageName())));
        page.link(R.drawable.ic_shield, str(R.string.system_vpn_settings), null, () -> system(new Intent(Settings.ACTION_VPN_SETTINGS)));
        page.link(R.drawable.ic_icbm, str(R.string.quick_settings_tile), null, () -> TunnelTileService.requestAdd(activity));
        page.heading(str(R.string.settings_other));
        page.group();
        MaterialSwitch haptics = new MaterialSwitch(activity);
        haptics.setContentDescription(str(R.string.haptic_feedback));
        haptics.setChecked(prefs.getBoolean("haptics", true));
        haptics.setOnCheckedChangeListener((button, checked) -> {
            ((MaterialSwitch) button).setThumbIconDrawable(checked ? activity.getDrawable(R.drawable.ic_check) : null);
            prefs.edit().putBoolean("haptics", checked).apply();
            activity.feedback();
        });
        page.row(R.drawable.ic_haptics, str(R.string.haptic_feedback), null, null, haptics, haptics::toggle);
        page.link(R.drawable.ic_reset, str(R.string.reset_preferences), null, () -> {
            if (activity.canChangeTunnel())
                activity.confirm(
                        str(R.string.reset_preferences_title),
                        str(R.string.reset_preferences_message),
                        str(R.string.reset),
                        () -> {
                            if (!activity.canChangeTunnel()) return;
                            prefs.edit().clear().apply();
                            ClientApp.applyTheme(ClientApp.THEME_SYSTEM);
                            ClientApp.applyLanguage(ClientApp.LANG_SYSTEM);
                            activity.clearLatency();
                        });
        });
        page.heading(str(R.string.settings_about));
        page.group();
        String appName = activity.getString(R.string.app_name);
        String tagline = str(R.string.app_tagline);
        String githubUrl = str(R.string.about_github_url);
        String licenseName = str(R.string.about_license_name);
        String version = "";
        try {
            String v =
                    activity.getPackageManager()
                            .getPackageInfo(activity.getPackageName(), 0)
                            .versionName;
            if (v != null) version = v;
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
        }
        String aboutTitle = version.isEmpty() ? appName : appName + " " + version;
        page.link(R.drawable.ic_icbm, appName, version.isEmpty() ? null : version, () ->
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(aboutTitle)
                        .setMessage(str(R.string.about_dialog_body, tagline, githubUrl, licenseName))
                        .setNeutralButton(R.string.about_open_github, (d, w) -> openUrl(githubUrl))
                        .setPositiveButton(R.string.done, null)
                        .show());
        page.linkWithSubtitle(
                R.drawable.ic_link,
                str(R.string.about_github_title),
                githubUrl,
                () -> openUrl(githubUrl));
        page.link(
                R.drawable.ic_rules,
                str(R.string.about_open_source_license),
                str(R.string.about_license_short),
                () ->
                        new MaterialAlertDialogBuilder(activity)
                                .setTitle(R.string.about_open_source_license)
                                .setMessage(str(R.string.about_license_body))
                                .setNeutralButton(
                                        R.string.about_view_license,
                                        (d, w) -> openUrl(str(R.string.about_license_url)))
                                .setPositiveButton(R.string.done, null)
                                .show());
    }

    private void showHwidDialog(String hwid) {
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.hwid_device_title)
                .setMessage(str(R.string.hwid_dialog_body, hwid))
                .setNeutralButton(
                        R.string.hwid_reset,
                        (d, w) -> {
                            DeviceHwid.reset(activity);
                            activity.toast(str(R.string.hwid_reset_done));
                            activity.render();
                        })
                .setNegativeButton(
                        R.string.hwid_copy,
                        (d, w) -> {
                            ClipboardManager clipboard =
                                    activity.getSystemService(ClipboardManager.class);
                            if (clipboard != null) {
                                clipboard.setPrimaryClip(ClipData.newPlainText("HWID", hwid));
                            }
                            activity.toast(str(R.string.hwid_copied));
                        })
                .setPositiveButton(R.string.done, null)
                .show();
    }

    private void openUrl(String url) {
        try {
            activity.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException e) {
            ClipboardManager clipboard = activity.getSystemService(ClipboardManager.class);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText("URL", url));
            }
            activity.toast(str(R.string.about_browser_unavailable));
        }
    }

    private void system(Intent intent) {
        try { activity.startActivity(intent); }
        catch (ActivityNotFoundException e) {
            activity.message(str(R.string.system_settings_title), str(R.string.system_settings_unavailable));
        }
    }
}
