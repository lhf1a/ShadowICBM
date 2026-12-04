package dev.shadowicbm;

import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MenuItem;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.core.graphics.ColorUtils;
import androidx.core.widget.ImageViewCompat;
import androidx.lifecycle.ViewModelProvider;

import com.google.android.material.R.attr;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.shape.MaterialShapeDrawable;
import com.google.android.material.shape.ShapeAppearanceModel;
import com.google.android.material.textfield.TextInputLayout;
import com.google.zxing.WriterException;
import com.journeyapps.barcodescanner.ScanContract;
import com.journeyapps.barcodescanner.ScanOptions;

import java.util.LinkedHashMap;
import java.util.Map;

public final class AddNodeActivity extends AppScreen {
    private static final String SUB = "Subscribe";
    private String type = SUB;
    private String editingNodeKey;
    private String qrLink, qrTitle, qrSubtitle;
    private boolean picking, editingSubscription, busy;
    private Bundle drafts;
    private LinearLayout content;
    private LinearLayout activeGroup;
    private ScrollView scroll;
    private MaterialToolbar toolbar;
    private MenuItem save;
    private TextView error;
    private AddNodeModel model;
    Dialog activeDialog;
    private final Map<String, TextInputLayout> inputs = new LinkedHashMap<>();
    private final OnBackPressedCallback pickerBack =
            new OnBackPressedCallback(false) {
                @Override
                public void handleOnBackPressed() {
                    showForm();
                }
            };
    private final ActivityResultLauncher<Intent> importer =
            registerForActivityResult(
                    new ActivityResultContracts.StartActivityForResult(),
                    r -> {
                        if (r.getResultCode() == RESULT_OK) finishSuccess();
                    });
    private final ActivityResultLauncher<ScanOptions> scanner =
            registerForActivityResult(
                    new ScanContract(),
                    r -> {
                        if (r.getContents() != null) {
                            SubscriptionFeed.ScannedSubscription sub =
                                    SubscriptionFeed.parseScanLink(r.getContents());
                            if (sub != null) {
                                type = SUB;
                                editingSubscription = false;
                                draft().putString("url", sub.url);
                                if (!sub.name.isEmpty()) draft().putString("name", sub.name);
                                showForm();
                            } else {
                                openImport(NodeLinks.unwrapScanLink(r.getContents()));
                            }
                        } else if (r.getOriginalIntent() != null
                                && r.getOriginalIntent()
                                        .getBooleanExtra("MISSING_CAMERA_PERMISSION", false)) {
                            showError(getString(R.string.scan_camera_permission_add));
                        }
                    });

    static int typeIcon(String kind) {
        if (kind == null) return R.drawable.ic_nodes;
        switch (kind) {
            case SUB: return R.drawable.ic_proto_subscribe;
            case "Shadowsocks": return R.drawable.ic_proto_shadowsocks;
            case "ShadowsocksR": return R.drawable.ic_proto_ssr;
            case "VMess": return R.drawable.ic_proto_vmess;
            case "VLESS": return R.drawable.ic_proto_vless;
            case "Trojan": return R.drawable.ic_proto_trojan;
            case "AnyTLS": return R.drawable.ic_shield;
            case "Hysteria2": return R.drawable.ic_proto_hysteria;
            case "Hysteria": return R.drawable.ic_proto_hysteria1;
            case "TUIC": return R.drawable.ic_proto_tuic;
            case "Juicity": return R.drawable.ic_proto_juicity;
            case "MASQUE": return R.drawable.ic_proto_masque;
            case "Snell": return R.drawable.ic_proto_snell;
            case "WireGuard": return R.drawable.ic_proto_wireguard;
            case "Brook": return R.drawable.ic_proto_brook;
            case "Relay": return R.drawable.ic_proto_relay;
            case "SOCKS5": return R.drawable.ic_proto_socks;
            case "SOCKS5-TLS": return R.drawable.ic_proto_socks_tls;
            case "HTTP": return R.drawable.ic_proto_http;
            case "HTTPS": return R.drawable.ic_proto_https;
            case "HTTP2": return R.drawable.ic_proto_http2;
            case "HTTP3": return R.drawable.ic_proto_http3;
            case "NaiveProxy": return R.drawable.ic_proto_naive;
            case "SSH": return R.drawable.ic_proto_ssh;
            case "TrustTunnel": return R.drawable.ic_proto_trusttunnel;
            case "Sudoku": return R.drawable.ic_proto_sudoku;
            default: return R.drawable.ic_nodes;
        }
    }

    private String typeSummary(String kind) {
        switch (kind) {
            case SUB: return getString(R.string.type_summary_subscribe);
            case "Shadowsocks": return getString(R.string.type_summary_shadowsocks);
            case "ShadowsocksR": return getString(R.string.type_summary_ssr);
            case "VMess": return getString(R.string.type_summary_vmess);
            case "VLESS": return getString(R.string.type_summary_vless);
            case "Trojan": return getString(R.string.type_summary_trojan);
            case "AnyTLS": return getString(R.string.type_summary_anytls);
            case "Hysteria2": return getString(R.string.type_summary_hysteria2);
            case "Hysteria": return getString(R.string.type_summary_hysteria);
            case "TUIC": return getString(R.string.type_summary_tuic);
            case "Juicity": return getString(R.string.type_summary_juicity);
            case "MASQUE": return getString(R.string.type_summary_masque);
            case "Snell": return getString(R.string.type_summary_snell);
            case "WireGuard": return getString(R.string.type_summary_wireguard);
            case "Brook": return getString(R.string.type_summary_brook);
            case "Relay": return getString(R.string.type_summary_relay);
            case "SOCKS5": return getString(R.string.type_summary_socks5);
            case "SOCKS5-TLS": return getString(R.string.type_summary_socks5_tls);
            case "HTTP": return getString(R.string.type_summary_http);
            case "HTTPS": return getString(R.string.type_summary_https);
            case "HTTP2": return getString(R.string.type_summary_http2);
            case "HTTP3": return getString(R.string.type_summary_http3);
            case "NaiveProxy": return getString(R.string.type_summary_naiveproxy);
            case "SSH": return getString(R.string.type_summary_ssh);
            case "TrustTunnel": return getString(R.string.type_summary_trusttunnel);
            case "Sudoku": return getString(R.string.type_summary_sudoku);
            default: return "";
        }
    }

    private static int choiceIcon(String key) {
        switch (key) {
            case "method":
            case "ssMethod":
                return R.drawable.ic_vpn_key;
            case "security":
            case "obfs":
            case "plugin":
            case "insecure":
            case "padding":
            case "muxPadding":
            case "pureDownlink":
            case "httpMask":
                return R.drawable.ic_shield;
            case "network":
            case "udpRelayMode":
            case "mode":
                return R.drawable.ic_routes;
            case "flow":
            case "h2mux":
                return R.drawable.ic_pulse;
            default: return R.drawable.ic_rules;
        }
    }

    static boolean isSubscriptionScan(String text) {
        return SubscriptionFeed.isSubscriptionScan(text);
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        showLayout(R.layout.activity_add);
        toolbar = findViewById(R.id.toolbar);
        content = findViewById(R.id.add_content);
        scroll = findViewById(R.id.add_scroll);
        model = new ViewModelProvider(this).get(AddNodeModel.class);
        drafts = state == null ? new Bundle() : state.getBundle("drafts");
        if (drafts == null) drafts = new Bundle();
        if (state != null) {
            type = state.getString("type", SUB);
            picking = state.getBoolean("picking");
            editingSubscription = state.getBoolean("editing");
            editingNodeKey = state.getString("editingNodeKey");
            qrLink = state.getString("qrLink");
            qrTitle = state.getString("qrTitle");
            qrSubtitle = state.getString("qrSubtitle");
        } else if (getIntent().hasExtra("nodeKey")) {
            String key = getIntent().getStringExtra("nodeKey");
            ProxyNode existing;
            try (NodeStore store = new NodeStore(this)) {
                existing = store.findNode(key);
            }
            if (existing == null) {
                finish();
                return;
            }
            editingNodeKey = existing.key;
            type = existing.protocol;
            Bundle b = draft();
            for (Map.Entry<String, String> entry : existing.toFields().entrySet()) {
                if (entry.getKey().equals("insecure")) {
                    b.putString(
                            "insecure",
                            NodeLinks.isTruthyFlag(entry.getValue()) ? "true" : "false");
                } else {
                    b.putString(entry.getKey(), entry.getValue());
                }
            }
        } else if (getIntent().hasExtra("url")) {
            draft().putString("url", getIntent().getStringExtra("url"));
            draft().putString("name", getIntent().getStringExtra("name"));
            editingSubscription = getIntent().getBooleanExtra("existing", false);
        }
        getOnBackPressedDispatcher().addCallback(this, pickerBack);
        toolbar.setNavigationOnClickListener(v -> getOnBackPressedDispatcher().onBackPressed());
        if (picking) showTypes();
        else showForm();
        if (qrLink != null) {
            String link = qrLink;
            String title = qrTitle;
            String subtitle = qrSubtitle;
            content.post(
                    () -> {
                        if (qrLink != null && !isFinishing() && !isDestroyed()) {
                            showQrDialog(link, title, subtitle);
                        }
                    });
        }
        model.state.observe(
                this,
                r -> {
                    busy = r.busy;
                    if (r.success) {
                        Toast.makeText(this, r.message, Toast.LENGTH_LONG).show();
                        finishSuccess();
                        return;
                    }
                    setEnabled(content, !busy);
                    updateSave();
                    if (!r.message.isEmpty()) showError(r.message);
                });
    }

    private void finishSuccess() {
        Intent data = new Intent();
        if (editingNodeKey != null) data.putExtra("editedKey", editingNodeKey);
        setResult(RESULT_OK, data);
        finish();
    }

    private Bundle draft() {
        Bundle b = drafts.getBundle(type);
        if (b == null) {
            b = new Bundle();
            drafts.putBundle(type, b);
        }
        return b;
    }

    private int dp(float n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }

    private int color(int role) {
        return MaterialColors.getColor(content, role);
    }

    private GradientDrawable pillSurface(int colorValue, float radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(colorValue);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private MaterialShapeDrawable shapedSurface(int colorValue, float topDp, float bottomDp) {
        ShapeAppearanceModel model =
                ShapeAppearanceModel.builder()
                        .setTopLeftCornerSize(dp(topDp))
                        .setTopRightCornerSize(dp(topDp))
                        .setBottomRightCornerSize(dp(bottomDp))
                        .setBottomLeftCornerSize(dp(bottomDp))
                        .build();
        MaterialShapeDrawable d = new MaterialShapeDrawable(model);
        d.setFillColor(ColorStateList.valueOf(colorValue));
        return d;
    }

    private void ripple(View view) {
        TypedValue value = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackground, value, true);
        view.setForeground(getDrawable(value.resourceId));
    }

    private TextView styledText(String value, int appearance, int colorValue) {
        TextView view = new TextView(this);
        TypedValue style = new TypedValue();
        getTheme().resolveAttribute(appearance, style, true);
        view.setTextAppearance(style.resourceId);
        view.setTextColor(colorValue);
        view.setText(value);
        return view;
    }

    private ImageView glyph(int resource, int colorValue) {
        ImageView image = new ImageView(this);
        image.setImageResource(resource);
        ImageViewCompat.setImageTintList(image, ColorStateList.valueOf(colorValue));
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return image;
    }

    private FrameLayout iconBadge(int resource, int bgColor, int iconColor, int boxDp, int iconDp) {
        FrameLayout badge = new FrameLayout(this);
        badge.setBackground(pillSurface(bgColor, boxDp / 2f));
        badge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(dp(iconDp), dp(iconDp));
        lp.gravity = Gravity.CENTER;
        badge.addView(glyph(resource, iconColor), lp);
        return badge;
    }

    private void closeGroup() {
        activeGroup = null;
    }

    private LinearLayout ensureGroup(int topMarginDp) {
        if (activeGroup == null) {
            activeGroup = new LinearLayout(this);
            activeGroup.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.topMargin = dp(topMarginDp);
            content.addView(activeGroup, lp);
        }
        return activeGroup;
    }

    private void applyGroupShapes(LinearLayout group) {
        int count = group.getChildCount();
        int normalBg = color(attr.colorSurfaceContainer);
        int selectedBg = color(attr.colorSecondaryContainer);
        for (int i = 0; i < count; i++) {
            View child = group.getChildAt(i);
            boolean selected = Boolean.TRUE.equals(child.getTag());
            float top = (i == 0 || selected) ? 20f : 4f;
            float bottom = (i == count - 1 || selected) ? 20f : 4f;
            child.setBackground(shapedSurface(selected ? selectedBg : normalBg, top, bottom));
        }
    }

    private void startPage(boolean types) {
        picking = types;
        pickerBack.setEnabled(types);
        inputs.clear();
        activeGroup = null;
        content.removeAllViews();
        toolbar.getMenu().clear();
        save = null;
        toolbar.setTitle(
                types
                        ? getString(R.string.type_title)
                        : editingSubscription
                                ? getString(R.string.update_subscription_title)
                                : getString(editingNodeKey != null ? R.string.edit_node : R.string.add_node));
        content.requestFocus();
        scroll.scrollTo(0, 0);
    }

    private void carrySharedFields(Bundle from, Bundle to) {
        for (String key : new String[] {"address", "port", "name", "sni", "uuid", "password", "user", "fp", "alpn"}) {
            String v = from.getString(key, "");
            if (!v.isEmpty() && to.getString(key, "").isEmpty()) to.putString(key, v);
        }
    }

    private void showTypes() {
        getSystemService(InputMethodManager.class)
                .hideSoftInputFromWindow(content.getWindowToken(), 0);
        startPage(true);
        if (editingNodeKey == null) heading(getString(R.string.subscriptions));
        for (String item : NodeLinks.TYPES) {
            if (editingNodeKey != null && item.equals(SUB)) continue;
            if (item.equals("Shadowsocks")) {
                closeGroup();
                heading(getString(R.string.node_types_heading));
            }
            boolean selected = item.equals(type);
            LinearLayout group = ensureGroup(0);
            LinearLayout row = new LinearLayout(this);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setMinimumHeight(dp(70));
            row.setPaddingRelative(dp(14), dp(12), dp(16), dp(12));
            row.setClipToOutline(true);
            row.setTag(selected ? Boolean.TRUE : Boolean.FALSE);

            int badgeBg =
                    selected
                            ? color(androidx.appcompat.R.attr.colorPrimary)
                            : color(attr.colorSecondaryContainer);
            int badgeFg =
                    selected
                            ? color(attr.colorOnPrimary)
                            : color(attr.colorOnSecondaryContainer);
            row.addView(
                    iconBadge(typeIcon(item), badgeBg, badgeFg, 42, 21),
                    new LinearLayout.LayoutParams(dp(42), dp(42)));

            LinearLayout labels = new LinearLayout(this);
            labels.setOrientation(LinearLayout.VERTICAL);
            labels.setPaddingRelative(dp(14), 0, dp(10), 0);

            int titleColor =
                    selected ? color(attr.colorOnSecondaryContainer) : color(attr.colorOnSurface);
            TextView name = styledText(item, attr.textAppearanceTitleMedium, titleColor);
            if (selected) name.setTypeface(name.getTypeface(), Typeface.BOLD);
            labels.addView(name);

            String summary = typeSummary(item);
            if (!summary.isEmpty()) {
                int subColor =
                        selected
                                ? ColorUtils.setAlphaComponent(
                                        color(attr.colorOnSecondaryContainer), 196)
                                : color(attr.colorOnSurfaceVariant);
                TextView sub = styledText(summary, attr.textAppearanceBodySmall, subColor);
                sub.setPadding(0, dp(2), 0, 0);
                sub.setMaxLines(1);
                sub.setEllipsize(TextUtils.TruncateAt.END);
                labels.addView(sub);
            }
            row.addView(labels, new LinearLayout.LayoutParams(0, -2, 1));

            if (selected) {
                row.addView(
                        glyph(R.drawable.ic_check, color(androidx.appcompat.R.attr.colorPrimary)),
                        new LinearLayout.LayoutParams(dp(22), dp(22)));
            } else {
                row.addView(
                        glyph(
                                R.drawable.ic_chevron,
                                ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 140)),
                        new LinearLayout.LayoutParams(dp(18), dp(18)));
            }

            row.setStateDescription(
                    getString(selected ? R.string.state_current_type : R.string.state_unselected));
            row.setFocusable(true);
            ripple(row);
            row.setOnClickListener(
                    v -> {
                        if (!item.equals(type)) {
                            Bundle previous = draft();
                            type = item;
                            if (editingNodeKey != null) carrySharedFields(previous, draft());
                        }
                        showForm();
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            if (group.getChildCount() > 0) lp.topMargin = dp(2);
            group.addView(row, lp);
            applyGroupShapes(group);
        }
    }

    private void showForm() {
        startPage(false);
        save = toolbar.getMenu().add(R.string.save);
        save.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        save.setOnMenuItemClickListener(
                item -> {
                    submit();
                    return true;
                });
        if (!editingSubscription) typeSelector();
        if (type.equals(SUB)) {
            field(
                    "url",
                    getString(R.string.subscription_url_hint),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI,
                    "");
            if (editingSubscription) inputs.get("url").getEditText().setKeyListener(null);
            inputs.get("url").setHelperText(getString(R.string.subscription_url_helper));
        } else nodeFields();
        field("name", getString(R.string.remarks_optional_hint), InputType.TYPE_CLASS_TEXT, "");
        closeGroup();
        error = new TextView(this);
        error.setTextColor(color(androidx.appcompat.R.attr.colorError));
        error.setPadding(dp(4), dp(10), dp(4), 0);
        error.setVisibility(View.GONE);
        error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(error);
        if (!editingSubscription && editingNodeKey == null) {
            heading(getString(R.string.other_add_methods));
            actionRow(
                    getString(R.string.scan_qr_code),
                    R.drawable.ic_scan,
                    () -> {
                        if (!getPackageManager()
                                .hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
                            showError(getString(R.string.scan_no_camera_add));
                            return;
                        }
                        scanner.launch(
                                MainActivity.scanOptions(getString(R.string.scan_node_or_sub_prompt)));
                    });
            actionRow(getString(R.string.import_links_or_file), R.drawable.ic_import_file, () -> openImport(null));
        }
        if (editingNodeKey != null) {
            ensureGroup(24);
            actionRow(getString(R.string.share_node), R.drawable.ic_export_file, this::shareNode);
            destructiveActionRow(
                    getString(R.string.delete_node),
                    R.drawable.ic_trash,
                    () -> {
                        if (isEditingNodeInUse()) {
                            showError(getString(R.string.disconnect_vpn_before_delete_node));
                            return;
                        }
                        String label = draft().getString("name", "").trim();
                        if (label.isEmpty()) label = draft().getString("address", "");
                        new MaterialAlertDialogBuilder(this)
                                .setTitle(R.string.delete_node_title)
                                .setMessage(label)
                                .setNegativeButton(R.string.cancel, null)
                                .setPositiveButton(R.string.delete, (d, w) -> model.delete(editingNodeKey))
                                .show();
                    });
        }
        updateSave();
    }

    private boolean isEditingNodeInUse() {
        if (editingNodeKey == null || !TunnelService.busy()) return false;
        String active = TunnelService.activeNodeKey;
        if (active != null) return editingNodeKey.equals(active);
        try (NodeStore store = new NodeStore(this)) {
            ProxyNode selected = store.selected();
            return selected != null && editingNodeKey.equals(selected.key);
        }
    }

    private void typeSelector() {
        closeGroup();
        LinearLayout card = new LinearLayout(this);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setMinimumHeight(dp(68));
        card.setPaddingRelative(dp(16), dp(12), dp(16), dp(12));
        card.setBackground(pillSurface(color(attr.colorSurfaceContainerHigh), 22));
        card.setClipToOutline(true);
        card.setContentDescription(getString(R.string.type_selector_desc, type));
        card.setFocusable(true);
        ripple(card);
        card.setOnClickListener(v -> showTypes());

        card.addView(
                iconBadge(
                        typeIcon(type),
                        color(attr.colorPrimaryContainer),
                        color(attr.colorOnPrimaryContainer),
                        42,
                        21),
                new LinearLayout.LayoutParams(dp(42), dp(42)));

        LinearLayout labels = new LinearLayout(this);
        labels.setOrientation(LinearLayout.VERTICAL);
        labels.setPaddingRelative(dp(14), 0, dp(10), 0);
        TextView eyebrow =
                styledText(
                        getString(R.string.type_title),
                        attr.textAppearanceLabelMedium,
                        color(attr.colorOnSurfaceVariant));
        labels.addView(eyebrow);
        TextView value = styledText(type, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        value.setTypeface(value.getTypeface(), Typeface.BOLD);
        value.setPadding(0, dp(2), 0, 0);
        labels.addView(value);
        card.addView(labels, new LinearLayout.LayoutParams(0, -2, 1));

        card.addView(
                glyph(R.drawable.ic_down, color(attr.colorOnSurfaceVariant)),
                new LinearLayout.LayoutParams(dp(20), dp(20)));

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(6);
        content.addView(card, lp);
    }

    private String yesNoChoice(String key, String label) {
        return choice(
                key,
                label,
                new String[] {"false", "true"},
                new String[] {getString(R.string.choice_no), getString(R.string.choice_yes)},
                "false");
    }

    private void nodeFields() {
        field(
                "address",
                getString(R.string.field_address),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI,
                "");
        String port =
                (type.equals("SOCKS5") || type.equals("SOCKS5-TLS"))
                        ? "1080"
                        : type.equals("HTTP")
                                ? "8080"
                                : type.equals("Shadowsocks")
                                        ? "8388"
                                        : type.equals("Snell")
                                                ? "6160"
                                                : type.equals("WireGuard")
                                                        ? "51820"
                                                        : type.equals("SSH") ? "22" : "443";
        field("port", getString(R.string.field_port), InputType.TYPE_CLASS_NUMBER, port);

        if (type.equals("WireGuard")) {
            field(
                    "privateKey",
                    getString(R.string.field_private_key),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field(
                    "publicKey",
                    getString(R.string.field_public_key),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
            field("localAddress", getString(R.string.field_local_address), InputType.TYPE_CLASS_TEXT, "172.16.0.2/32");
            field(
                    "presharedKey",
                    getString(R.string.field_preshared_key_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("mtu", getString(R.string.mtu), InputType.TYPE_CLASS_NUMBER, "1280");
            return;
        }

        if (type.equals("AnyTLS")) {
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("Hysteria2")) {
            field(
                    "password",
                    getString(R.string.field_auth_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            String obfs =
                    choice(
                            "obfs",
                            getString(R.string.field_obfs),
                            new String[] {"none", "salamander"},
                            new String[] {getString(R.string.choice_none), "salamander"},
                            "none");
            if (obfs.equals("salamander")) {
                field(
                        "obfsPassword",
                        getString(R.string.field_salamander_password),
                        InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                        "");
            }
            field("mport", getString(R.string.field_port_hopping_optional), InputType.TYPE_CLASS_TEXT, "");
            field("hopInterval", getString(R.string.field_hop_interval_optional), InputType.TYPE_CLASS_NUMBER, "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h3");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("TUIC")) {
            field(
                    "uuid",
                    "UUID",
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            choice(
                    "udpRelayMode",
                    getString(R.string.field_udp_relay_mode),
                    new String[] {"native", "quic"},
                    "native");
            field("heartbeatInterval", getString(R.string.field_heartbeat_optional), InputType.TYPE_CLASS_NUMBER, "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h3");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("Juicity")) {
            field(
                    "uuid",
                    "UUID",
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h3");
            field(
                    "pinnedSha256",
                    getString(R.string.field_pinned_sha256_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("MASQUE")) {
            field("localAddress", getString(R.string.field_local_address), InputType.TYPE_CLASS_TEXT, "172.16.0.2/32");
            field("mtu", getString(R.string.mtu), InputType.TYPE_CLASS_NUMBER, "1280");
            field("path", getString(R.string.field_uri_path_optional), InputType.TYPE_CLASS_TEXT, "/");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h3");
            field(
                    "privateKey",
                    getString(R.string.field_client_key_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field(
                    "token",
                    getString(R.string.field_token_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field(
                    "pinnedSha256",
                    getString(R.string.field_pinned_sha256_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("Hysteria")) {
            field(
                    "password",
                    getString(R.string.field_auth_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("upMbps", getString(R.string.field_up_mbps), InputType.TYPE_CLASS_NUMBER, "10");
            field("downMbps", getString(R.string.field_down_mbps), InputType.TYPE_CLASS_NUMBER, "50");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "hysteria");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("Brook")) {
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            String net =
                    choice(
                            "network",
                            getString(R.string.field_transport),
                            new String[] {"tcp", "ws"},
                            "tcp");
            if (net.equals("ws")) {
                String sec =
                        choice(
                                "security",
                                getString(R.string.field_security),
                                new String[] {"none", "tls"},
                                "none");
                field(
                        "path",
                        getString(R.string.field_transport_path, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "/ws");
                field(
                        "host",
                        getString(R.string.field_transport_host_optional, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "");
                if (sec.equals("tls")) {
                    field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
                    yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
                }
            } else {
                draft().putString("security", "none");
            }
            return;
        }

        if (type.equals("ShadowsocksR")) {
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            choice("method", getString(R.string.field_encryption), NodeLinks.SSR_METHODS, NodeLinks.SSR_METHODS[0]);
            String ssrProto =
                    choice(
                            "protocol",
                            getString(R.string.field_ssr_protocol),
                            NodeLinks.SSR_PROTOCOLS,
                            NodeLinks.SSR_PROTOCOLS[0]);
            if (!ssrProto.equals("origin")) {
                field("protocolParam", getString(R.string.field_ssr_protocol_param), InputType.TYPE_CLASS_TEXT, "");
            }
            String ssrObfs =
                    choice(
                            "obfs",
                            getString(R.string.field_ssr_obfs),
                            NodeLinks.SSR_OBFS,
                            NodeLinks.SSR_OBFS[0]);
            if (!ssrObfs.equals("plain")) {
                field("obfsParam", getString(R.string.field_ssr_obfs_param), InputType.TYPE_CLASS_TEXT, "");
            }
            return;
        }

        if (type.equals("Relay")) {
            field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            String sec =
                    choice(
                            "security",
                            getString(R.string.field_security),
                            new String[] {"none", "tls"},
                            "none");
            String net =
                    choice(
                            "network",
                            getString(R.string.field_transport),
                            new String[] {"tcp", "ws"},
                            "tcp");
            if (net.equals("ws")) {
                field(
                        "path",
                        getString(R.string.field_transport_path, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "/");
                field(
                        "host",
                        getString(R.string.field_transport_host_optional, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "");
            }
            if (sec.equals("tls")) {
                field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
                field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "");
                yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            }
            return;
        }

        if (type.equals("Snell")) {
            field(
                    "password",
                    getString(R.string.field_psk),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            choice(
                    "method",
                    getString(R.string.field_encryption),
                    NodeLinks.SNELL_METHODS,
                    NodeLinks.SNELL_METHODS[0]);
            return;
        }

        if (type.equals("HTTP2")) {
            field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h2");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("HTTP3")) {
            field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            yesNoChoice("padding", getString(R.string.field_padding));
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h3");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("NaiveProxy")) {
            field("user", getString(R.string.field_username), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            choice(
                    "padding",
                    getString(R.string.field_padding),
                    new String[] {"true", "false"},
                    new String[] {getString(R.string.choice_yes), getString(R.string.choice_no)},
                    "true");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "h2");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("SSH")) {
            field("user", getString(R.string.field_username), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field(
                    "sshPrivateKey",
                    getString(R.string.field_ssh_private_key_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE,
                    "");
            field(
                    "passphrase",
                    getString(R.string.field_ssh_passphrase_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field(
                    "hostKey",
                    getString(R.string.field_ssh_host_key_optional),
                    InputType.TYPE_CLASS_TEXT,
                    "");
            field(
                    "clientVersion",
                    getString(R.string.field_ssh_client_version_optional),
                    InputType.TYPE_CLASS_TEXT,
                    "");
            return;
        }

        if (type.equals("TrustTunnel")) {
            choice(
                    "network",
                    getString(R.string.field_transport),
                    new String[] {"http2", "http3"},
                    "http2");
            field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
            field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
            return;
        }

        if (type.equals("Sudoku")) {
            field(
                    "password",
                    getString(R.string.field_sudoku_key),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
            choice(
                    "method",
                    getString(R.string.field_encryption),
                    NodeLinks.SUDOKU_AEAD_METHODS,
                    NodeLinks.SUDOKU_AEAD_METHODS[0]);
            choice(
                    "tableType",
                    getString(R.string.field_sudoku_table_type),
                    NodeLinks.SUDOKU_TABLE_TYPES,
                    NodeLinks.SUDOKU_TABLE_TYPES[0]);
            choice(
                    "pureDownlink",
                    getString(R.string.field_sudoku_pure_downlink),
                    new String[] {"true", "false"},
                    new String[] {getString(R.string.choice_yes), getString(R.string.choice_no)},
                    "true");
            choice(
                    "httpMask",
                    getString(R.string.field_sudoku_http_mask),
                    new String[] {"true", "false"},
                    new String[] {getString(R.string.choice_yes), getString(R.string.choice_no)},
                    "true");
            field(
                    "paddingMin",
                    getString(R.string.field_sudoku_padding_min),
                    InputType.TYPE_CLASS_NUMBER,
                    "5");
            field(
                    "paddingMax",
                    getString(R.string.field_sudoku_padding_max),
                    InputType.TYPE_CLASS_NUMBER,
                    "15");
            field(
                    "customTable",
                    getString(R.string.field_sudoku_custom_table_optional),
                    InputType.TYPE_CLASS_TEXT,
                    "");
            field(
                    "httpMaskHost",
                    getString(R.string.field_sudoku_http_mask_host_optional),
                    InputType.TYPE_CLASS_TEXT,
                    "");
            field(
                    "httpMaskPath",
                    getString(R.string.field_sudoku_http_mask_path_optional),
                    InputType.TYPE_CLASS_TEXT,
                    "");
            return;
        }

        boolean vm = type.equals("VMess"),
                vl = type.equals("VLESS"),
                trojan = type.equals("Trojan");
        if (vm || vl)
            field(
                    "uuid",
                    "UUID",
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
        else {
            if (!trojan && !type.equals("Shadowsocks"))
                field("user", getString(R.string.field_username_optional), InputType.TYPE_CLASS_TEXT, "");
            field(
                    "password",
                    getString(
                            trojan || type.equals("Shadowsocks")
                                    ? R.string.field_password
                                    : R.string.field_password_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    "");
        }
        if (type.equals("Shadowsocks")) {
            choice("method", getString(R.string.field_encryption), NodeLinks.SS_METHODS, NodeLinks.SS_METHODS[0]);
            String plugin =
                    choice(
                            "plugin",
                            getString(R.string.field_plugin),
                            new String[] {"none", "v2ray-plugin", "shadow-tls"},
                            new String[] {
                                getString(R.string.choice_none),
                                "v2ray-plugin (WebSocket)",
                                "ShadowTLS v3"
                            },
                            "none");
            if (plugin.equals("v2ray-plugin")) {
                String ssSec =
                        choice(
                                "security",
                                getString(R.string.field_security),
                                new String[] {"none", "tls"},
                                "none");
                field(
                        "path",
                        getString(R.string.field_transport_path, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "/");
                field(
                        "host",
                        getString(R.string.field_transport_host_optional, "WebSocket"),
                        InputType.TYPE_CLASS_TEXT,
                        "");
                if (ssSec.equals("tls")) {
                    field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
                    yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
                }
            } else if (plugin.equals("shadow-tls")) {
                field(
                        "pluginPassword",
                        getString(R.string.field_shadowtls_password),
                        InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                        "");
                field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            }
        }
        if (vm)
            choice(
                    "method",
                    getString(R.string.field_encryption),
                    new String[] {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"},
                    "auto");
        if (vl)
            field(
                    "encryption",
                    getString(R.string.field_vless_encryption_optional),
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    "");
        if (vm || vl || trojan) {
            String security =
                    choice(
                            "security",
                            getString(R.string.field_security),
                            vl
                                    ? new String[] {"tls", "none", "reality"}
                                    : new String[] {"tls", "none"},
                            "tls");
            String[] netOptions =
                    security.equals("reality")
                            ? new String[] {"tcp", "grpc", "xhttp"}
                            : NodeLinks.TRANSPORTS;
            String currentNet = draft().getString("network", "tcp");
            if (!java.util.Arrays.asList(netOptions).contains(currentNet)) {
                draft().putString("network", "tcp");
            }
            String net = choice("network", getString(R.string.field_transport), netOptions, "tcp");
            if (net.equals("ws") || net.equals("httpupgrade") || net.equals("xhttp")) {
                String prefix =
                        net.equals("ws")
                                ? "WebSocket"
                                : net.equals("httpupgrade") ? "HTTPUpgrade" : "XHTTP";
                field("path", getString(R.string.field_transport_path, prefix), InputType.TYPE_CLASS_TEXT, "/");
                field("host", getString(R.string.field_transport_host_optional, prefix), InputType.TYPE_CLASS_TEXT, "");
            } else if (net.equals("grpc")) {
                field("serviceName", getString(R.string.field_grpc_service_name), InputType.TYPE_CLASS_TEXT, "");
                field("host", getString(R.string.field_transport_host_optional, "gRPC"), InputType.TYPE_CLASS_TEXT, "");
                choice("mode", getString(R.string.field_grpc_mode), new String[] {"gun", "multi"}, "gun");
            }
            if (!security.equals("none")) {
                field(
                        "sni",
                        getString(
                                security.equals("reality")
                                        ? R.string.field_sni_required
                                        : R.string.field_sni_optional),
                        InputType.TYPE_CLASS_TEXT,
                        "");
                if (security.equals("reality")) {
                    field("pbk", getString(R.string.field_reality_pbk), InputType.TYPE_CLASS_TEXT, "");
                    field("sid", getString(R.string.field_short_id_optional), InputType.TYPE_CLASS_TEXT, "");
                }
                field("fp", getString(R.string.field_fingerprint_optional), InputType.TYPE_CLASS_TEXT, "");
                if (security.equals("tls")) {
                    field("alpn", getString(R.string.field_alpn_optional), InputType.TYPE_CLASS_TEXT, "");
                    yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
                }
            }
            if (vl && net.equals("tcp"))
                choice(
                        "flow",
                        getString(R.string.field_flow),
                        new String[] {"none", "xtls-rprx-vision"},
                        new String[] {getString(R.string.choice_none), "xtls-rprx-vision"},
                        "none");
            if (trojan) {
                String ssMethod =
                        choice(
                                "ssMethod",
                                getString(R.string.field_trojan_ss_method),
                                new String[] {
                                    "none",
                                    "aes-128-gcm",
                                    "aes-256-gcm",
                                    "chacha20-ietf-poly1305"
                                },
                                new String[] {
                                    getString(R.string.choice_none),
                                    "aes-128-gcm",
                                    "aes-256-gcm",
                                    "chacha20-ietf-poly1305"
                                },
                                "none");
                if (!ssMethod.equals("none")) {
                    field(
                            "ssPassword",
                            getString(R.string.field_trojan_ss_password),
                            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
                            "");
                }
                String h2mux = yesNoChoice("h2mux", getString(R.string.field_h2mux));
                if ("true".equals(h2mux)) {
                    yesNoChoice("muxPadding", getString(R.string.field_mux_padding));
                }
            }
        } else if (type.equals("HTTPS") || type.equals("SOCKS5-TLS")) {
            field("sni", getString(R.string.field_sni_optional), InputType.TYPE_CLASS_TEXT, "");
            yesNoChoice("insecure", getString(R.string.field_skip_cert_verify));
        }
    }

    private void field(String key, String hint, int keyboard, String initial) {
        closeGroup();
        TextInputLayout box =
                (TextInputLayout) getLayoutInflater().inflate(R.layout.add_field, content, false);
        box.setHint(hint);
        EditText edit = box.getEditText();
        edit.setSaveEnabled(false);
        edit.setInputType(keyboard);
        edit.setSingleLine(true);
        edit.setTag(key);
        if ((keyboard & InputType.TYPE_MASK_VARIATION) == InputType.TYPE_TEXT_VARIATION_PASSWORD)
            box.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
        Bundle b = draft();
        String value = b.getString(key, initial);
        edit.setText(value);
        b.putString(key, value);
        edit.addTextChangedListener(
                new TextWatcher() {
                    public void beforeTextChanged(
                            CharSequence s, int start, int count, int after) {}

                    public void onTextChanged(CharSequence s, int start, int before, int count) {
                        b.putString(key, s.toString());
                        box.setError(null);
                        if (error != null) error.setVisibility(View.GONE);
                        updateSave();
                    }

                    public void afterTextChanged(Editable e) {}
                });
        inputs.put(key, box);
        content.addView(box);
    }

    private String choice(String key, String label, String[] options, String initial) {
        return choice(key, label, options, options, initial);
    }

    private String choice(
            String key, String label, String[] values, String[] labels, String initial) {
        String current = draft().getString(key, initial);
        if ("无".equals(current)) current = "none";
        else if ("是".equals(current)) current = "true";
        else if ("否".equals(current)) current = "false";
        int idx = java.util.Arrays.asList(values).indexOf(current);
        if (idx < 0) {
            current = initial;
            idx = Math.max(0, java.util.Arrays.asList(values).indexOf(current));
        }
        String display = labels[idx];
        draft().putString(key, current);
        LinearLayout group = ensureGroup(14);
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(60));
        row.setPaddingRelative(dp(14), dp(10), dp(14), dp(10));
        row.setClipToOutline(true);
        row.setTag(Boolean.FALSE);
        row.setContentDescription(getString(R.string.choice_row_desc, label, display));

        row.addView(
                iconBadge(
                        choiceIcon(key),
                        color(attr.colorSurfaceContainerHighest),
                        color(attr.colorOnSurfaceVariant),
                        38,
                        19),
                new LinearLayout.LayoutParams(dp(38), dp(38)));

        TextView title = styledText(label, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        title.setPaddingRelative(dp(14), 0, dp(10), 0);
        title.setMaxLines(1);
        title.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));

        TextView valuePill =
                styledText(
                        display,
                        attr.textAppearanceLabelLarge,
                        color(attr.colorOnSecondaryContainer));
        valuePill.setTypeface(valuePill.getTypeface(), Typeface.BOLD);
        valuePill.setBackground(pillSurface(color(attr.colorSecondaryContainer), 999));
        valuePill.setPaddingRelative(dp(12), dp(5), dp(12), dp(5));
        valuePill.setMaxWidth(dp(168));
        valuePill.setSingleLine(true);
        valuePill.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(-2, -2);
        pillLp.setMarginEnd(dp(8));
        row.addView(valuePill, pillLp);

        row.addView(
                glyph(R.drawable.ic_down, ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 180)),
                new LinearLayout.LayoutParams(dp(18), dp(18)));

        final int checked = idx;
        row.setFocusable(true);
        ripple(row);
        row.setOnClickListener(
                v ->
                        new MaterialAlertDialogBuilder(this)
                                .setTitle(label)
                                .setSingleChoiceItems(
                                        labels,
                                        checked,
                                        (dialog, i) -> {
                                            dialog.dismiss();
                                            int y = scroll.getScrollY();
                                            draft().putString(key, values[i]);
                                            showForm();
                                            scroll.post(() -> scroll.scrollTo(0, y));
                                        })
                                .setNegativeButton(R.string.cancel, null)
                                .show());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        if (group.getChildCount() > 0) lp.topMargin = dp(2);
        group.addView(row, lp);
        applyGroupShapes(group);
        return current;
    }

    private void actionRow(String label, int icon, Runnable onClick) {
        LinearLayout group = ensureGroup(0);
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(60));
        row.setPaddingRelative(dp(14), dp(10), dp(14), dp(10));
        row.setClipToOutline(true);
        row.setTag(Boolean.FALSE);

        row.addView(
                iconBadge(
                        icon,
                        color(attr.colorSecondaryContainer),
                        color(attr.colorOnSecondaryContainer),
                        40,
                        20),
                new LinearLayout.LayoutParams(dp(40), dp(40)));

        TextView title = styledText(label, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        title.setPaddingRelative(dp(14), 0, dp(10), 0);
        row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));

        row.addView(
                glyph(
                        R.drawable.ic_chevron,
                        ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 140)),
                new LinearLayout.LayoutParams(dp(18), dp(18)));

        row.setFocusable(true);
        ripple(row);
        row.setOnClickListener(v -> onClick.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        if (group.getChildCount() > 0) lp.topMargin = dp(2);
        group.addView(row, lp);
        applyGroupShapes(group);
    }

    private void destructiveActionRow(String label, int icon, Runnable onClick) {
        LinearLayout group = ensureGroup(24);
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(60));
        row.setPaddingRelative(dp(14), dp(10), dp(14), dp(10));
        row.setClipToOutline(true);
        row.setTag(Boolean.FALSE);

        row.addView(
                iconBadge(
                        icon,
                        color(attr.colorErrorContainer),
                        color(attr.colorOnErrorContainer),
                        40,
                        20),
                new LinearLayout.LayoutParams(dp(40), dp(40)));

        TextView title =
                styledText(label, attr.textAppearanceTitleMedium, color(androidx.appcompat.R.attr.colorError));
        title.setPaddingRelative(dp(14), 0, dp(10), 0);
        row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));

        row.setFocusable(true);
        ripple(row);
        row.setOnClickListener(v -> onClick.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        if (group.getChildCount() > 0) lp.topMargin = dp(2);
        group.addView(row, lp);
        applyGroupShapes(group);
        closeGroup();
    }

    private void shareNode() {
        if (busy) return;
        InputMethodManager imm = getSystemService(InputMethodManager.class);
        if (imm != null) imm.hideSoftInputFromWindow(content.getWindowToken(), 0);
        try {
            String link = buildNodeLink();
            ProxyNode node = ProxyNode.parse(link);
            showShareSheet(link, node);
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
        }
    }

    private void showShareSheet(String link, ProxyNode node) {
        dismissActiveDialog();
        BottomSheetDialog sheet = new BottomSheetDialog(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPaddingRelative(dp(20), dp(12), dp(20), dp(20));

        View handle = new View(this);
        handle.setBackground(
                pillSurface(
                        ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 102), 2));
        LinearLayout.LayoutParams handleLp = new LinearLayout.LayoutParams(dp(36), dp(4));
        handleLp.gravity = Gravity.CENTER_HORIZONTAL;
        handleLp.bottomMargin = dp(14);
        root.addView(handle, handleLp);

        TextView title =
                styledText(
                        getString(R.string.share_node),
                        attr.textAppearanceTitleLarge,
                        color(attr.colorOnSurface));
        title.setTypeface(title.getTypeface(), Typeface.BOLD);
        title.setPaddingRelative(dp(4), 0, dp(4), 0);
        root.addView(title);

        TextView subtitle =
                styledText(
                        node.name,
                        attr.textAppearanceBodyMedium,
                        color(attr.colorOnSurfaceVariant));
        subtitle.setPaddingRelative(dp(4), dp(2), dp(4), dp(16));
        subtitle.setMaxLines(1);
        subtitle.setEllipsize(TextUtils.TruncateAt.END);
        root.addView(subtitle);

        LinearLayout options = new LinearLayout(this);
        options.setOrientation(LinearLayout.VERTICAL);
        addSheetOption(
                options,
                getString(R.string.share_option_url),
                R.drawable.ic_link,
                () -> {
                    copyShareUrl(link);
                    sheet.dismiss();
                });
        addSheetOption(
                options,
                getString(R.string.share_option_qr_code),
                R.drawable.ic_scan,
                () -> {
                    sheet.dismiss();
                    showQrDialog(link, node.name, node.description() + " · " + node.endpoint());
                });
        root.addView(options, new LinearLayout.LayoutParams(-1, -2));

        MaterialButton cancel = new MaterialButton(this);
        cancel.setText(R.string.cancel);
        cancel.setAllCaps(false);
        cancel.setCornerRadius(dp(26));
        cancel.setMinimumHeight(dp(52));
        cancel.setInsetTop(0);
        cancel.setInsetBottom(0);
        cancel.setElevation(0);
        cancel.setStateListAnimator(null);
        cancel.setBackgroundTintList(
                ColorStateList.valueOf(color(attr.colorSurfaceContainerHighest)));
        cancel.setTextColor(color(attr.colorOnSurface));
        cancel.setOnClickListener(v -> sheet.dismiss());
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(-1, -2);
        cancelLp.topMargin = dp(12);
        root.addView(cancel, cancelLp);

        sheet.setContentView(root);
        sheet.setOnDismissListener(
                d -> {
                    if (activeDialog == sheet) activeDialog = null;
                });
        sheet.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        sheet.getBehavior().setSkipCollapsed(true);
        activeDialog = sheet;
        sheet.show();
    }

    private void addSheetOption(LinearLayout group, String label, int icon, Runnable onClick) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(60));
        row.setPaddingRelative(dp(14), dp(10), dp(14), dp(10));
        row.setClipToOutline(true);
        row.setTag(Boolean.FALSE);

        row.addView(
                iconBadge(
                        icon,
                        color(attr.colorSecondaryContainer),
                        color(attr.colorOnSecondaryContainer),
                        40,
                        20),
                new LinearLayout.LayoutParams(dp(40), dp(40)));

        TextView title =
                styledText(label, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        title.setPaddingRelative(dp(14), 0, dp(10), 0);
        row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));

        row.addView(
                glyph(
                        R.drawable.ic_chevron,
                        ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 140)),
                new LinearLayout.LayoutParams(dp(18), dp(18)));

        row.setFocusable(true);
        ripple(row);
        row.setOnClickListener(v -> onClick.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        if (group.getChildCount() > 0) lp.topMargin = dp(2);
        group.addView(row, lp);
        applyGroupShapes(group);
    }

    private void copyShareUrl(String link) {
        ClipboardManager clipboard = getSystemService(ClipboardManager.class);
        if (clipboard == null) {
            Toast.makeText(this, R.string.share_url_copy_failed, Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData clip = ClipData.newPlainText(getString(R.string.share_node), link);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        clipboard.setPrimaryClip(clip);
        Toast.makeText(this, R.string.share_url_copied, Toast.LENGTH_SHORT).show();
    }

    private void showQrDialog(String link, String titleText, String subtitleText) {
        Bitmap qrBitmap;
        try {
            qrBitmap = NodeShareQr.renderBitmap(link, NodeShareQr.QR_SIZE_PX);
        } catch (WriterException | IllegalArgumentException e) {
            qrLink = null;
            qrTitle = null;
            qrSubtitle = null;
            showError(getString(R.string.share_qr_generate_failed));
            return;
        }
        dismissActiveDialog();
        qrLink = link;
        qrTitle = titleText;
        qrSubtitle = subtitleText;

        ScrollView container = new ScrollView(this);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setGravity(Gravity.CENTER_HORIZONTAL);
        body.setPaddingRelative(dp(24), dp(24), dp(24), dp(20));

        String headingText =
                (titleText == null || titleText.trim().isEmpty())
                        ? getString(R.string.share_option_qr_code)
                        : titleText;
        TextView title =
                styledText(headingText, attr.textAppearanceHeadlineSmall, color(attr.colorOnSurface));
        title.setTypeface(title.getTypeface(), Typeface.BOLD);
        title.setGravity(Gravity.CENTER_HORIZONTAL);
        title.setMaxLines(2);
        title.setEllipsize(TextUtils.TruncateAt.END);
        body.addView(title, new LinearLayout.LayoutParams(-1, -2));

        if (subtitleText != null && !subtitleText.isEmpty()) {
            TextView subtitle =
                    styledText(
                            subtitleText,
                            attr.textAppearanceBodySmall,
                            color(attr.colorOnSurfaceVariant));
            subtitle.setGravity(Gravity.CENTER_HORIZONTAL);
            subtitle.setMaxLines(2);
            subtitle.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(-1, -2);
            subLp.topMargin = dp(4);
            body.addView(subtitle, subLp);
        }

        FrameLayout qrCard = new FrameLayout(this);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(Color.WHITE);
        cardBg.setCornerRadius(dp(24));
        cardBg.setStroke(
                dp(1), ColorUtils.setAlphaComponent(color(attr.colorOutlineVariant), 180));
        qrCard.setBackground(cardBg);
        qrCard.setPadding(dp(14), dp(14), dp(14), dp(14));

        ImageView qrView = new ImageView(this);
        qrView.setImageBitmap(qrBitmap);
        qrView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        qrView.setContentDescription(getString(R.string.share_qr_code_desc));
        qrCard.addView(qrView, new FrameLayout.LayoutParams(dp(232), dp(232), Gravity.CENTER));

        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(-2, -2);
        cardLp.topMargin = dp(18);
        body.addView(qrCard, cardLp);

        MaterialButton saveBtn = new MaterialButton(this);
        saveBtn.setText(R.string.save_to_gallery);
        saveBtn.setAllCaps(false);
        saveBtn.setCornerRadius(dp(26));
        saveBtn.setMinimumHeight(dp(52));
        saveBtn.setInsetTop(0);
        saveBtn.setInsetBottom(0);
        saveBtn.setOnClickListener(
                v -> {
                    saveBtn.setEnabled(false);
                    saveBtn.setText(R.string.saving);
                    model.saveQrToGallery(
                            qrBitmap,
                            headingText,
                            ok -> {
                                Toast.makeText(
                                                getApplicationContext(),
                                                ok
                                                        ? R.string.qr_saved_to_gallery
                                                        : R.string.qr_save_failed,
                                                Toast.LENGTH_SHORT)
                                        .show();
                                if (!isFinishing() && !isDestroyed()) {
                                    saveBtn.setEnabled(true);
                                    saveBtn.setText(R.string.save_to_gallery);
                                }
                            });
                });
        LinearLayout.LayoutParams saveLp = new LinearLayout.LayoutParams(-1, -2);
        saveLp.topMargin = dp(20);
        body.addView(saveBtn, saveLp);

        MaterialButton closeBtn =
                new MaterialButton(this, null, androidx.appcompat.R.attr.borderlessButtonStyle);
        closeBtn.setText(R.string.close);
        closeBtn.setAllCaps(false);
        closeBtn.setCornerRadius(dp(24));
        closeBtn.setMinimumHeight(dp(48));
        closeBtn.setInsetTop(0);
        closeBtn.setInsetBottom(0);
        closeBtn.setTextColor(color(attr.colorOnSurfaceVariant));
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(-1, -2);
        closeLp.topMargin = dp(4);
        body.addView(closeBtn, closeLp);

        container.addView(body, new ScrollView.LayoutParams(-1, -2));

        AlertDialog dialog = new MaterialAlertDialogBuilder(this).setView(container).create();
        closeBtn.setOnClickListener(v -> dialog.dismiss());
        dialog.setOnDismissListener(
                d -> {
                    if (activeDialog == dialog) activeDialog = null;
                    if (!isChangingConfigurations()) {
                        qrLink = null;
                        qrTitle = null;
                        qrSubtitle = null;
                    }
                });
        activeDialog = dialog;
        dialog.show();
    }

    private void dismissActiveDialog() {
        if (activeDialog != null) {
            Dialog d = activeDialog;
            activeDialog = null;
            if (d.isShowing()) d.dismiss();
        }
    }

    private void heading(String text) {
        closeGroup();
        TextView h = styledText(text, attr.textAppearanceLabelLarge, color(androidx.appcompat.R.attr.colorPrimary));
        h.setTypeface(h.getTypeface(), Typeface.BOLD);
        h.setLetterSpacing(0.03f);
        h.setPaddingRelative(dp(12), content.getChildCount() == 0 ? dp(4) : dp(22), dp(12), dp(8));
        h.setAccessibilityHeading(true);
        content.addView(h);
    }

    private void openImport(String text) {
        Intent intent = new Intent(this, ImportActivity.class);
        if (text != null) intent.putExtra("link", text);
        importer.launch(intent);
    }

    private void updateSave() {
        if (save == null) return;
        Bundle b = draft();
        boolean ready =
                type.equals(SUB)
                        ? !b.getString("url", "").trim().isEmpty()
                        : !b.getString("address", "").trim().isEmpty()
                                && !b.getString("port", "").isEmpty();
        if (type.equals("VMess")
                || type.equals("VLESS")
                || type.equals("TUIC")
                || type.equals("Juicity"))
            ready &= !b.getString("uuid", "").isEmpty();
        if (type.equals("Shadowsocks")
                || type.equals("ShadowsocksR")
                || type.equals("Trojan")
                || type.equals("AnyTLS")
                || type.equals("Hysteria2")
                || type.equals("TUIC")
                || type.equals("Juicity")
                || type.equals("Snell")
                || type.equals("Brook")
                || type.equals("NaiveProxy"))
            ready &= !b.getString("password", "").isEmpty();
        if (type.equals("Shadowsocks") && "shadow-tls".equals(b.getString("plugin", "none")))
            ready &= !b.getString("pluginPassword", "").trim().isEmpty();
        if (type.equals("Trojan") && !"none".equals(b.getString("ssMethod", "none")))
            ready &= !b.getString("ssPassword", "").isEmpty();
        if (type.equals("NaiveProxy"))
            ready &= !b.getString("user", "").isEmpty();
        if (type.equals("WireGuard"))
            ready &= !b.getString("privateKey", "").trim().isEmpty()
                    && !b.getString("publicKey", "").trim().isEmpty();
        save.setEnabled(ready && !busy);
        save.setTitle(busy ? R.string.saving : R.string.save);
    }

    private String buildNodeLink() {
        Map<String, String> fields = new LinkedHashMap<>();
        for (String key : inputs.keySet()) fields.put(key, draft().getString(key, ""));
        for (String key :
                new String[] {
                    "method",
                    "protocol",
                    "network",
                    "mode",
                    "security",
                    "flow",
                    "obfs",
                    "plugin",
                    "ssMethod",
                    "h2mux",
                    "muxPadding",
                    "insecure",
                    "udpRelayMode",
                    "padding"
                }) {
            if (draft().containsKey(key)) fields.put(key, draft().getString(key));
        }
        if (NodeLinks.isTruthyFlag(fields.get("insecure"))) {
            fields.put("insecure", "true");
        } else {
            fields.remove("insecure");
        }
        if ("reality".equals(fields.get("security"))) {
            if (fields.getOrDefault("sni", "").trim().isEmpty())
                throw new IllegalArgumentException(getString(R.string.error_reality_sni_required));
        }
        String flow = fields.get("flow");
        String vlessEnc = fields.getOrDefault("encryption", "").trim();
        boolean hasNativeEnc =
                type.equals("VLESS")
                        && !vlessEnc.isEmpty()
                        && !vlessEnc.equalsIgnoreCase("none");
        if ("无".equals(flow)
                || "none".equals(flow)
                || !"tcp".equals(fields.get("network"))
                || ("none".equals(fields.get("security")) && !hasNativeEnc)) fields.remove("flow");
        String link = NodeLinks.fromFields(type, fields);
        ProxyNode.parse(link);
        return link;
    }

    private void submit() {
        String name = draft().getString("name", "").trim();
        try {
            if (type.equals(SUB)) {
                model.save(
                        true,
                        SubscriptionFeed.address(draft().getString("url", "")).toString(),
                        name);
                return;
            }
            String link = buildNodeLink();
            if (editingNodeKey != null) model.update(editingNodeKey, link);
            else model.save(false, link, name);
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
        }
    }

    private void showError(String text) {
        if (error == null) return;
        error.setText(text);
        error.setVisibility(View.VISIBLE);
        scroll.post(() -> scroll.smoothScrollTo(0, error.getTop()));
    }

    private void setEnabled(View v, boolean enabled) {
        v.setEnabled(enabled);
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup g = (android.view.ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) setEnabled(g.getChildAt(i), enabled);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString("type", type);
        state.putBoolean("picking", picking);
        state.putBoolean("editing", editingSubscription);
        state.putString("editingNodeKey", editingNodeKey);
        state.putString("qrLink", qrLink);
        state.putString("qrTitle", qrTitle);
        state.putString("qrSubtitle", qrSubtitle);
        state.putBundle("drafts", drafts);
    }

    @Override
    protected void onDestroy() {
        dismissActiveDialog();
        super.onDestroy();
    }
}
