package dev.shadowicbm;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.provider.Settings;

import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * Opt-in hardware identifier (HWID) and device metadata header support for subscription panels
 * compatible with Hiddify / Remnawave conventions.
 */
final class DeviceHwid {
    static final String PREF_ENABLED = "hwid_enabled";
    static final String PREF_VALUE = "hwid_value";
    private static final SecureRandom RANDOM = new SecureRandom();

    private DeviceHwid() {}

    static boolean isEnabled(SharedPreferences prefs) {
        return prefs != null && prefs.getBoolean(PREF_ENABLED, false);
    }

    static void setEnabled(SharedPreferences prefs, boolean enabled) {
        if (prefs == null) return;
        prefs.edit().putBoolean(PREF_ENABLED, enabled).apply();
    }

    static String getOrCreate(Context context) {
        if (context == null) return "";
        SharedPreferences prefs =
                context.getApplicationContext()
                        .getSharedPreferences("client", Context.MODE_PRIVATE);
        String existing = prefs.getString(PREF_VALUE, "");
        if (isValidHwid(existing)) return existing;
        String androidId = "";
        try {
            String raw =
                    Settings.Secure.getString(
                            context.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (raw != null) androidId = raw;
        } catch (RuntimeException ignored) {
        }
        String derived = androidId.isEmpty() ? generateRandomHwid() : deriveHwid(androidId);
        prefs.edit().putString(PREF_VALUE, derived).apply();
        return derived;
    }

    static String reset(Context context) {
        String next = generateRandomHwid();
        if (context != null) {
            SharedPreferences prefs =
                    context.getApplicationContext()
                            .getSharedPreferences("client", Context.MODE_PRIVATE);
            prefs.edit().putString(PREF_VALUE, next).apply();
        }
        return next;
    }

    static boolean isValidHwid(String value) {
        return value != null && value.matches("[0-9a-f]{16}");
    }

    static String deriveHwid(String seed) {
        try {
            byte[] digest =
                    MessageDigest.getInstance("SHA-256")
                            .digest(("shadowicbm-hwid:" + (seed == null ? "" : seed))
                                    .getBytes(StandardCharsets.UTF_8));
            return hexPrefix(digest, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String generateRandomHwid() {
        byte[] bytes = new byte[8];
        RANDOM.nextBytes(bytes);
        return hexPrefix(bytes, 8);
    }

    private static String hexPrefix(byte[] bytes, int count) {
        StringBuilder sb = new StringBuilder(count * 2);
        for (int i = 0; i < count && i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            if (v < 16) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    static void applyHeaders(Context context, HttpURLConnection connection) {
        if (context == null || connection == null) return;
        SharedPreferences prefs =
                context.getApplicationContext()
                        .getSharedPreferences("client", Context.MODE_PRIVATE);
        if (!isEnabled(prefs)) return;
        String hwid = getOrCreate(context);
        if (hwid.isEmpty()) return;
        connection.setRequestProperty("x-hwid", hwid);
        connection.setRequestProperty("x-device-os", "Android");
        if (Build.VERSION.RELEASE != null && !Build.VERSION.RELEASE.isEmpty()) {
            connection.setRequestProperty("x-ver-os", Build.VERSION.RELEASE);
        }
        String model = deviceModel();
        if (!model.isEmpty()) {
            connection.setRequestProperty("x-device-model", model);
        }
        connection.setRequestProperty("x-app-version", BuildConfig.VERSION_NAME);
    }

    static String deviceModel() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        if (manufacturer.isEmpty()) return model;
        if (model.isEmpty()) return manufacturer;
        if (model.toLowerCase(Locale.ROOT).startsWith(manufacturer.toLowerCase(Locale.ROOT))) {
            return model;
        }
        return manufacturer + " " + model;
    }
}
