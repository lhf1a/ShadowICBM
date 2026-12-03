package dev.shadowicbm;

import android.app.Application;
import android.content.Context;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.os.LocaleListCompat;
import java.util.Locale;

public final class ClientApp extends Application {
    static final String THEME_SYSTEM = "system";
    static final String THEME_LIGHT = "light";
    static final String THEME_DARK = "dark";
    static final String LANG_SYSTEM = "";
    static final String LANG_EN = "en";
    static final String LANG_ZH = "zh";
    static Context appContext;

    @Override public void onCreate() {
        super.onCreate();
        appContext = getApplicationContext();
        applyTheme(getSharedPreferences("client", MODE_PRIVATE).getString("theme", THEME_SYSTEM));
    }

    static String normalizeTheme(String theme) {
        if (THEME_LIGHT.equals(theme) || "浅色".equals(theme)) return THEME_LIGHT;
        if (THEME_DARK.equals(theme) || "深色".equals(theme)) return THEME_DARK;
        return THEME_SYSTEM;
    }

    static void applyTheme(String theme) {
        String normalized = normalizeTheme(theme);
        int mode = AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM;
        if (THEME_LIGHT.equals(normalized)) mode = AppCompatDelegate.MODE_NIGHT_NO;
        if (THEME_DARK.equals(normalized)) mode = AppCompatDelegate.MODE_NIGHT_YES;
        AppCompatDelegate.setDefaultNightMode(mode);
    }

    static String normalizeLanguage(String tag) {
        if (tag == null || tag.trim().isEmpty()) return LANG_SYSTEM;
        String lower = tag.trim().toLowerCase(Locale.ROOT);
        if (lower.equals("zh") || lower.startsWith("zh-") || lower.startsWith("zh_")) {
            return LANG_ZH;
        }
        return LANG_EN;
    }

    static String currentLanguage() {
        LocaleListCompat locales = AppCompatDelegate.getApplicationLocales();
        if (locales.isEmpty()) return LANG_SYSTEM;
        Locale first = locales.get(0);
        return first == null ? LANG_SYSTEM : normalizeLanguage(first.toLanguageTag());
    }

    static void applyLanguage(String langKey) {
        String normalized = normalizeLanguage(langKey);
        if (normalized.equals(currentLanguage())) return;
        LocaleListCompat target =
                normalized.isEmpty()
                        ? LocaleListCompat.getEmptyLocaleList()
                        : LocaleListCompat.forLanguageTags(normalized);
        AppCompatDelegate.setApplicationLocales(target);
        TunnelTileService.sync(appContext);
    }
}
