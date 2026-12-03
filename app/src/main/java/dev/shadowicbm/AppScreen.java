package dev.shadowicbm;

import android.content.res.Configuration;
import android.graphics.Insets;
import android.os.Build;
import android.os.LocaleList;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import androidx.appcompat.app.AppCompatActivity;
import java.util.Locale;

abstract class AppScreen extends AppCompatActivity {
    void showLayout(int layout) {
        if (Build.VERSION.SDK_INT < 33) {
            LocaleList locales = getResources().getConfiguration().getLocales();
            if (!locales.isEmpty()) Locale.setDefault(locales.get(0));
        }
        getWindow().setDecorFitsSystemWindows(false);
        setContentView(layout);
        boolean light = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                != Configuration.UI_MODE_NIGHT_YES;
        int bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
        getWindow().getInsetsController().setSystemBarsAppearance(light ? bars : 0, bars);
        View page = findViewById(R.id.page);
        View nav = findViewById(R.id.navigation);
        boolean bottomNav = nav instanceof com.google.android.material.bottomnavigation.BottomNavigationView;
        page.setOnApplyWindowInsetsListener((view, insets) -> {
            Insets padding = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime()
                    | WindowInsets.Type.displayCutout());
            if (bottomNav) {
                view.setPadding(padding.left, padding.top, padding.right, 0);
                nav.setPadding(nav.getPaddingLeft(), nav.getPaddingTop(), nav.getPaddingRight(), padding.bottom);
            } else {
                view.setPadding(padding.left, padding.top, padding.right, padding.bottom);
            }
            // The page owns these insets, including the bottom navigation and IME.
            return WindowInsets.CONSUMED;
        });
        page.requestApplyInsets();
    }
}
