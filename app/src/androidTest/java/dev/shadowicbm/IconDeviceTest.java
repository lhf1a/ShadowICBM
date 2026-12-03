package dev.shadowicbm;

import static org.junit.Assert.*;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.AdaptiveIconDrawable;
import android.graphics.drawable.Drawable;
import android.os.Build;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.io.FileOutputStream;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class IconDeviceTest {
    @Test public void installedPackageExposesAdaptiveBrandAndNavigationStates() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        ApplicationInfo info = context.getApplicationInfo();
        assertEquals("ShadowICBM", info.loadLabel(context.getPackageManager()).toString());
        Drawable launcher = info.loadIcon(context.getPackageManager());
        assertTrue(launcher instanceof AdaptiveIconDrawable);
        AdaptiveIconDrawable adaptive = (AdaptiveIconDrawable) launcher;
        if (Build.VERSION.SDK_INT >= 33) assertNotNull(adaptive.getMonochrome());
        if ("true".equals(InstrumentationRegistry.getArguments().getString("capturePages"))) {
            try (FileOutputStream file = new FileOutputStream(new File(context.getCacheDir(), "icbm-launcher.png"))) {
                assertTrue(render(adaptive, 256).compress(Bitmap.CompressFormat.PNG, 100, file));
            }
        }
        for (int id : new int[]{R.drawable.ic_home, R.drawable.ic_folder, R.drawable.ic_data, R.drawable.ic_settings}) {
            Drawable icon = context.getDrawable(id);
            icon.setState(new int[]{});
            Bitmap outline = render(icon, 64);
            icon.setState(new int[]{android.R.attr.state_checked});
            assertFalse("Selected icon should visibly change", outline.sameAs(render(icon, 64)));
        }
        android.content.pm.ServiceInfo tile =
                context.getPackageManager()
                        .getServiceInfo(
                                new android.content.ComponentName(context, TunnelTileService.class),
                                0);
        assertTrue(tile.exported);
        assertEquals(android.Manifest.permission.BIND_QUICK_SETTINGS_TILE, tile.permission);
    }

    private static Bitmap render(Drawable icon, int size) {
        Bitmap bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        icon.setBounds(0, 0, size, size);
        icon.draw(new Canvas(bitmap));
        return bitmap;
    }
}
