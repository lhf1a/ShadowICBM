package dev.shadowicbm;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class ImportOptionsDeviceTest {
    @Test public void renamingAndOverwritingRoundTripInExport() {
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String test = "import-" + UUID.randomUUID();
        File db = new File(target.getCacheDir(), test);
        Context isolated = new ContextWrapper(target) {
            @Override public File getDatabasePath(String name) { return db; }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                return target.getSharedPreferences(test, mode);
            }
        };
        try (NodeStore store = new NodeStore(isolated)) {
            String first = link("Group", 3001), second = link("Group", 3002);
            store.preferences.edit().putBoolean("rename", true).apply();
            assertEquals(2, store.importLinks(first + "\n" + second));
            String[] exported = store.exportNodes().trim().split("\n");
            assertEquals(VmessNode.parse(second).key, VmessNode.parse(exported[1]).key);
            assertEquals("Group (2)", VmessNode.parse(exported[1]).name);
            assertEquals(0, store.importLinks(first));
            store.preferences.edit().putBoolean("overwrite", true).apply();
            assertEquals(1, store.importLinks(link("Other", 3001)));
            assertEquals("Other", store.selected().name);
            assertEquals(2, store.nodes().size());
        } finally {
            android.database.sqlite.SQLiteDatabase.deleteDatabase(db);
            target.deleteSharedPreferences(test);
        }
    }

    private String link(String name, int port) {
        String share = "{\"add\":\"127.0.0.1\",\"id\":\"00000000-0000-4000-8000-000000000001\",\"port\":"
                + port + ",\"ps\":\"" + name + "\"}";
        return "vmess://" + Base64.getEncoder().encodeToString(share.getBytes(StandardCharsets.UTF_8));
    }
}
