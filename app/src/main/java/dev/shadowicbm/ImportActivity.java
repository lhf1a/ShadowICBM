package dev.shadowicbm;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.EditText;
import android.widget.Toast;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class ImportActivity extends AppScreen {
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final ActivityResultLauncher<String[]> open = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::readFile);
    private EditText links;
    private TextInputLayout field;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        showLayout(R.layout.activity_import);
        links = findViewById(R.id.links);
        field = findViewById(R.id.field);
        if (state == null && getIntent().hasExtra("link")) links.setText(getIntent().getStringExtra("link"));
        ((MaterialToolbar) findViewById(R.id.toolbar)).setNavigationOnClickListener(v -> finish());
        findViewById(R.id.save).setOnClickListener(v -> save());
        findViewById(R.id.read_file).setOnClickListener(v -> open.launch(new String[]{"text/*", "application/octet-stream"}));
    }

    private void readFile(Uri uri) {
        if (uri == null) return;
        setEditing(false);
        io.execute(() -> {
            try {
                String text = ClientFiles.read(this, uri, 128 * 1024);
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing()) return;
                    links.setText(text);
                    setEditing(true);
                });
            } catch (IllegalArgumentException e) {
                error(e.getMessage());
            } catch (IOException | SecurityException e) {
                error(getString(R.string.import_file_read_error));
            }
        });
    }

    private void save() {
        String text = links.getText().toString();
        setEditing(false);
        io.execute(() -> {
            try (NodeStore store = new NodeStore(this)) {
                int added = store.importLinks(text);
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing()) return;
                    Toast.makeText(
                                    this,
                                    added == 0
                                            ? getString(R.string.node_already_exists)
                                            : getString(R.string.nodes_imported_count, added),
                                    Toast.LENGTH_SHORT)
                            .show();
                    setResult(RESULT_OK, new Intent());
                    finish();
                });
            } catch (IllegalArgumentException e) {
                error(e.getMessage());
            } catch (android.database.SQLException e) {
                error(getString(R.string.node_save_storage_error));
            }
        });
    }

    private void error(String message) {
        runOnUiThread(() -> {
            if (isDestroyed() || isFinishing()) return;
            setEditing(true);
            field.setError(message);
        });
    }

    private void setEditing(boolean enabled) {
        field.setError(null);
        links.setEnabled(enabled);
        findViewById(R.id.read_file).setEnabled(enabled);
        findViewById(R.id.save).setEnabled(enabled);
    }

    @Override protected void onDestroy() {
        io.shutdown();
        super.onDestroy();
    }
}
