package dev.shadowicbm;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

final class ClientFiles {
    static String read(Context context, Uri uri, int maxBytes) throws IOException {
        try (InputStream in = context.getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException(context.getString(R.string.file_read_error));
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int size;
            while ((size = in.read(buffer)) != -1) {
                if (bytes.size() + size > maxBytes)
                    throw new IOException(context.getString(R.string.file_too_large, maxBytes / 1024));
                bytes.write(buffer, 0, size);
            }
            String text = bytes.toString(StandardCharsets.UTF_8.name());
            return text.startsWith("\uFEFF") ? text.substring(1) : text;
        }
    }

    static String name(ContentResolver resolver, Uri uri) {
        try (Cursor c = resolver.query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && c.getString(0) != null) return c.getString(0);
        }
        return "imported.conf";
    }
}
