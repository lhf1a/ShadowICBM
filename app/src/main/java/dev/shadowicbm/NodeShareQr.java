package dev.shadowicbm;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Environment;
import android.provider.MediaStore;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.Map;

final class NodeShareQr {
    static final int QR_SIZE_PX = 1024;
    private static final int LOWER_EC_THRESHOLD_BYTES = 1200;
    private static final int MAX_LABEL_LENGTH = 40;

    private NodeShareQr() {}

    static BitMatrix encodeMatrix(String content, int size) throws WriterException {
        if (content == null || content.trim().isEmpty()) {
            throw new IllegalArgumentException("QR content must not be blank");
        }
        if (size <= 0) {
            throw new IllegalArgumentException("QR size must be positive");
        }
        Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
        hints.put(EncodeHintType.MARGIN, 2);
        ErrorCorrectionLevel level =
                content.getBytes(StandardCharsets.UTF_8).length > LOWER_EC_THRESHOLD_BYTES
                        ? ErrorCorrectionLevel.L
                        : ErrorCorrectionLevel.M;
        hints.put(EncodeHintType.ERROR_CORRECTION, level);
        return new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size, hints);
    }

    static Bitmap renderBitmap(String content, int size) throws WriterException {
        BitMatrix matrix = encodeMatrix(content, size);
        int width = matrix.getWidth();
        int height = matrix.getHeight();
        int[] pixels = new int[width * height];
        for (int y = 0; y < height; y++) {
            int offset = y * width;
            for (int x = 0; x < width; x++) {
                pixels[offset + x] = matrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        Bitmap bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
        bitmap.setPixels(pixels, 0, width, 0, 0, width, height);
        return bitmap;
    }

    static String sanitizeFileName(String label, long timestampMs) {
        String safe = "";
        if (label != null) {
            safe =
                    label.trim()
                            .replaceAll("[^\\p{L}\\p{N}_-]+", "_")
                            .replaceAll("^_+|_+$", "");
            if (safe.length() > MAX_LABEL_LENGTH) {
                safe = safe.substring(0, MAX_LABEL_LENGTH).replaceAll("_+$", "");
            }
        }
        if (safe.isEmpty()) safe = "node";
        return "ShadowICBM_" + safe + "_" + timestampMs + ".png";
    }

    static Uri saveToGallery(Context context, Bitmap bitmap, String nodeLabel) throws IOException {
        String fileName = sanitizeFileName(nodeLabel, System.currentTimeMillis());
        ContentValues values = new ContentValues();
        values.put(MediaStore.Images.Media.DISPLAY_NAME, fileName);
        values.put(MediaStore.Images.Media.MIME_TYPE, "image/png");
        values.put(
                MediaStore.Images.Media.RELATIVE_PATH,
                Environment.DIRECTORY_PICTURES + "/ShadowICBM");
        values.put(MediaStore.Images.Media.IS_PENDING, 1);

        ContentResolver resolver = context.getContentResolver();
        Uri uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
        if (uri == null) {
            throw new IOException("Unable to create MediaStore entry");
        }
        boolean completed = false;
        try (OutputStream out = resolver.openOutputStream(uri)) {
            if (out == null || !bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)) {
                throw new IOException("Unable to encode QR bitmap");
            }
            out.flush();
            ContentValues done = new ContentValues();
            done.put(MediaStore.Images.Media.IS_PENDING, 0);
            resolver.update(uri, done, null, null);
            completed = true;
            return uri;
        } finally {
            if (!completed) {
                try {
                    resolver.delete(uri, null, null);
                } catch (RuntimeException ignored) {
                }
            }
        }
    }
}
