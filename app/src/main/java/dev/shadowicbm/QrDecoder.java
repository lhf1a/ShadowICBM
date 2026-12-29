package dev.shadowicbm;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Rect;
import android.util.Log;

import androidx.camera.core.ImageProxy;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.Binarizer;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import zxingcpp.BarcodeReader;

/**
 * High-sensitivity hybrid QR decoder backed by native C++20 zxing-cpp with an enhanced
 * multi-pass pure-Java ZXing fallback. Handles dense, tilted, dark-mode/inverted,
 * low-contrast, moiré/screen-displayed, tightly-cropped (missing quiet zone), and
 * embedded small QR codes in screenshots.
 */
final class QrDecoder {
    private static final Set<BarcodeReader.Format> QR_FORMATS =
            Collections.unmodifiableSet(
                    EnumSet.of(
                            BarcodeReader.Format.QR_CODE,
                            BarcodeReader.Format.MICRO_QR_CODE,
                            BarcodeReader.Format.RMQR_CODE));

    private static final int MIN_DOWNSAMPLE_DIM = 480;
    private static final int MIN_CONTRAST_SPAN = 18;
    private static final int MAX_CONTRAST_SPAN = 210;

    private final QRCodeReader zxingReader;
    private final Map<DecodeHintType, Object> zxingHints;
    private BarcodeReader nativeReader;
    private boolean nativeFailed;
    private boolean loggedNativeReadError;

    QrDecoder() {
        this.zxingReader = new QRCodeReader();
        this.zxingHints = defaultHints();
    }

    private static Map<DecodeHintType, Object> defaultHints() {
        Map<DecodeHintType, Object> map = new EnumMap<>(DecodeHintType.class);
        map.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        map.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        map.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        return map;
    }

    private BarcodeReader getNativeReader() {
        if (nativeFailed) return null;
        if (nativeReader == null) {
            try {
                nativeReader = new BarcodeReader(createNativeOptions(BarcodeReader.Binarizer.LOCAL_AVERAGE));
            } catch (Throwable t) {
                Log.w("QrDecoder", "Failed to initialize native zxing-cpp reader", t);
                nativeFailed = true;
                return null;
            }
        }
        return nativeReader;
    }

    private static BarcodeReader.Options createNativeOptions(BarcodeReader.Binarizer binarizer) {
        BarcodeReader.Options opts = new BarcodeReader.Options();
        opts.setFormats(QR_FORMATS);
        opts.setTryHarder(true);
        opts.setTryRotate(true);
        opts.setTryInvert(true);
        opts.setTryDownscale(true);
        opts.setDownscaleFactor(2);
        opts.setDownscaleThreshold(500);
        opts.setTryDenoise(true);
        opts.setBinarizer(binarizer);
        opts.setMaxNumberOfSymbols(1);
        opts.setTextMode(BarcodeReader.TextMode.PLAIN);
        return opts;
    }

    private static String firstValidText(List<BarcodeReader.Result> results) {
        if (results == null || results.isEmpty()) return null;
        for (BarcodeReader.Result r : results) {
            if (r == null) continue;
            String text = r.getText();
            if (text != null && !text.trim().isEmpty()) {
                return text;
            }
        }
        return null;
    }

    /**
     * Decodes a live CameraX YUV frame using full-frame native zxing-cpp with multi-binarizer
     * rotation, center-crop boost for small/distant QR codes, and Java ZXing fallback.
     */
    String decodeImageProxy(ImageProxy image, int frameIndex) {
        return decodeImageProxy(image, frameIndex, false);
    }

    String decodeImageProxy(ImageProxy image, int frameIndex, boolean frontCamera) {
        if (image == null) return null;
        BarcodeReader reader = getNativeReader();
        if (reader != null) {
            try {
                reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.LOCAL_AVERAGE));
                String text = firstValidText(reader.read(image));
                if (text != null) return text;

                int mod = frameIndex & 3;
                if (mod == 1) {
                    reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.GLOBAL_HISTOGRAM));
                    text = firstValidText(reader.read(image));
                    if (text != null) return text;
                } else if (mod == 2) {
                    // Temporarily inspect center 62% crop for small or distant QR codes
                    Rect originalCrop = image.getCropRect();
                    int cw = originalCrop.width();
                    int ch = originalCrop.height();
                    if (cw >= 320 && ch >= 320) {
                        int side = Math.round(Math.min(cw, ch) * 0.62f);
                        int left = originalCrop.left + (cw - side) / 2;
                        int top = originalCrop.top + (ch - side) / 2;
                        image.setCropRect(new Rect(left, top, left + side, top + side));
                        try {
                            reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.LOCAL_AVERAGE));
                            text = firstValidText(reader.read(image));
                            if (text != null) return text;
                        } finally {
                            image.setCropRect(originalCrop);
                        }
                    }
                } else if (mod == 3) {
                    reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.FIXED_THRESHOLD));
                    text = firstValidText(reader.read(image));
                    if (text != null) return text;
                }
            } catch (Throwable t) {
                if (!loggedNativeReadError) {
                    loggedNativeReadError = true;
                    Log.w("QrDecoder", "Native zxing-cpp read(ImageProxy) failed", t);
                }
                // Fall through to Java fallback on unexpected frame format or native error
            }
        }

        // Periodic pure-Java ZXing fallback (handles rare edge cases or environments without native .so)
        if (reader == null || (frameIndex & 3) == 0) {
            return decodeImageProxyJava(image, frameIndex, frontCamera);
        }
        return null;
    }

    private String decodeImageProxyJava(ImageProxy image, int frameIndex, boolean frontCamera) {
        ImageProxy.PlaneProxy[] planes = image.getPlanes();
        if (planes == null || planes.length == 0) return null;
        ByteBuffer yBuf = planes[0].getBuffer();
        int rowStride = planes[0].getRowStride();
        int pixelStride = planes[0].getPixelStride();
        int width = image.getWidth();
        int height = image.getHeight();
        if (width <= 0 || height <= 0 || rowStride < width || pixelStride <= 0) return null;

        byte[] yData = extractYPlane(yBuf, width, height, rowStride, pixelStride);
        PlanarYUVLuminanceSource source =
                new PlanarYUVLuminanceSource(yData, width, height, 0, 0, width, height, false);

        Result result = tryBinarizers(source);
        if (result != null) return result.getText();

        if (width >= 320 && height >= 320) {
            int side = Math.round(Math.min(width, height) * 0.65f);
            int left = (width - side) / 2;
            int top = (height - side) / 2;
            PlanarYUVLuminanceSource center =
                    new PlanarYUVLuminanceSource(yData, width, height, left, top, side, side, false);
            result = tryBinarizers(center);
            if (result != null) return result.getText();
        }

        if (frontCamera) {
            PlanarYUVLuminanceSource mirrored =
                    new PlanarYUVLuminanceSource(yData, width, height, 0, 0, width, height, true);
            result = tryBinarizers(mirrored);
            if (result != null) return result.getText();
        }

        if ((frameIndex & 1) == 0) {
            LuminanceSource stretched = stretchContrast(source);
            if (stretched != null) {
                result = tryBinarizers(stretched);
                if (result != null) return result.getText();
            }
            if (width >= MIN_DOWNSAMPLE_DIM && height >= MIN_DOWNSAMPLE_DIM) {
                result = tryBinarizers(downsample2x(source));
                if (result != null) return result.getText();
            }
        } else {
            result = tryBinarizers(source.invert());
            if (result != null) return result.getText();
        }
        return null;
    }

    private static byte[] extractYPlane(
            ByteBuffer buffer, int width, int height, int rowStride, int pixelStride) {
        ByteBuffer dup = buffer.duplicate();
        dup.rewind();
        byte[] out = new byte[width * height];
        if (pixelStride == 1 && rowStride == width && dup.remaining() >= out.length) {
            dup.get(out, 0, out.length);
            return out;
        }
        int remaining = dup.remaining();
        for (int row = 0; row < height; row++) {
            int srcOffset = row * rowStride;
            if (srcOffset >= remaining) break;
            if (pixelStride == 1) {
                dup.position(srcOffset);
                int toRead = Math.min(width, dup.remaining());
                dup.get(out, row * width, toRead);
            } else {
                int dstRow = row * width;
                for (int col = 0; col < width; col++) {
                    int pos = srcOffset + col * pixelStride;
                    if (pos >= remaining) break;
                    out[dstRow + col] = dup.get(pos);
                }
            }
        }
        return out;
    }

    /** Exhaustive multi-pass decode for static gallery bitmaps. */
    static String decodeBitmap(Bitmap bitmap) {
        if (bitmap == null || bitmap.getWidth() <= 0 || bitmap.getHeight() <= 0) return null;
        QrDecoder decoder = new QrDecoder();
        Bitmap working = scaleToMax(bitmap, 2048);
        try {
            // 1. Native zxing-cpp full image (multi-binarizer)
            String decoded = decoder.decodeBitmapNative(working);
            if (decoded != null) return decoded;

            // 2. Native zxing-cpp with added white quiet-zone border (for tightly-cropped QR images)
            Bitmap padded = addWhiteBorder(working);
            if (padded != null) {
                try {
                    decoded = decoder.decodeBitmapNative(padded);
                    if (decoded != null) return decoded;
                } finally {
                    padded.recycle();
                }
            }

            // 3. Native zxing-cpp on sub-regions (for tall/wide screenshots with an embedded QR code)
            decoded = decoder.decodeBitmapRegionsNative(working);
            if (decoded != null) return decoded;

            // 4. Native zxing-cpp on downscaled copies (suppresses heavy moiré / dense screen artifacts)
            int maxDim = Math.max(working.getWidth(), working.getHeight());
            if (maxDim > 1024) {
                Bitmap medium = scaleToMax(working, 960);
                try {
                    decoded = decoder.decodeBitmapNative(medium);
                    if (decoded != null) return decoded;
                } finally {
                    if (medium != working) medium.recycle();
                }
            }

            // 5. Pure-Java multi-pass ZXing fallback (at <= 1400px and <= 760px)
            Bitmap javaBmp = scaleToMax(working, 1400);
            try {
                decoded = decodeScaledBitmapJava(javaBmp);
                if (decoded != null) return decoded;
                if (Math.max(javaBmp.getWidth(), javaBmp.getHeight()) > 840) {
                    Bitmap smaller = scaleToMax(javaBmp, 760);
                    try {
                        decoded = decodeScaledBitmapJava(smaller);
                        if (decoded != null) return decoded;
                    } finally {
                        if (smaller != javaBmp) smaller.recycle();
                    }
                }
            } finally {
                if (javaBmp != working) javaBmp.recycle();
            }
            return null;
        } finally {
            if (working != bitmap) working.recycle();
        }
    }

    private String decodeBitmapNative(Bitmap bitmap) {
        BarcodeReader reader = getNativeReader();
        if (reader == null || bitmap == null) return null;
        Rect full = new Rect(0, 0, bitmap.getWidth(), bitmap.getHeight());
        return decodeBitmapNativeCrop(reader, bitmap, full);
    }

    private String decodeBitmapNativeCrop(BarcodeReader reader, Bitmap bitmap, Rect crop) {
        try {
            reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.LOCAL_AVERAGE));
            String text = firstValidText(reader.read(bitmap, crop, 0));
            if (text != null) return text;

            reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.GLOBAL_HISTOGRAM));
            text = firstValidText(reader.read(bitmap, crop, 0));
            if (text != null) return text;

            reader.setOptions(createNativeOptions(BarcodeReader.Binarizer.FIXED_THRESHOLD));
            return firstValidText(reader.read(bitmap, crop, 0));
        } catch (Throwable ignored) {
            return null;
        }
    }

    private String decodeBitmapRegionsNative(Bitmap bitmap) {
        BarcodeReader reader = getNativeReader();
        if (reader == null) return null;
        int w = bitmap.getWidth();
        int h = bitmap.getHeight();
        if (w < 300 || h < 300) return null;
        for (int[] r : regionBoxes(w, h)) {
            Rect crop = new Rect(r[0], r[1], r[0] + r[2], r[1] + r[3]);
            String text = decodeBitmapNativeCrop(reader, bitmap, crop);
            if (text != null) return text;
        }
        return null;
    }

    private static Bitmap addWhiteBorder(Bitmap src) {
        int w = src.getWidth();
        int h = src.getHeight();
        int pad = Math.max(24, Math.min(w, h) / 10);
        try {
            Bitmap out = Bitmap.createBitmap(w + pad * 2, h + pad * 2, Bitmap.Config.ARGB_8888);
            Canvas canvas = new Canvas(out);
            canvas.drawColor(Color.WHITE);
            canvas.drawBitmap(src, pad, pad, null);
            return out;
        } catch (OutOfMemoryError ignored) {
            return null;
        }
    }

    private static String decodeScaledBitmapJava(Bitmap bitmap) {
        int w = bitmap.getWidth();
        int h = bitmap.getHeight();
        int[] pixels = new int[w * h];
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h);
        return decodeRgb(pixels, w, h);
    }

    private static Bitmap scaleToMax(Bitmap bitmap, int maxDim) {
        int w = bitmap.getWidth();
        int h = bitmap.getHeight();
        int largest = Math.max(w, h);
        if (largest <= maxDim) return bitmap;
        float scale = maxDim / (float) largest;
        int nw = Math.max(1, Math.round(w * scale));
        int nh = Math.max(1, Math.round(h * scale));
        return Bitmap.createScaledBitmap(bitmap, nw, nh, true);
    }

    /** Exhaustive multi-pass pure-Java decode for static RGB images (gallery fallback & unit tests). */
    static String decodeRgb(int[] pixels, int width, int height) {
        if (pixels == null || width <= 0 || height <= 0) return null;
        RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        return decodeAllPasses(source);
    }

    static String decodeAllPasses(LuminanceSource source) {
        if (source == null) return null;
        QrDecoder decoder = new QrDecoder();

        // 1. Direct & inverted
        Result r = decoder.tryBinarizers(source);
        if (r != null) return r.getText();
        r = decoder.tryBinarizers(source.invert());
        if (r != null) return r.getText();

        // 2. Contrast-stretched (for dim, low-contrast, or glare-washed QR codes)
        LuminanceSource stretched = stretchContrast(source);
        if (stretched != null) {
            r = decoder.tryBinarizers(stretched);
            if (r != null) return r.getText();
            r = decoder.tryBinarizers(stretched.invert());
            if (r != null) return r.getText();
        }

        // 3. White quiet-zone padding (for tightly-cropped QR codes with missing quiet zone)
        LuminanceSource padded = padWhiteBorder(source);
        if (padded != null) {
            r = decoder.tryBinarizers(padded);
            if (r != null) return r.getText();
            r = decoder.tryBinarizers(padded.invert());
            if (r != null) return r.getText();
        }

        // 4. 2x box-averaged downsample (suppresses OLED subpixel moiré and high-frequency noise)
        if (source.getWidth() >= MIN_DOWNSAMPLE_DIM && source.getHeight() >= MIN_DOWNSAMPLE_DIM) {
            LuminanceSource half = downsample2x(source);
            r = decoder.tryBinarizers(half);
            if (r != null) return r.getText();
            r = decoder.tryBinarizers(half.invert());
            if (r != null) return r.getText();
        }

        // 5. Sub-region crops (for screenshots where a small QR code sits inside a larger page)
        if (source.isCropSupported() && source.getWidth() >= 300 && source.getHeight() >= 300) {
            for (int[] box : regionBoxes(source.getWidth(), source.getHeight())) {
                LuminanceSource crop = source.crop(box[0], box[1], box[2], box[3]);
                r = decoder.tryBinarizers(crop);
                if (r != null) return r.getText();
                r = decoder.tryBinarizers(crop.invert());
                if (r != null) return r.getText();
                LuminanceSource cropStretched = stretchContrast(crop);
                if (cropStretched != null) {
                    r = decoder.tryBinarizers(cropStretched);
                    if (r != null) return r.getText();
                }
            }
        }
        return null;
    }

    /**
     * Generates overlapping crop regions {left, top, width, height} covering the center,
     * upper/lower halves (for tall mobile screenshots), and left/right halves (for wide images).
     */
    static int[][] regionBoxes(int w, int h) {
        int shortSide = Math.min(w, h);
        int centerSide = Math.round(shortSide * 0.72f);
        int cx = (w - centerSide) / 2;
        int cy = (h - centerSide) / 2;
        if (h > w * 1.25f) {
            int bandH = Math.min(h, Math.round(w * 1.05f));
            int midY = Math.max(0, (h - bandH) / 2);
            int lowY = Math.max(0, h - bandH);
            return new int[][] {
                {cx, cy, centerSide, centerSide},
                {0, midY, w, bandH},
                {0, 0, w, bandH},
                {0, lowY, w, bandH},
            };
        }
        if (w > h * 1.25f) {
            int bandW = Math.min(w, Math.round(h * 1.05f));
            int midX = Math.max(0, (w - bandW) / 2);
            int rightX = Math.max(0, w - bandW);
            return new int[][] {
                {cx, cy, centerSide, centerSide},
                {midX, 0, bandW, h},
                {0, 0, bandW, h},
                {rightX, 0, bandW, h},
            };
        }
        int halfW = (w * 3) / 5;
        int halfH = (h * 3) / 5;
        return new int[][] {
            {cx, cy, centerSide, centerSide},
            {0, 0, halfW, halfH},
            {w - halfW, 0, halfW, halfH},
            {0, h - halfH, halfW, halfH},
            {w - halfW, h - halfH, halfW, halfH},
        };
    }

    private Result tryBinarizers(LuminanceSource source) {
        Result result = tryDecode(new HybridBinarizer(source));
        if (result != null) return result;
        return tryDecode(new GlobalHistogramBinarizer(source));
    }

    private Result tryDecode(Binarizer binarizer) {
        try {
            return zxingReader.decode(new BinaryBitmap(binarizer), zxingHints);
        } catch (ReaderException | RuntimeException ignored) {
            return null;
        } finally {
            zxingReader.reset();
        }
    }

    /** 2x2 box-averaged downsample to suppress OLED subpixel moiré and noise. */
    static LuminanceSource downsample2x(LuminanceSource source) {
        byte[] src = source.getMatrix();
        int w = source.getWidth();
        int h = source.getHeight();
        int nw = w / 2;
        int nh = h / 2;
        byte[] out = new byte[nw * nh];
        for (int y = 0; y < nh; y++) {
            int row0 = (y * 2) * w;
            int row1 = row0 + w;
            int dstRow = y * nw;
            for (int x = 0; x < nw; x++) {
                int x2 = x * 2;
                int sum =
                        (src[row0 + x2] & 0xFF)
                                + (src[row0 + x2 + 1] & 0xFF)
                                + (src[row1 + x2] & 0xFF)
                                + (src[row1 + x2 + 1] & 0xFF);
                out[dstRow + x] = (byte) (sum >>> 2);
            }
        }
        return new PlanarYUVLuminanceSource(out, nw, nh, 0, 0, nw, nh, false);
    }

    /**
     * Linearly stretches luminance using 2nd–98th percentile clipping to recover low-contrast,
     * dim, or glare-washed QR codes without being thrown off by single hot/dead pixels.
     */
    static LuminanceSource stretchContrast(LuminanceSource source) {
        byte[] src = source.getMatrix();
        int w = source.getWidth();
        int h = source.getHeight();
        int total = w * h;
        if (total <= 0 || src.length < total) return null;

        int[] hist = new int[256];
        for (int i = 0; i < total; i++) {
            hist[src[i] & 0xFF]++;
        }
        int clip = Math.max(1, total / 50); // 2%
        int low = 0;
        int acc = 0;
        while (low < 255) {
            acc += hist[low];
            if (acc >= clip) break;
            low++;
        }
        int high = 255;
        acc = 0;
        while (high > low) {
            acc += hist[high];
            if (acc >= clip) break;
            high--;
        }
        int span = high - low;
        if (span < MIN_CONTRAST_SPAN || span > MAX_CONTRAST_SPAN) {
            return null;
        }
        byte[] out = new byte[total];
        for (int i = 0; i < total; i++) {
            int v = src[i] & 0xFF;
            if (v <= low) {
                out[i] = 0;
            } else if (v >= high) {
                out[i] = (byte) 255;
            } else {
                out[i] = (byte) (((v - low) * 255) / span);
            }
        }
        return new PlanarYUVLuminanceSource(out, w, h, 0, 0, w, h, false);
    }

    /**
     * Adds a white quiet-zone border around the luminance matrix so tightly-cropped QR codes
     * lacking the required 4-module quiet zone can still be detected.
     */
    static LuminanceSource padWhiteBorder(LuminanceSource source) {
        int w = source.getWidth();
        int h = source.getHeight();
        if (w <= 0 || h <= 0) return null;
        int pad = Math.max(16, Math.min(w, h) / 10);
        int nw = w + pad * 2;
        int nh = h + pad * 2;
        byte[] src = source.getMatrix();
        byte[] out = new byte[nw * nh];
        java.util.Arrays.fill(out, (byte) 0xFF);
        for (int y = 0; y < h; y++) {
            System.arraycopy(src, y * w, out, (y + pad) * nw + pad, w);
        }
        return new PlanarYUVLuminanceSource(out, nw, nh, 0, 0, nw, nh, false);
    }
}
