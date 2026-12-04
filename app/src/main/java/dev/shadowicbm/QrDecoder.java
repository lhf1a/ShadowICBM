package dev.shadowicbm;

import android.graphics.Bitmap;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.Binarizer;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.ResultPoint;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.journeyapps.barcodescanner.Decoder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Multi-pass QR decoder tuned for dense, dark-mode/inverted, and screen-displayed QR codes
 * (moiré, glare, uneven OLED brightness).
 */
final class QrDecoder extends Decoder {
    private final QRCodeReader reader;
    private final Map<DecodeHintType, Object> hints;
    private final List<ResultPoint> points = new ArrayList<>();
    private int frameIndex;

    QrDecoder() {
        this(new QRCodeReader());
    }

    private QrDecoder(QRCodeReader reader) {
        super(reader);
        this.reader = reader;
        this.hints = defaultHints(this);
    }

    private static Map<DecodeHintType, Object> defaultHints(QrDecoder callback) {
        Map<DecodeHintType, Object> map = new EnumMap<>(DecodeHintType.class);
        map.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        map.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        map.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        if (callback != null) {
            map.put(DecodeHintType.NEED_RESULT_POINT_CALLBACK, callback);
        }
        return map;
    }

    @Override
    public Result decode(LuminanceSource source) {
        if (source == null) return null;
        points.clear();

        Result result = tryBinarizers(source);
        if (result != null) return result;

        boolean even = (frameIndex++ & 1) == 0;
        boolean canDownsample = source.getWidth() >= 480 && source.getHeight() >= 480;
        if (even) {
            if (canDownsample) {
                LuminanceSource half = downsample2x(source);
                result = tryBinarizers(half);
                if (result != null) return result;
            }
        } else {
            LuminanceSource inverted = source.invert();
            result = tryBinarizers(inverted);
            if (result != null) return result;
            if (canDownsample) {
                LuminanceSource halfInverted = downsample2x(source).invert();
                result = tryDecode(new HybridBinarizer(halfInverted));
                if (result != null) return result;
            }
        }
        return null;
    }

    private Result tryBinarizers(LuminanceSource source) {
        Result result = tryDecode(new HybridBinarizer(source));
        if (result != null) return result;
        return tryDecode(new GlobalHistogramBinarizer(source));
    }

    private Result tryDecode(Binarizer binarizer) {
        try {
            return reader.decode(new BinaryBitmap(binarizer), hints);
        } catch (ReaderException | RuntimeException ignored) {
            return null;
        } finally {
            reader.reset();
        }
    }

    @Override
    public List<ResultPoint> getPossibleResultPoints() {
        return new ArrayList<>(points);
    }

    @Override
    public void foundPossibleResultPoint(ResultPoint point) {
        points.add(point);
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

    /** Exhaustive multi-pass decode for static RGB images (gallery picks and tests). */
    static String decodeRgb(int[] pixels, int width, int height) {
        if (pixels == null || width <= 0 || height <= 0) return null;
        RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        return decodeAllPasses(source);
    }

    static String decodeAllPasses(LuminanceSource source) {
        if (source == null) return null;
        QrDecoder decoder = new QrDecoder();
        Result r = decoder.tryBinarizers(source);
        if (r != null) return r.getText();
        r = decoder.tryBinarizers(source.invert());
        if (r != null) return r.getText();
        if (source.getWidth() >= 480 && source.getHeight() >= 480) {
            LuminanceSource half = downsample2x(source);
            r = decoder.tryBinarizers(half);
            if (r != null) return r.getText();
            r = decoder.tryBinarizers(half.invert());
            if (r != null) return r.getText();
        }
        return null;
    }

    static String decodeBitmap(Bitmap bitmap) {
        if (bitmap == null || bitmap.getWidth() <= 0 || bitmap.getHeight() <= 0) return null;
        Bitmap working = scaleToMax(bitmap, 1600);
        try {
            String decoded = decodeScaledBitmap(working);
            if (decoded != null) return decoded;
            if (Math.max(working.getWidth(), working.getHeight()) > 900) {
                Bitmap smaller = scaleToMax(working, 800);
                try {
                    return decodeScaledBitmap(smaller);
                } finally {
                    if (smaller != working) smaller.recycle();
                }
            }
            return null;
        } finally {
            if (working != bitmap) working.recycle();
        }
    }

    private static String decodeScaledBitmap(Bitmap bitmap) {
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
}
