package dev.shadowicbm;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.RectF;
import android.graphics.Shader;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Translucent scanner scrim with a rounded square framing guide, corner accents,
 * subtle animated scan beam, and tap-to-focus indicator ring.
 */
public final class ScanOverlayView extends View {
    private static final long SCAN_CYCLE_MS = 2400L;
    private static final long FOCUS_DURATION_MS = 750L;

    private final Paint scrimPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint clearPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint borderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint cornerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint beamPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint focusPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private final RectF frame = new RectF();
    private final Path cornerPath = new Path();
    private final float density;

    private float focusX = -1f;
    private float focusY = -1f;
    private long focusStartMs;
    private boolean active = true;

    public ScanOverlayView(Context context) {
        this(context, null);
    }

    public ScanOverlayView(Context context, @Nullable AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public ScanOverlayView(Context context, @Nullable AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        density = context.getResources().getDisplayMetrics().density;
        setLayerType(LAYER_TYPE_HARDWARE, null);

        scrimPaint.setColor(0x88000000);
        clearPaint.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.CLEAR));

        borderPaint.setStyle(Paint.Style.STROKE);
        borderPaint.setStrokeWidth(dp(1f));
        borderPaint.setColor(0x55FFFFFF);

        cornerPaint.setStyle(Paint.Style.STROKE);
        cornerPaint.setStrokeWidth(dp(3.5f));
        cornerPaint.setStrokeCap(Paint.Cap.ROUND);
        cornerPaint.setStrokeJoin(Paint.Join.ROUND);
        cornerPaint.setColor(0xFFFFFFFF);

        focusPaint.setStyle(Paint.Style.STROKE);
        focusPaint.setStrokeWidth(dp(2f));
        focusPaint.setColor(0xFFFFFFFF);
    }

    void setScanningActive(boolean active) {
        this.active = active;
        if (active) postInvalidateOnAnimation();
    }

    void showFocusRing(float x, float y) {
        focusX = x;
        focusY = y;
        focusStartMs = SystemClock.uptimeMillis();
        postInvalidateOnAnimation();
    }

    RectF getFrameRect() {
        return new RectF(frame);
    }

    private float dp(float value) {
        return value * density;
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        float side = Math.min(w, h) * 0.72f;
        float maxSide = dp(320f);
        if (side > maxSide) side = maxSide;
        float cx = w * 0.5f;
        float cy = h * 0.45f;
        frame.set(cx - side * 0.5f, cy - side * 0.5f, cx + side * 0.5f, cy + side * 0.5f);
        buildCorners();
    }

    private void buildCorners() {
        cornerPath.reset();
        float r = dp(20f);
        float len = dp(26f);
        float l = frame.left;
        float t = frame.top;
        float ri = frame.right;
        float b = frame.bottom;

        // Top-left
        cornerPath.moveTo(l, t + len);
        cornerPath.lineTo(l, t + r);
        cornerPath.quadTo(l, t, l + r, t);
        cornerPath.lineTo(l + len, t);

        // Top-right
        cornerPath.moveTo(ri - len, t);
        cornerPath.lineTo(ri - r, t);
        cornerPath.quadTo(ri, t, ri, t + r);
        cornerPath.lineTo(ri, t + len);

        // Bottom-right
        cornerPath.moveTo(ri, b - len);
        cornerPath.lineTo(ri, b - r);
        cornerPath.quadTo(ri, b, ri - r, b);
        cornerPath.lineTo(ri - len, b);

        // Bottom-left
        cornerPath.moveTo(l + len, b);
        cornerPath.lineTo(l + r, b);
        cornerPath.quadTo(l, b, l, b - r);
        cornerPath.lineTo(l, b - len);
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        super.onDraw(canvas);
        if (frame.isEmpty()) return;

        float radius = dp(20f);
        canvas.drawRect(0, 0, getWidth(), getHeight(), scrimPaint);
        canvas.drawRoundRect(frame, radius, radius, clearPaint);
        canvas.drawRoundRect(frame, radius, radius, borderPaint);
        canvas.drawPath(cornerPath, cornerPaint);

        long now = SystemClock.uptimeMillis();
        if (active) {
            float progress = (now % SCAN_CYCLE_MS) / (float) SCAN_CYCLE_MS;
            // Smooth ease-in-out ping-pong
            float phase = progress < 0.5f ? progress * 2f : (1f - progress) * 2f;
            float eased = phase * phase * (3f - 2f * phase);
            float inset = dp(18f);
            float y = frame.top + inset + eased * (frame.height() - inset * 2f);
            float beamH = dp(2.5f);
            beamPaint.setShader(
                    new LinearGradient(
                            frame.left + inset,
                            y,
                            frame.right - inset,
                            y,
                            new int[] {0x00FFFFFF, 0xCCFFFFFF, 0x00FFFFFF},
                            new float[] {0f, 0.5f, 1f},
                            Shader.TileMode.CLAMP));
            canvas.drawRoundRect(
                    frame.left + inset,
                    y - beamH * 0.5f,
                    frame.right - inset,
                    y + beamH * 0.5f,
                    beamH,
                    beamH,
                    beamPaint);
            postInvalidateOnAnimation();
        }

        if (focusStartMs > 0) {
            long elapsed = now - focusStartMs;
            if (elapsed < FOCUS_DURATION_MS) {
                float t = elapsed / (float) FOCUS_DURATION_MS;
                float r = dp(34f) * (1.25f - 0.35f * Math.min(1f, t * 2.5f));
                int alpha = Math.round(255f * (1f - t));
                focusPaint.setAlpha(Math.max(0, Math.min(255, alpha)));
                canvas.drawCircle(focusX, focusY, r, focusPaint);
                postInvalidateOnAnimation();
            } else {
                focusStartMs = 0;
            }
        }
    }
}
