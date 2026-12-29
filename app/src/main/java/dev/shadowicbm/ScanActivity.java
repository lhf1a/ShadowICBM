package dev.shadowicbm;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.util.Size;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContract;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.camera.core.Camera;
import androidx.camera.core.CameraInfoUnavailableException;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.FocusMeteringAction;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.MeteringPoint;
import androidx.camera.core.Preview;
import androidx.camera.core.ZoomState;
import androidx.camera.core.resolutionselector.ResolutionSelector;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.Observer;

import com.google.android.material.button.MaterialButton;
import com.google.common.util.concurrent.ListenableFuture;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Portrait-first CameraX QR scanner backed by native zxing-cpp with multi-pass fallback,
 * full-frame high-resolution analysis, tap-to-focus, pinch/quick zoom, torch toggle,
 * and multi-region gallery image decoding.
 */
public final class ScanActivity extends AppCompatActivity {
    static final String EXTRA_PROMPT = "PROMPT_MESSAGE";
    static final String EXTRA_RESULT = "SCAN_RESULT";
    static final String EXTRA_MISSING_CAMERA_PERMISSION = "MISSING_CAMERA_PERMISSION";
    private static final String STATE_LENS_FACING = "lens_facing";

    private static final float MAX_USABLE_ZOOM = 6.0f;
    private static final float QUICK_ZOOM_RATIO = 2.0f;
    private static final int IDEAL_SCAN_AREA = 1920 * 1080;

    static final class ScanResult {
        @Nullable final String contents;
        final boolean missingCameraPermission;

        ScanResult(@Nullable String contents, boolean missingCameraPermission) {
            this.contents = contents;
            this.missingCameraPermission = missingCameraPermission;
        }
    }

    static final class Contract extends ActivityResultContract<String, ScanResult> {
        @NonNull
        @Override
        public Intent createIntent(@NonNull Context context, @Nullable String prompt) {
            Intent intent = new Intent(context, ScanActivity.class);
            if (prompt != null) {
                intent.putExtra(EXTRA_PROMPT, prompt);
            }
            return intent;
        }

        @NonNull
        @Override
        public ScanResult parseResult(int resultCode, @Nullable Intent intent) {
            if (intent == null) return new ScanResult(null, false);
            if (resultCode == RESULT_OK) {
                return new ScanResult(intent.getStringExtra(EXTRA_RESULT), false);
            }
            boolean missing = intent.getBooleanExtra(EXTRA_MISSING_CAMERA_PERMISSION, false);
            return new ScanResult(null, missing);
        }
    }

    private final ExecutorService analysisExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService ioExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean decoded = new AtomicBoolean(false);
    private final AtomicBoolean loggedFrameInfo = new AtomicBoolean(false);
    private final AtomicInteger frameCounter = new AtomicInteger(0);
    private final QrDecoder decoder = new QrDecoder();

    private PreviewView previewView;
    private ScanOverlayView overlayView;
    private ImageButton switchCameraButton;
    private ImageButton torchButton;
    private MaterialButton zoomButton;
    private ProcessCameraProvider cameraProvider;
    private Camera camera;
    private volatile int lensFacing = CameraSelector.LENS_FACING_BACK;
    private boolean torchOn;
    private float currentZoomRatio = 1.0f;
    private float minZoomRatio = 1.0f;
    private float maxZoomRatio = 1.0f;
    private boolean permissionRequested;
    private final Observer<ZoomState> zoomObserver =
            state -> {
                if (state != null) updateZoomUi(state);
            };

    private final ActivityResultLauncher<String> galleryPicker =
            registerForActivityResult(new ActivityResultContracts.GetContent(), this::decodeImage);

    private final ActivityResultLauncher<String> cameraPermission =
            registerForActivityResult(
                    new ActivityResultContracts.RequestPermission(),
                    granted -> {
                        if (granted) {
                            startCamera();
                        } else {
                            Intent data =
                                    new Intent().putExtra(EXTRA_MISSING_CAMERA_PERMISSION, true);
                            setResult(RESULT_CANCELED, data);
                            finish();
                        }
                    });

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().setDecorFitsSystemWindows(false);
        setContentView(R.layout.activity_scan);

        WindowInsetsController controller = getWindow().getInsetsController();
        if (controller != null) {
            int bars =
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            controller.setSystemBarsAppearance(0, bars);
        }

        if (savedInstanceState != null) {
            lensFacing =
                    savedInstanceState.getInt(STATE_LENS_FACING, CameraSelector.LENS_FACING_BACK);
        }

        previewView = findViewById(R.id.scan_preview);
        overlayView = findViewById(R.id.scan_overlay);
        switchCameraButton = findViewById(R.id.scan_switch_camera);
        torchButton = findViewById(R.id.scan_torch);
        zoomButton = findViewById(R.id.scan_zoom);

        TextView promptView = findViewById(R.id.scan_prompt);
        String prompt = getIntent() != null ? getIntent().getStringExtra(EXTRA_PROMPT) : null;
        if (prompt != null && !prompt.trim().isEmpty()) {
            promptView.setText(prompt);
        } else {
            promptView.setVisibility(View.GONE);
        }

        View root = findViewById(R.id.scan_root);
        View topBar = findViewById(R.id.scan_top_bar);
        View bottomBar = findViewById(R.id.scan_bottom_bar);
        int baseTop = topBar.getPaddingTop();
        int baseBottom = bottomBar.getPaddingBottom();
        root.setOnApplyWindowInsetsListener(
                (v, insets) -> {
                    Insets bars =
                            insets.getInsets(
                                    WindowInsets.Type.systemBars()
                                            | WindowInsets.Type.displayCutout());
                    topBar.setPadding(
                            topBar.getPaddingLeft(),
                            baseTop + bars.top,
                            topBar.getPaddingRight(),
                            topBar.getPaddingBottom());
                    bottomBar.setPadding(
                            bottomBar.getPaddingLeft(),
                            bottomBar.getPaddingTop(),
                            bottomBar.getPaddingRight(),
                            baseBottom + bars.bottom);
                    return WindowInsets.CONSUMED;
                });
        root.requestApplyInsets();

        findViewById(R.id.scan_back).setOnClickListener(v -> finish());
        findViewById(R.id.scan_gallery).setOnClickListener(v -> galleryPicker.launch("image/*"));
        switchCameraButton.setOnClickListener(v -> switchCamera());
        zoomButton.setOnClickListener(v -> toggleQuickZoom());
        torchButton.setOnClickListener(v -> toggleTorch());
        updateSwitchCameraUi();

        setupTouchGestures();
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt(STATE_LENS_FACING, lensFacing);
    }

    @Override
    protected void onResume() {
        super.onResume();
        overlayView.setScanningActive(!decoded.get());
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            if (camera == null) {
                startCamera();
            }
        } else if (!permissionRequested) {
            permissionRequested = true;
            cameraPermission.launch(Manifest.permission.CAMERA);
        }
    }

    @Override
    protected void onPause() {
        overlayView.setScanningActive(false);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (cameraProvider != null) {
            cameraProvider.unbindAll();
        }
        analysisExecutor.shutdown();
        ioExecutor.shutdown();
        super.onDestroy();
    }

    private void startCamera() {
        ListenableFuture<ProcessCameraProvider> future = ProcessCameraProvider.getInstance(this);
        future.addListener(
                () -> {
                    if (isFinishing() || isDestroyed()) return;
                    try {
                        cameraProvider = future.get();
                        bindUseCases(cameraProvider);
                    } catch (ExecutionException
                            | InterruptedException
                            | CameraInfoUnavailableException
                            | RuntimeException e) {
                        Toast.makeText(this, R.string.scan_no_camera_add, Toast.LENGTH_SHORT).show();
                        finish();
                    }
                },
                ContextCompat.getMainExecutor(this));
    }

    private static ResolutionSelector highResSelector() {
        return new ResolutionSelector.Builder()
                .setResolutionFilter(
                        (supportedSizes, rotationDegrees) -> {
                            List<Size> ranked = new ArrayList<>(supportedSizes);
                            ranked.sort(
                                    (a, b) -> {
                                        int ta = resolutionTier(a);
                                        int tb = resolutionTier(b);
                                        if (ta != tb) return Integer.compare(ta, tb);
                                        int aa = a.getWidth() * a.getHeight();
                                        int ab = b.getWidth() * b.getHeight();
                                        if (ta == 0) {
                                            return Integer.compare(
                                                    Math.abs(aa - IDEAL_SCAN_AREA),
                                                    Math.abs(ab - IDEAL_SCAN_AREA));
                                        }
                                        if (ta == 1) {
                                            return Integer.compare(aa, ab);
                                        }
                                        return Integer.compare(ab, aa);
                                    });
                            return ranked;
                        })
                .build();
    }

    private static int resolutionTier(Size size) {
        int min = Math.min(size.getWidth(), size.getHeight());
        int max = Math.max(size.getWidth(), size.getHeight());
        if (min >= 720 && max <= 2048) return 0;
        if (min >= 720) return 1;
        return 2;
    }

    private void bindUseCases(ProcessCameraProvider provider)
            throws CameraInfoUnavailableException {
        ResolutionSelector selectorRes = highResSelector();

        Preview preview = new Preview.Builder().setResolutionSelector(selectorRes).build();
        preview.setSurfaceProvider(previewView.getSurfaceProvider());

        ImageAnalysis analysis =
                new ImageAnalysis.Builder()
                        .setResolutionSelector(selectorRes)
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build();
        analysis.setAnalyzer(analysisExecutor, this::analyzeFrame);
        loggedFrameInfo.set(false);

        boolean hasBack = provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA);
        boolean hasFront = provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA);
        if (lensFacing == CameraSelector.LENS_FACING_BACK && !hasBack && hasFront) {
            lensFacing = CameraSelector.LENS_FACING_FRONT;
        } else if (lensFacing == CameraSelector.LENS_FACING_FRONT && !hasFront && hasBack) {
            lensFacing = CameraSelector.LENS_FACING_BACK;
        }
        switchCameraButton.setVisibility(hasBack && hasFront ? View.VISIBLE : View.GONE);
        updateSwitchCameraUi();

        CameraSelector selector =
                lensFacing == CameraSelector.LENS_FACING_FRONT
                        ? CameraSelector.DEFAULT_FRONT_CAMERA
                        : CameraSelector.DEFAULT_BACK_CAMERA;

        if (camera != null) {
            camera.getCameraInfo().getZoomState().removeObserver(zoomObserver);
        }
        provider.unbindAll();
        camera = provider.bindToLifecycle(this, selector, preview, analysis);

        if (!camera.getCameraInfo().hasFlashUnit()) {
            torchOn = false;
            torchButton.setVisibility(View.GONE);
            updateTorchUi();
        } else {
            torchButton.setVisibility(View.VISIBLE);
            camera.getCameraControl().enableTorch(torchOn);
            updateTorchUi();
        }

        camera.getCameraInfo().getZoomState().observe(this, zoomObserver);

        // Initial center focus once preview lays out; auto-cancels back to continuous AF.
        previewView.post(
                () -> {
                    if (previewView.getWidth() > 0 && previewView.getHeight() > 0) {
                        triggerFocus(
                                previewView.getWidth() * 0.5f,
                                previewView.getHeight() * 0.45f,
                                false);
                    }
                });
    }

    private void switchCamera() {
        if (cameraProvider == null || decoded.get()) return;
        int previousLens = lensFacing;
        lensFacing =
                lensFacing == CameraSelector.LENS_FACING_BACK
                        ? CameraSelector.LENS_FACING_FRONT
                        : CameraSelector.LENS_FACING_BACK;
        torchOn = false;
        updateTorchUi();
        currentZoomRatio = 1.0f;
        minZoomRatio = 1.0f;
        maxZoomRatio = 1.0f;
        zoomButton.setVisibility(View.GONE);
        switchCameraButton.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
        try {
            bindUseCases(cameraProvider);
        } catch (CameraInfoUnavailableException | RuntimeException e) {
            lensFacing = previousLens;
            try {
                bindUseCases(cameraProvider);
            } catch (CameraInfoUnavailableException | RuntimeException ignored) {
                Toast.makeText(this, R.string.scan_no_camera_add, Toast.LENGTH_SHORT).show();
                finish();
            }
        }
    }

    private void updateSwitchCameraUi() {
        switchCameraButton.setContentDescription(
                getString(
                        lensFacing == CameraSelector.LENS_FACING_FRONT
                                ? R.string.scan_switch_to_back_camera
                                : R.string.scan_switch_to_front_camera));
    }

    private void analyzeFrame(@NonNull ImageProxy image) {
        try {
            if (decoded.get()) return;
            if (loggedFrameInfo.compareAndSet(false, true)) {
                ImageProxy.PlaneProxy[] planes = image.getPlanes();
                int stride = planes.length > 0 ? planes[0].getRowStride() : -1;
                int pStride = planes.length > 0 ? planes[0].getPixelStride() : -1;
                Log.i(
                        "ScanActivity",
                        "Camera frame "
                                + image.getWidth()
                                + "x"
                                + image.getHeight()
                                + " fmt="
                                + image.getFormat()
                                + " rot="
                                + image.getImageInfo().getRotationDegrees()
                                + " rowStride="
                                + stride
                                + " pixelStride="
                                + pStride
                                + " lens="
                                + (lensFacing == CameraSelector.LENS_FACING_FRONT ? "front" : "back"));
            }
            int idx = frameCounter.getAndIncrement();
            boolean front = lensFacing == CameraSelector.LENS_FACING_FRONT;
            String text = decoder.decodeImageProxy(image, idx, front);
            if (text != null && !text.trim().isEmpty()) {
                deliverResult(text);
            }
        } finally {
            image.close();
        }
    }

    private void deliverResult(String text) {
        if (!decoded.compareAndSet(false, true)) return;
        runOnUiThread(
                () -> {
                    if (isFinishing() || isDestroyed()) return;
                    overlayView.setScanningActive(false);
                    previewView.performHapticFeedback(HapticFeedbackConstants.CONFIRM);
                    Intent data = new Intent().putExtra(EXTRA_RESULT, text);
                    setResult(RESULT_OK, data);
                    finish();
                });
    }

    private void setupTouchGestures() {
        final boolean[] scaled = {false};
        ScaleGestureDetector scaleDetector =
                new ScaleGestureDetector(
                        this,
                        new ScaleGestureDetector.SimpleOnScaleGestureListener() {
                            @Override
                            public boolean onScaleBegin(@NonNull ScaleGestureDetector detector) {
                                scaled[0] = true;
                                return true;
                            }

                            @Override
                            public boolean onScale(@NonNull ScaleGestureDetector detector) {
                                if (camera == null || maxZoomRatio <= minZoomRatio) return false;
                                float target =
                                        clampZoom(currentZoomRatio * detector.getScaleFactor());
                                camera.getCameraControl().setZoomRatio(target);
                                return true;
                            }
                        });

        previewView.setOnTouchListener(
                (v, event) -> {
                    if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                        scaled[0] = false;
                    }
                    scaleDetector.onTouchEvent(event);
                    if (event.getActionMasked() == MotionEvent.ACTION_UP
                            && !scaled[0]
                            && !scaleDetector.isInProgress()
                            && event.getPointerCount() == 1) {
                        triggerFocus(event.getX(), event.getY(), true);
                        v.performClick();
                    }
                    return true;
                });
    }

    private void triggerFocus(float x, float y, boolean showIndicator) {
        if (camera == null) return;
        MeteringPoint point = previewView.getMeteringPointFactory().createPoint(x, y);
        FocusMeteringAction action =
                new FocusMeteringAction.Builder(
                                point, FocusMeteringAction.FLAG_AF | FocusMeteringAction.FLAG_AE)
                        .setAutoCancelDuration(2, TimeUnit.SECONDS)
                        .build();
        camera.getCameraControl().startFocusAndMetering(action);
        if (showIndicator) {
            overlayView.showFocusRing(x, y);
        }
    }

    private float clampZoom(float ratio) {
        float cap = Math.min(maxZoomRatio, MAX_USABLE_ZOOM);
        return Math.max(minZoomRatio, Math.min(cap, ratio));
    }

    private void updateZoomUi(ZoomState state) {
        currentZoomRatio = state.getZoomRatio();
        minZoomRatio = state.getMinZoomRatio();
        maxZoomRatio = state.getMaxZoomRatio();
        if (maxZoomRatio >= 1.5f) {
            zoomButton.setVisibility(View.VISIBLE);
            String label =
                    Math.abs(currentZoomRatio - Math.round(currentZoomRatio)) < 0.05f
                            ? String.format(Locale.US, "%d×", Math.round(currentZoomRatio))
                            : String.format(Locale.US, "%.1f×", currentZoomRatio);
            zoomButton.setText(label);
        } else {
            zoomButton.setVisibility(View.GONE);
        }
    }

    private void toggleQuickZoom() {
        if (camera == null || maxZoomRatio < 1.5f) return;
        float target =
                currentZoomRatio < 1.5f
                        ? clampZoom(QUICK_ZOOM_RATIO)
                        : clampZoom(1.0f);
        camera.getCameraControl().setZoomRatio(target);
    }

    private void toggleTorch() {
        if (camera == null || !camera.getCameraInfo().hasFlashUnit()) return;
        torchOn = !torchOn;
        camera.getCameraControl().enableTorch(torchOn);
        updateTorchUi();
    }

    private void setTorch(boolean enabled) {
        if (camera == null || !camera.getCameraInfo().hasFlashUnit()) return;
        torchOn = enabled;
        camera.getCameraControl().enableTorch(torchOn);
        updateTorchUi();
    }

    private void updateTorchUi() {
        if (torchOn) {
            torchButton.setContentDescription(getString(R.string.scan_torch_off));
            torchButton.setImageTintList(ColorStateList.valueOf(0xFFFFD54F));
        } else {
            torchButton.setContentDescription(getString(R.string.scan_torch_on));
            torchButton.setImageTintList(ColorStateList.valueOf(0xFFFFFFFF));
        }
    }

    private void decodeImage(@Nullable Uri uri) {
        if (uri == null) return;
        ioExecutor.execute(
                () -> {
                    String resultText = null;
                    Bitmap bitmap = null;
                    try {
                        bitmap = loadSampledBitmap(uri);
                        if (bitmap != null) {
                            resultText = QrDecoder.decodeBitmap(bitmap);
                        }
                    } catch (IOException | RuntimeException ignored) {
                    } finally {
                        if (bitmap != null) bitmap.recycle();
                    }
                    final String text = resultText;
                    runOnUiThread(
                            () -> {
                                if (isFinishing() || isDestroyed()) return;
                                if (text != null && !text.trim().isEmpty()) {
                                    deliverResult(text);
                                } else {
                                    Toast.makeText(
                                                    this,
                                                    R.string.scan_image_no_qr,
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                }
                            });
                });
    }

    @Nullable
    private Bitmap loadSampledBitmap(Uri uri) throws IOException {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) return null;
            BitmapFactory.decodeStream(in, null, bounds);
        }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null;
        int sample = 1;
        int maxDim = Math.max(bounds.outWidth, bounds.outHeight);
        while (maxDim / (sample * 2) >= 2048) {
            sample *= 2;
        }
        BitmapFactory.Options opts = new BitmapFactory.Options();
        opts.inSampleSize = sample;
        opts.inPreferredConfig = Bitmap.Config.ARGB_8888;
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) return null;
            return BitmapFactory.decodeStream(in, null, opts);
        }
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_VOLUME_UP) {
            setTorch(true);
            return true;
        }
        if (keyCode == KeyEvent.KEYCODE_VOLUME_DOWN) {
            setTorch(false);
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }
}
