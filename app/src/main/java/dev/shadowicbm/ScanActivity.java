package dev.shadowicbm;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Bundle;
import android.util.DisplayMetrics;
import android.view.KeyEvent;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.ImageButton;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.android.Intents;
import com.journeyapps.barcodescanner.BarcodeView;
import com.journeyapps.barcodescanner.CaptureManager;
import com.journeyapps.barcodescanner.DecoratedBarcodeView;
import com.journeyapps.barcodescanner.Size;
import com.journeyapps.barcodescanner.camera.CameraSettings;

import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Custom QR scanner activity tuned for reliable decoding of dense, inverted, and
 * screen-displayed QR codes, with continuous autofocus, torch toggle, and gallery import.
 */
public final class ScanActivity extends AppCompatActivity {
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private DecoratedBarcodeView scannerView;
    private CaptureManager capture;
    private ImageButton torchButton;
    private boolean torchOn;

    private final ActivityResultLauncher<String> galleryPicker =
            registerForActivityResult(new ActivityResultContracts.GetContent(), this::decodeImage);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setDecorFitsSystemWindows(false);
        setContentView(R.layout.activity_scan);

        WindowInsetsController controller = getWindow().getInsetsController();
        if (controller != null) {
            int bars =
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            controller.setSystemBarsAppearance(0, bars);
        }

        scannerView = findViewById(R.id.zxing_barcode_scanner);
        capture = new CaptureManager(this, scannerView);
        capture.initializeFromIntent(getIntent(), savedInstanceState);

        configureScanner(scannerView.getBarcodeView());
        capture.decode();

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

        torchButton = findViewById(R.id.scan_torch);
        if (getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH)) {
            torchButton.setOnClickListener(v -> toggleTorch());
        } else {
            torchButton.setVisibility(View.GONE);
        }
    }

    private void configureScanner(BarcodeView barcodeView) {
        CameraSettings settings = barcodeView.getCameraSettings();
        settings.setContinuousFocusEnabled(true);
        settings.setAutoFocusEnabled(true);
        barcodeView.setCameraSettings(settings);

        DisplayMetrics dm = getResources().getDisplayMetrics();
        int box = Math.round(Math.min(dm.widthPixels, dm.heightPixels) * 0.78f);
        if (box > 0) {
            barcodeView.setFramingRectSize(new Size(box, box));
        }
        barcodeView.setDecoderFactory(hints -> new QrDecoder());
    }

    private void toggleTorch() {
        torchOn = !torchOn;
        if (torchOn) {
            scannerView.setTorchOn();
            torchButton.setContentDescription(getString(R.string.scan_torch_off));
            torchButton.setImageTintList(ColorStateList.valueOf(0xFFFFD54F));
        } else {
            scannerView.setTorchOff();
            torchButton.setContentDescription(getString(R.string.scan_torch_on));
            torchButton.setImageTintList(ColorStateList.valueOf(0xFFFFFFFF));
        }
    }

    private void decodeImage(Uri uri) {
        if (uri == null) return;
        io.execute(
                () -> {
                    String decoded = null;
                    Bitmap bitmap = null;
                    try {
                        bitmap = loadSampledBitmap(uri);
                        if (bitmap != null) {
                            decoded = QrDecoder.decodeBitmap(bitmap);
                        }
                    } catch (IOException | RuntimeException ignored) {
                    } finally {
                        if (bitmap != null) bitmap.recycle();
                    }
                    final String text = decoded;
                    runOnUiThread(
                            () -> {
                                if (isFinishing() || isDestroyed()) return;
                                if (text != null && !text.trim().isEmpty()) {
                                    Intent data =
                                            new Intent()
                                                    .putExtra(Intents.Scan.RESULT, text)
                                                    .putExtra(
                                                            Intents.Scan.RESULT_FORMAT,
                                                            BarcodeFormat.QR_CODE.toString());
                                    setResult(RESULT_OK, data);
                                    finish();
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
        while (maxDim / (sample * 2) >= 1600) {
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
    protected void onResume() {
        super.onResume();
        capture.onResume();
    }

    @Override
    protected void onPause() {
        super.onPause();
        capture.onPause();
    }

    @Override
    protected void onDestroy() {
        io.shutdown();
        capture.onDestroy();
        super.onDestroy();
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        capture.onSaveInstanceState(outState);
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode, @NonNull String[] permissions, @NonNull int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        capture.onRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        return scannerView.onKeyDown(keyCode, event) || super.onKeyDown(keyCode, event);
    }
}
