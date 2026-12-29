package dev.shadowicbm;

import static org.junit.Assert.*;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import org.junit.Test;

import java.util.EnumMap;
import java.util.Map;

public final class NodeShareQrTest {

    private static String decodeMatrix(BitMatrix matrix) throws Exception {
        int width = matrix.getWidth();
        int height = matrix.getHeight();
        int[] pixels = new int[width * height];
        for (int y = 0; y < height; y++) {
            int offset = y * width;
            for (int x = 0; x < width; x++) {
                pixels[offset + x] = matrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        LuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        Result result = new QRCodeReader().decode(bitmap, hints);
        return result.getText();
    }

    @Test
    public void encodesAndRoundTripsShareLinksAcrossProtocols() throws Exception {
        String[] links = {
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#%E9%A6%99%E6%B8%AF%2001",
            "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=reality&type=tcp&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&flow=xtls-rprx-vision#RealityNode",
            "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBvcnQiOjQ0MywicHMiOiLml6XmnKwgdGVzdCIsImlkIjoiNTUwZTg0MDAtZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIiwibmV0Ijoid3MiLCJ0bHMiOiJ0bHMiLCJzY3kiOiJhdXRvIn0=",
            "trojan://p%40ssword@example.com:443?security=tls&type=tcp&sni=example.com#Trojan",
            "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@198.51.100.1:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D&address=172.16.0.2%2F32&mtu=1280#WG"
        };
        for (String link : links) {
            BitMatrix matrix = NodeShareQr.encodeMatrix(link, 512);
            assertEquals(512, matrix.getWidth());
            assertEquals(512, matrix.getHeight());
            assertEquals(link, decodeMatrix(matrix));
        }
    }

    @Test
    public void encodesLongLinksUsingLowerErrorCorrection() throws Exception {
        StringBuilder remark = new StringBuilder();
        for (int i = 0; i < 300; i++) remark.append("node");
        String longLink =
                "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=tls&type=ws&path=%2Fws&host=example.com#"
                        + remark;
        assertTrue(longLink.length() > 1200);
        BitMatrix matrix = NodeShareQr.encodeMatrix(longLink, 640);
        assertEquals(longLink, decodeMatrix(matrix));
    }

    @Test
    public void rejectsBlankContentOrInvalidSize() {
        assertThrows(IllegalArgumentException.class, () -> NodeShareQr.encodeMatrix(null, 512));
        assertThrows(IllegalArgumentException.class, () -> NodeShareQr.encodeMatrix("   ", 512));
        assertThrows(IllegalArgumentException.class, () -> NodeShareQr.encodeMatrix("ss://abc@1.1.1.1:443", 0));
        assertThrows(IllegalArgumentException.class, () -> NodeShareQr.encodeMatrix("ss://abc@1.1.1.1:443", -10));
    }

    @Test
    public void sanitizesGalleryFileNamesSafely() {
        assertEquals(
                "ShadowICBM_Tokyo_01_1700000000000.png",
                NodeShareQr.sanitizeFileName("Tokyo / 01", 1700000000000L));
        assertEquals(
                "ShadowICBM_香港节点_1700000000000.png",
                NodeShareQr.sanitizeFileName("香港节点", 1700000000000L));
        assertEquals(
                "ShadowICBM_node_1700000000000.png",
                NodeShareQr.sanitizeFileName("   ///...   ", 1700000000000L));
        assertEquals(
                "ShadowICBM_node_1700000000000.png",
                NodeShareQr.sanitizeFileName(null, 1700000000000L));

        String longName = NodeShareQr.sanitizeFileName("a".repeat(100), 1700000000000L);
        assertTrue(longName.startsWith("ShadowICBM_"));
        assertTrue(longName.endsWith("_1700000000000.png"));
        assertTrue(longName.length() <= "ShadowICBM_".length() + 40 + "_1700000000000.png".length());
    }

    @Test
    public void qrDecoderHandlesNormalInvertedAndDownsampledDenseQrCodes() throws Exception {
        String payload =
                "vless://YXV0bzo1NTBlODQwMC1lMjliLTQxZDQtYTcxNi00NDY2NTU0NDAwMDBAZXhhbXBsZS5jb206NDQz"
                        + "?obfs=websocket&tls=1&peer=sni.example.com&path=%2Fws%3Fed%3D2048"
                        + "&obfsParam=%7B%22Host%22%3A%22cdn.example.com%22%7D"
                        + "&remarks=Shadowrocket%20Dense%20Node%20With%20Extra%20Parameters%2001";
        assertTrue(payload.length() > 240);

        BitMatrix matrix = NodeShareQr.encodeMatrix(payload, 512);
        int w = matrix.getWidth();
        int h = matrix.getHeight();
        int[] normal = new int[w * h];
        int[] inverted = new int[w * h];
        for (int y = 0; y < h; y++) {
            int offset = y * w;
            for (int x = 0; x < w; x++) {
                boolean dark = matrix.get(x, y);
                normal[offset + x] = dark ? 0xFF000000 : 0xFFFFFFFF;
                inverted[offset + x] = dark ? 0xFFFFFFFF : 0xFF000000;
            }
        }
        assertEquals(payload, QrDecoder.decodeRgb(normal, w, h));
        assertEquals(payload, QrDecoder.decodeRgb(inverted, w, h));

        BitMatrix largeMatrix = NodeShareQr.encodeMatrix(payload, 640);
        int lw = largeMatrix.getWidth();
        int lh = largeMatrix.getHeight();
        int[] largePixels = new int[lw * lh];
        for (int y = 0; y < lh; y++) {
            int offset = y * lw;
            for (int x = 0; x < lw; x++) {
                largePixels[offset + x] = largeMatrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        LuminanceSource downsampled =
                QrDecoder.downsample2x(new RGBLuminanceSource(lw, lh, largePixels));
        assertEquals(320, downsampled.getWidth());
        assertEquals(320, downsampled.getHeight());
        assertEquals(payload, QrDecoder.decodeAllPasses(downsampled));
    }

    @Test
    public void qrDecoderRecoversLowContrastTightlyCroppedAndEmbeddedScreenshotQrCodes()
            throws Exception {
        String payload =
                "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443"
                        + "?security=reality&type=tcp&sni=www.example.com"
                        + "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304#MeizuQR";

        // 1. Low-contrast (dim/glare-washed) QR code: luminance compressed into [112, 152]
        BitMatrix matrix = NodeShareQr.encodeMatrix(payload, 420);
        int w = matrix.getWidth();
        int h = matrix.getHeight();
        int[] lowContrast = new int[w * h];
        for (int y = 0; y < h; y++) {
            int offset = y * w;
            for (int x = 0; x < w; x++) {
                lowContrast[offset + x] = matrix.get(x, y) ? 0xFF707070 : 0xFF989898;
            }
        }
        LuminanceSource stretched =
                QrDecoder.stretchContrast(new RGBLuminanceSource(w, h, lowContrast));
        assertNotNull("Expected contrast stretch to activate on narrow dynamic range", stretched);
        assertEquals(payload, QrDecoder.decodeRgb(lowContrast, w, h));

        // 2. Tightly-cropped QR code with zero quiet zone (tests padWhiteBorder)
        int[] bounds = matrix.getEnclosingRectangle();
        assertNotNull(bounds);
        int bx = bounds[0];
        int by = bounds[1];
        int bw = bounds[2];
        int bh = bounds[3];
        int[] cropped = new int[bw * bh];
        for (int y = 0; y < bh; y++) {
            int offset = y * bw;
            for (int x = 0; x < bw; x++) {
                cropped[offset + x] = matrix.get(bx + x, by + y) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        assertEquals(payload, QrDecoder.decodeRgb(cropped, bw, bh));

        // 3. Small QR code embedded in a tall mobile screenshot (720x1600)
        int sw = 720;
        int sh = 1600;
        int[] screenshot = new int[sw * sh];
        for (int y = 0; y < sh; y++) {
            int row = y * sw;
            int bg = (y < 140 || y > 1460) ? 0xFF1A1C1E : 0xFF2B2F36;
            for (int x = 0; x < sw; x++) {
                screenshot[row + x] = bg;
            }
        }
        BitMatrix smallQr = NodeShareQr.encodeMatrix(payload, 320);
        int ox = (sw - 320) / 2;
        int oy = 1040; // Lower half of a tall phone screenshot
        for (int y = 0; y < 320; y++) {
            int dstRow = (oy + y) * sw + ox;
            for (int x = 0; x < 320; x++) {
                screenshot[dstRow + x] = smallQr.get(x, y) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        assertEquals(payload, QrDecoder.decodeRgb(screenshot, sw, sh));
    }
}
