package dev.shadowicbm;

import android.content.Context;
import android.content.res.Configuration;

import com.google.android.material.R.attr;
import com.google.android.material.color.MaterialColors;

/** Classifies latency readings and maps them to Material 3 You harmonized tonal container pairs. */
enum LatencyBand {
    GREEN,
    YELLOW,
    ORANGE,
    RED;

    static final String UNREACHABLE = "unreachable";

    static boolean isUnreachable(String reading) {
        return reading != null
                && (UNREACHABLE.equalsIgnoreCase(reading) || "不可达".equals(reading));
    }

    static String display(Context context, String reading) {
        return isUnreachable(reading) ? context.getString(R.string.latency_unreachable) : reading;
    }

    /**
     * Returns an ascending sort key: measured latencies first (ms), then unmeasured, then
     * unreachable last.
     */
    static long sortKey(String reading) {
        if (reading == null || reading.isEmpty()) return Long.MAX_VALUE - 1;
        if (isUnreachable(reading)) return Long.MAX_VALUE;
        if (reading.endsWith(" ms")) {
            try {
                long ms = Long.parseLong(reading.substring(0, reading.length() - 3).trim());
                if (ms >= 0) return ms;
                return Long.MAX_VALUE;
            } catch (NumberFormatException ignored) {
            }
        }
        return Long.MAX_VALUE - 1;
    }

    static LatencyBand of(String reading) {
        if (reading == null || reading.isEmpty()) return null;
        if (isUnreachable(reading)) return RED;
        if (!reading.endsWith(" ms")) return null;
        try {
            long ms = Long.parseLong(reading.substring(0, reading.length() - 3).trim());
            if (ms < 0) return RED;
            if (ms < 100) return GREEN;
            if (ms <= 300) return YELLOW;
            return ORANGE;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Returns {@code {containerColor, onContainerColor}} harmonized with the Material You theme. */
    int[] colors(Context context, android.view.View anchor) {
        if (this == RED) {
            return new int[] {
                MaterialColors.getColor(anchor, attr.colorErrorContainer),
                MaterialColors.getColor(anchor, attr.colorOnErrorContainer)
            };
        }
        boolean dark =
                (context.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                        == Configuration.UI_MODE_NIGHT_YES;
        int rawBg;
        int rawFg;
        switch (this) {
            case GREEN:
                rawBg = dark ? 0xFF1A4329 : 0xFFD4F5DD;
                rawFg = dark ? 0xFFA4ECBC : 0xFF0C5127;
                break;
            case YELLOW:
                rawBg = dark ? 0xFF4B3B06 : 0xFFFBF0B6;
                rawFg = dark ? 0xFFF7DC70 : 0xFF5C4300;
                break;
            case ORANGE:
            default:
                rawBg = dark ? 0xFF5A2706 : 0xFFFFDFC0;
                rawFg = dark ? 0xFFFFB780 : 0xFF7B3100;
                break;
        }
        return new int[] {
            MaterialColors.harmonizeWithPrimary(context, rawBg),
            MaterialColors.harmonizeWithPrimary(context, rawFg)
        };
    }
}
