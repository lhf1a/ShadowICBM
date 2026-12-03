package dev.shadowicbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public final class LatencyBandTest {
    @Test
    public void classifiesLatencyThresholdsAndUnreachable() {
        assertEquals(LatencyBand.GREEN, LatencyBand.of("0 ms"));
        assertEquals(LatencyBand.GREEN, LatencyBand.of("42 ms"));
        assertEquals(LatencyBand.GREEN, LatencyBand.of("99 ms"));

        assertEquals(LatencyBand.YELLOW, LatencyBand.of("100 ms"));
        assertEquals(LatencyBand.YELLOW, LatencyBand.of("185 ms"));
        assertEquals(LatencyBand.YELLOW, LatencyBand.of("300 ms"));

        assertEquals(LatencyBand.ORANGE, LatencyBand.of("301 ms"));
        assertEquals(LatencyBand.ORANGE, LatencyBand.of("850 ms"));

        assertEquals(LatencyBand.RED, LatencyBand.of("不可达"));
        assertEquals(LatencyBand.RED, LatencyBand.of("Unreachable"));
        assertEquals(LatencyBand.RED, LatencyBand.of(LatencyBand.UNREACHABLE));
        assertEquals(LatencyBand.RED, LatencyBand.of("-1 ms"));

        assertNull(LatencyBand.of(null));
        assertNull(LatencyBand.of(""));
        assertNull(LatencyBand.of("TCP"));
    }

    @Test
    public void sortsReachableAscendingThenUnmeasuredThenUnreachable() {
        java.util.List<String> readings =
                new java.util.ArrayList<>(
                        java.util.Arrays.asList(
                                LatencyBand.UNREACHABLE,
                                "320 ms",
                                null,
                                "45 ms",
                                "120 ms",
                                "不可达",
                                "99 ms"));
        readings.sort(java.util.Comparator.comparingLong(LatencyBand::sortKey));
        assertEquals(
                java.util.Arrays.asList(
                        "45 ms",
                        "99 ms",
                        "120 ms",
                        "320 ms",
                        null,
                        LatencyBand.UNREACHABLE,
                        "不可达"),
                readings);
    }
}
