package dev.shadowicbm;

import static org.junit.Assert.*;

import org.junit.Test;

public final class GroupMotionTest {
    @Test
    public void arrowRotationMatchesExpandedAndCollapsedDirections() {
        assertEquals(0f, GroupMotion.targetArrowRotation(true, false), 0.001f);
        assertEquals(0f, GroupMotion.targetArrowRotation(true, true), 0.001f);
        assertEquals(-90f, GroupMotion.targetArrowRotation(false, false), 0.001f);
        assertEquals(90f, GroupMotion.targetArrowRotation(false, true), 0.001f);
    }

    @Test
    public void durationScalesWithHeightAndClampsForExpandAndCollapse() {
        assertEquals(GroupMotion.ARROW_ONLY_DURATION_MS, GroupMotion.durationMs(true, 0, 3f));
        assertEquals(GroupMotion.ARROW_ONLY_DURATION_MS, GroupMotion.durationMs(false, 0, 3f));

        long smallExpand = GroupMotion.durationMs(true, 216, 3f); // 72dp
        long mediumExpand = GroupMotion.durationMs(true, 900, 3f); // 300dp
        long largeExpand = GroupMotion.durationMs(true, 6000, 3f); // 2000dp
        assertTrue("Small expand should be at least 240ms", smallExpand >= 240L);
        assertTrue("Medium expand should exceed small expand", mediumExpand > smallExpand);
        assertEquals(360L, largeExpand);

        long smallCollapse = GroupMotion.durationMs(false, 216, 3f);
        long mediumCollapse = GroupMotion.durationMs(false, 900, 3f);
        long largeCollapse = GroupMotion.durationMs(false, 6000, 3f);
        assertTrue("Small collapse should be at least 200ms", smallCollapse >= 200L);
        assertTrue("Medium collapse should exceed small collapse", mediumCollapse > smallCollapse);
        assertEquals(300L, largeCollapse);
        assertTrue("Collapse should be crisper than expand", mediumCollapse < mediumExpand);
    }

    @Test
    public void visibleCapLimitsTallGroupsWithoutShrinkingShortGroups() {
        assertEquals(0, GroupMotion.visibleCap(0, 1000, 2000, 400, 72));
        assertEquals(600, GroupMotion.visibleCap(600, 1500, 2000, 400, 72));
        assertEquals(1572, GroupMotion.visibleCap(8400, 1500, 2000, 400, 72));
        assertEquals(472, GroupMotion.visibleCap(8400, 100, 2000, 400, 72));
        assertEquals(2072, GroupMotion.visibleCap(8400, 2500, 2000, 400, 72));
        assertEquals(2072, GroupMotion.visibleCap(8400, 0, 2000, 400, 72));
        assertEquals(8400, GroupMotion.visibleCap(8400, 1000, 0, 400, 72));
    }

    @Test
    public void alphaCurvesSupportInterruptionAndReachEndpointsEarly() {
        assertEquals(0f, GroupMotion.expandAlpha(0f, 0f), 0.001f);
        assertEquals(0.4f, GroupMotion.expandAlpha(0.4f, 0f), 0.001f);
        assertTrue(GroupMotion.expandAlpha(0f, 0.36f) > 0.45f);
        assertEquals(1f, GroupMotion.expandAlpha(0f, 0.72f), 0.001f);
        assertEquals(1f, GroupMotion.expandAlpha(0.4f, 1f), 0.001f);

        assertEquals(1f, GroupMotion.collapseAlpha(1f, 0f), 0.001f);
        assertEquals(0.6f, GroupMotion.collapseAlpha(0.6f, 0f), 0.001f);
        assertTrue(GroupMotion.collapseAlpha(1f, 0.35f) < 0.55f);
        assertEquals(0f, GroupMotion.collapseAlpha(1f, 0.70f), 0.001f);
        assertEquals(0f, GroupMotion.collapseAlpha(0.6f, 1f), 0.001f);
    }

    @Test
    public void heroDurationScalesAndClampsForCardTransitions() {
        assertEquals(220L, GroupMotion.heroDurationMs(true, 0, 3f));
        assertEquals(220L, GroupMotion.heroDurationMs(false, 0, 3f));

        long growMetric = GroupMotion.heroDurationMs(true, 108, 3f); // 36dp
        long growError = GroupMotion.heroDurationMs(true, 240, 3f); // 80dp
        long growHuge = GroupMotion.heroDurationMs(true, 1500, 3f); // 500dp
        assertTrue("Metric pill grow should be >= 260ms", growMetric >= 260L);
        assertTrue("Error box grow should exceed metric grow", growError > growMetric);
        assertEquals(340L, growHuge);

        long shrinkMetric = GroupMotion.heroDurationMs(false, 108, 3f);
        long shrinkHuge = GroupMotion.heroDurationMs(false, 1500, 3f);
        assertTrue("Shrink should be >= 220ms", shrinkMetric >= 220L);
        assertTrue("Shrink should be crisper than grow", shrinkMetric < growMetric);
        assertEquals(280L, shrinkHuge);
    }
}
