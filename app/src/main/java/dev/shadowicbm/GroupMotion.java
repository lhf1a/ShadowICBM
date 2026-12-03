package dev.shadowicbm;

/** Pure motion calculations for collapsible node group animations. */
final class GroupMotion {
    static final float EXPANDED_ARROW_DEGREES = 0f;
    static final float COLLAPSED_ARROW_DEGREES_LTR = -90f;
    static final float COLLAPSED_ARROW_DEGREES_RTL = 90f;
    static final float SLIDE_OFFSET_DP = 8f;
    static final long ARROW_ONLY_DURATION_MS = 200L;

    private static final long EXPAND_MIN_MS = 240L;
    private static final long EXPAND_BASE_MS = 220L;
    private static final long EXPAND_MAX_MS = 360L;
    private static final float EXPAND_MS_PER_DP = 0.28f;

    private static final long COLLAPSE_MIN_MS = 200L;
    private static final long COLLAPSE_BASE_MS = 180L;
    private static final long COLLAPSE_MAX_MS = 300L;
    private static final float COLLAPSE_MS_PER_DP = 0.22f;

    private static final long HERO_COLOR_ONLY_MS = 220L;
    private static final long HERO_GROW_MIN_MS = 260L;
    private static final long HERO_GROW_BASE_MS = 250L;
    private static final long HERO_GROW_MAX_MS = 340L;
    private static final float HERO_GROW_MS_PER_DP = 0.65f;
    private static final long HERO_SHRINK_MIN_MS = 220L;
    private static final long HERO_SHRINK_BASE_MS = 210L;
    private static final long HERO_SHRINK_MAX_MS = 280L;
    private static final float HERO_SHRINK_MS_PER_DP = 0.55f;

    private GroupMotion() {}

    static float collapsedArrowRotation(boolean rtl) {
        return rtl ? COLLAPSED_ARROW_DEGREES_RTL : COLLAPSED_ARROW_DEGREES_LTR;
    }

    static float targetArrowRotation(boolean expanded, boolean rtl) {
        return expanded ? EXPANDED_ARROW_DEGREES : collapsedArrowRotation(rtl);
    }

    static long durationMs(boolean expanding, int heightDeltaPx, float density) {
        if (heightDeltaPx <= 0) return ARROW_ONLY_DURATION_MS;
        float safeDensity = density > 0f ? density : 1f;
        float deltaDp = heightDeltaPx / safeDensity;
        if (expanding) {
            long raw = Math.round(EXPAND_BASE_MS + deltaDp * EXPAND_MS_PER_DP);
            return Math.max(EXPAND_MIN_MS, Math.min(EXPAND_MAX_MS, raw));
        }
        long raw = Math.round(COLLAPSE_BASE_MS + deltaDp * COLLAPSE_MS_PER_DP);
        return Math.max(COLLAPSE_MIN_MS, Math.min(COLLAPSE_MAX_MS, raw));
    }

    static long heroDurationMs(boolean expanding, int heightDeltaPx, float density) {
        if (heightDeltaPx <= 0) return HERO_COLOR_ONLY_MS;
        float safeDensity = density > 0f ? density : 1f;
        float deltaDp = heightDeltaPx / safeDensity;
        if (expanding) {
            long raw = Math.round(HERO_GROW_BASE_MS + deltaDp * HERO_GROW_MS_PER_DP);
            return Math.max(HERO_GROW_MIN_MS, Math.min(HERO_GROW_MAX_MS, raw));
        }
        long raw = Math.round(HERO_SHRINK_BASE_MS + deltaDp * HERO_SHRINK_MS_PER_DP);
        return Math.max(HERO_SHRINK_MIN_MS, Math.min(HERO_SHRINK_MAX_MS, raw));
    }

    static int visibleCap(
            int fullHeight,
            int visibleBelowHeader,
            int viewportHeight,
            int minVisiblePx,
            int bufferPx) {
        if (fullHeight <= 0) return 0;
        if (viewportHeight <= 0) return fullHeight;
        int span =
                visibleBelowHeader > 0
                        ? Math.max(minVisiblePx, Math.min(visibleBelowHeader, viewportHeight))
                        : viewportHeight;
        int cap = span + Math.max(0, bufferPx);
        return Math.min(fullHeight, cap);
    }

    static float expandAlpha(float startAlpha, float progress) {
        float clampedStart = clamp01(startAlpha);
        float ramp = clamp01(progress / 0.72f);
        return clampedStart + (1f - clampedStart) * ramp;
    }

    static float collapseAlpha(float startAlpha, float progress) {
        float clampedStart = clamp01(startAlpha);
        float fade = 1f - clamp01(progress / 0.70f);
        return clampedStart * fade;
    }

    static float lerp(float start, float end, float progress) {
        return start + (end - start) * progress;
    }

    private static float clamp01(float value) {
        return Math.max(0f, Math.min(1f, value));
    }
}
