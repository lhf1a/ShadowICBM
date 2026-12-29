package dev.shadowicbm;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.TimeInterpolator;
import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewParent;
import android.view.animation.PathInterpolator;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.appcompat.widget.AppCompatImageButton;
import androidx.core.graphics.ColorUtils;
import androidx.core.widget.ImageViewCompat;
import com.google.android.material.R.attr;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.progressindicator.CircularProgressIndicator;
import com.google.android.material.shape.MaterialShapeDrawable;
import com.google.android.material.shape.ShapeAppearanceModel;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

final class PageList {
    private static final TimeInterpolator EXPAND_INTERPOLATOR =
            new PathInterpolator(0.05f, 0.7f, 0.1f, 1.0f);
    private static final TimeInterpolator COLLAPSE_INTERPOLATOR =
            new PathInterpolator(0.2f, 0.0f, 0.0f, 1.0f);

    private final Context context;
    private final LinearLayout primary, supporting;
    private final List<SectionHandle> sections = new ArrayList<>();
    private HeroSlot heroSlot;
    private LinearLayout pane, group;
    private TextView lastChip;

    private static final class HeroCardLayout extends LinearLayout {
        private boolean animating;
        private int animatedHeight;

        HeroCardLayout(Context context) {
            super(context);
            setOrientation(VERTICAL);
        }

        boolean isAnimating() {
            return animating;
        }

        int animatedHeight() {
            return animatedHeight;
        }

        void setAnimatedHeight(int height) {
            animating = true;
            animatedHeight = Math.max(0, height);
            requestLayout();
        }

        void setSettled() {
            animating = false;
            animatedHeight = 0;
            requestLayout();
        }

        @Override
        protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            if (!animating) {
                super.onMeasure(widthMeasureSpec, heightMeasureSpec);
                return;
            }
            super.onMeasure(widthMeasureSpec, MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED));
            setMeasuredDimension(getMeasuredWidth(), animatedHeight);
        }
    }

    private static final class HeroSlot extends FrameLayout {
        boolean hasRendered;
        int currentBgColor;
        float currentMainRowHeight;
        boolean hadMetricPill;
        boolean hadErrorBox;
        HeroCardLayout currentCard;
        View currentMainRow;
        ValueAnimator animator;

        HeroSlot(Context context) {
            super(context);
        }

        int currentHeight() {
            if (currentCard != null && currentCard.isAnimating()) return currentCard.animatedHeight();
            return getHeight();
        }

        float liveMainRowHeight() {
            if (animator != null && animator.isRunning()) return currentMainRowHeight;
            if (currentMainRow != null && currentMainRow.getHeight() > 0) return currentMainRow.getHeight();
            return currentMainRowHeight;
        }

        void cancel() {
            if (animator != null) {
                animator.cancel();
                animator = null;
            }
        }

        @Override
        protected void onDetachedFromWindow() {
            super.onDetachedFromWindow();
            cancel();
        }
    }

    private static final class CollapsibleLayout extends FrameLayout {
        private boolean animating;
        private int animatedHeight;
        private Runnable onDetach;

        CollapsibleLayout(Context context) {
            super(context);
            setClipChildren(true);
            setClipToPadding(true);
        }

        void setOnDetach(Runnable callback) {
            onDetach = callback;
        }

        boolean isAnimating() {
            return animating;
        }

        int animatedHeight() {
            return animatedHeight;
        }

        void setAnimatedHeight(int height) {
            animating = true;
            animatedHeight = Math.max(0, height);
            requestLayout();
        }

        void setSettled() {
            animating = false;
            animatedHeight = 0;
            requestLayout();
        }

        @Override
        protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            if (!animating) {
                super.onMeasure(widthMeasureSpec, heightMeasureSpec);
                return;
            }
            int maxWidth = 0;
            int childHeightSpec = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED);
            for (int i = 0; i < getChildCount(); i++) {
                View child = getChildAt(i);
                if (child.getVisibility() == GONE) continue;
                measureChildWithMargins(child, widthMeasureSpec, 0, childHeightSpec, 0);
                MarginLayoutParams lp = (MarginLayoutParams) child.getLayoutParams();
                maxWidth =
                        Math.max(maxWidth, child.getMeasuredWidth() + lp.leftMargin + lp.rightMargin);
            }
            int width = resolveSize(maxWidth + getPaddingLeft() + getPaddingRight(), widthMeasureSpec);
            setMeasuredDimension(width, animatedHeight);
        }

        @Override
        protected void onDetachedFromWindow() {
            super.onDetachedFromWindow();
            if (onDetach != null) onDetach.run();
        }
    }

    final class SectionHandle {
        private final LinearLayout header;
        private final ImageView arrow;
        private final CollapsibleLayout body;
        private final LinearLayout contentGroup;
        private final boolean rtl;
        private final float slideOffsetPx;
        private boolean expanded;
        private ValueAnimator animator;

        SectionHandle(
                LinearLayout header,
                ImageView arrow,
                CollapsibleLayout body,
                LinearLayout contentGroup,
                boolean expanded) {
            this.header = header;
            this.arrow = arrow;
            this.body = body;
            this.contentGroup = contentGroup;
            this.rtl =
                    context.getResources().getConfiguration().getLayoutDirection()
                            == View.LAYOUT_DIRECTION_RTL;
            this.slideOffsetPx = dp(GroupMotion.SLIDE_OFFSET_DP);
            this.expanded = expanded;
            this.body.setOnDetach(this::cancel);
            applySettledState(expanded);
        }

        boolean isExpanded() {
            return expanded;
        }

        LinearLayout header() {
            return header;
        }

        void cancel() {
            if (animator != null) {
                animator.cancel();
                animator = null;
            }
        }

        void setExpanded(boolean nextExpanded, boolean animate) {
            if (expanded == nextExpanded) return;
            expanded = nextExpanded;
            header.setStateDescription(
                    context.getString(
                            expanded ? R.string.state_expanded : R.string.state_collapsed));
            cancel();
            if (!animate
                    || !ValueAnimator.areAnimatorsEnabled()
                    || !header.isLaidOut()
                    || !header.isAttachedToWindow()) {
                applySettledState(expanded);
                return;
            }
            if (contentGroup.getChildCount() == 0) {
                animateArrowOnly(expanded);
                return;
            }
            if (expanded) animateExpand();
            else animateCollapse();
        }

        private void applySettledState(boolean isExpanded) {
            header.setStateDescription(
                    context.getString(
                            isExpanded ? R.string.state_expanded : R.string.state_collapsed));
            arrow.setRotation(GroupMotion.targetArrowRotation(isExpanded, rtl));
            body.setSettled();
            body.setVisibility(isExpanded ? View.VISIBLE : View.GONE);
            contentGroup.setAlpha(isExpanded ? 1f : 0f);
            contentGroup.setTranslationY(isExpanded ? 0f : -slideOffsetPx);
        }

        private void animateArrowOnly(boolean targetExpanded) {
            body.setSettled();
            body.setVisibility(targetExpanded ? View.VISIBLE : View.GONE);
            contentGroup.setAlpha(targetExpanded ? 1f : 0f);
            contentGroup.setTranslationY(targetExpanded ? 0f : -slideOffsetPx);
            float startRotation = arrow.getRotation();
            float targetRotation = GroupMotion.targetArrowRotation(targetExpanded, rtl);
            ValueAnimator anim = ValueAnimator.ofFloat(0f, 1f);
            anim.setDuration(GroupMotion.ARROW_ONLY_DURATION_MS);
            anim.setInterpolator(targetExpanded ? EXPAND_INTERPOLATOR : COLLAPSE_INTERPOLATOR);
            anim.addUpdateListener(
                    a -> arrow.setRotation(
                            GroupMotion.lerp(startRotation, targetRotation, (float) a.getAnimatedValue())));
            anim.addListener(
                    new AnimatorListenerAdapter() {
                        private boolean cancelled;

                        @Override
                        public void onAnimationCancel(Animator animation) {
                            cancelled = true;
                        }

                        @Override
                        public void onAnimationEnd(Animator animation) {
                            if (cancelled) return;
                            animator = null;
                            arrow.setRotation(targetRotation);
                        }
                    });
            animator = anim;
            anim.start();
        }

        private void animateExpand() {
            int availableWidth = availableWidth();
            if (availableWidth <= 0) {
                applySettledState(true);
                return;
            }
            int widthSpec = View.MeasureSpec.makeMeasureSpec(availableWidth, View.MeasureSpec.EXACTLY);
            int heightSpec = View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED);
            contentGroup.measure(widthSpec, heightSpec);
            int fullHeight = contentGroup.getMeasuredHeight();
            if (fullHeight <= 0) {
                animateArrowOnly(true);
                return;
            }
            int visibleCap = computeVisibleCap(fullHeight);
            boolean wasVisible = body.getVisibility() == View.VISIBLE;
            int currentHeight = body.isAnimating() ? body.animatedHeight() : body.getHeight();
            int startHeight = wasVisible ? Math.min(currentHeight, visibleCap) : 0;
            int targetHeight = visibleCap;
            float startRotation = arrow.getRotation();
            float targetRotation = GroupMotion.targetArrowRotation(true, rtl);
            float startAlpha = wasVisible ? contentGroup.getAlpha() : 0f;
            float startTransY = wasVisible ? contentGroup.getTranslationY() : -slideOffsetPx;

            body.setAnimatedHeight(startHeight);
            body.setVisibility(View.VISIBLE);
            contentGroup.setAlpha(startAlpha);
            contentGroup.setTranslationY(startTransY);

            ValueAnimator anim = ValueAnimator.ofFloat(0f, 1f);
            anim.setDuration(
                    GroupMotion.durationMs(
                            true,
                            Math.abs(targetHeight - startHeight),
                            context.getResources().getDisplayMetrics().density));
            anim.setInterpolator(EXPAND_INTERPOLATOR);
            anim.addUpdateListener(
                    a -> {
                        float progress = (float) a.getAnimatedValue();
                        body.setAnimatedHeight(
                                Math.round(GroupMotion.lerp(startHeight, targetHeight, progress)));
                        arrow.setRotation(
                                GroupMotion.lerp(startRotation, targetRotation, progress));
                        contentGroup.setAlpha(GroupMotion.expandAlpha(startAlpha, progress));
                        contentGroup.setTranslationY(GroupMotion.lerp(startTransY, 0f, progress));
                    });
            anim.addListener(
                    new AnimatorListenerAdapter() {
                        private boolean cancelled;

                        @Override
                        public void onAnimationCancel(Animator animation) {
                            cancelled = true;
                        }

                        @Override
                        public void onAnimationEnd(Animator animation) {
                            if (cancelled) return;
                            animator = null;
                            applySettledState(true);
                        }
                    });
            animator = anim;
            anim.start();
        }

        private void animateCollapse() {
            if (body.getVisibility() != View.VISIBLE) {
                animateArrowOnly(false);
                return;
            }
            int currentHeight = body.isAnimating() ? body.animatedHeight() : body.getHeight();
            if (currentHeight <= 0) {
                animateArrowOnly(false);
                return;
            }
            int startHeight = Math.min(currentHeight, computeVisibleCap(currentHeight));
            float startRotation = arrow.getRotation();
            float targetRotation = GroupMotion.targetArrowRotation(false, rtl);
            float startAlpha = contentGroup.getAlpha();
            float startTransY = contentGroup.getTranslationY();
            float targetTransY = -slideOffsetPx;

            body.setAnimatedHeight(startHeight);

            ValueAnimator anim = ValueAnimator.ofFloat(0f, 1f);
            anim.setDuration(
                    GroupMotion.durationMs(
                            false,
                            startHeight,
                            context.getResources().getDisplayMetrics().density));
            anim.setInterpolator(COLLAPSE_INTERPOLATOR);
            anim.addUpdateListener(
                    a -> {
                        float progress = (float) a.getAnimatedValue();
                        body.setAnimatedHeight(Math.round(GroupMotion.lerp(startHeight, 0f, progress)));
                        arrow.setRotation(
                                GroupMotion.lerp(startRotation, targetRotation, progress));
                        contentGroup.setAlpha(GroupMotion.collapseAlpha(startAlpha, progress));
                        contentGroup.setTranslationY(
                                GroupMotion.lerp(startTransY, targetTransY, progress));
                    });
            anim.addListener(
                    new AnimatorListenerAdapter() {
                        private boolean cancelled;

                        @Override
                        public void onAnimationCancel(Animator animation) {
                            cancelled = true;
                        }

                        @Override
                        public void onAnimationEnd(Animator animation) {
                            if (cancelled) return;
                            animator = null;
                            applySettledState(false);
                        }
                    });
            animator = anim;
            anim.start();
        }

        private int availableWidth() {
            int width = body.getWidth();
            if (width > 0) return width;
            ViewParent parent = body.getParent();
            if (parent instanceof View) {
                View p = (View) parent;
                return p.getWidth() - p.getPaddingLeft() - p.getPaddingRight();
            }
            return 0;
        }

        private int computeVisibleCap(int fullHeight) {
            ScrollView scroll = findScrollView(header);
            if (scroll == null || scroll.getHeight() <= 0) return fullHeight;
            int[] scrollLoc = new int[2];
            int[] headerLoc = new int[2];
            scroll.getLocationInWindow(scrollLoc);
            header.getLocationInWindow(headerLoc);
            int visibleBelowHeader =
                    (scrollLoc[1] + scroll.getHeight()) - (headerLoc[1] + header.getHeight());
            return GroupMotion.visibleCap(
                    fullHeight, visibleBelowHeader, scroll.getHeight(), dp(160), dp(24));
        }
    }

    private static ScrollView findScrollView(View view) {
        ViewParent parent = view.getParent();
        while (parent instanceof View) {
            if (parent instanceof ScrollView) return (ScrollView) parent;
            parent = parent.getParent();
        }
        return null;
    }

    static final class TileHandle {
        private final TextView valueView;
        private final View iconView;
        private final View spinnerView;

        TileHandle(TextView valueView, View iconView, View spinnerView) {
            this.valueView = valueView;
            this.iconView = iconView;
            this.spinnerView = spinnerView;
        }

        void update(String value, boolean busy) {
            valueView.setText(value);
            iconView.setVisibility(busy ? View.GONE : View.VISIBLE);
            spinnerView.setVisibility(busy ? View.VISIBLE : View.GONE);
        }
    }

    PageList(LinearLayout content) {
        context = content.getContext();
        primary = content.findViewById(R.id.primary_pane);
        supporting = content.findViewById(R.id.supporting_pane);
    }

    void reset() {
        for (SectionHandle section : sections) section.cancel();
        sections.clear();
        if (heroSlot != null) {
            heroSlot.cancel();
            heroSlot = null;
        }
        primary.removeAllViews();
        supporting.removeAllViews();
        pane = primary;
        group = null;
    }

    void supportingPane() {
        pane = supporting;
        group = null;
    }

    int dp(float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    int color(int role) {
        return MaterialColors.getColor(primary, role);
    }

    private GradientDrawable pillSurface(int colorValue, float radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(colorValue);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private MaterialShapeDrawable shapedSurface(int colorValue, float topDp, float bottomDp) {
        ShapeAppearanceModel model =
                ShapeAppearanceModel.builder()
                        .setTopLeftCornerSize(dp(topDp))
                        .setTopRightCornerSize(dp(topDp))
                        .setBottomRightCornerSize(dp(bottomDp))
                        .setBottomLeftCornerSize(dp(bottomDp))
                        .build();
        MaterialShapeDrawable drawable = new MaterialShapeDrawable(model);
        drawable.setFillColor(ColorStateList.valueOf(colorValue));
        return drawable;
    }

    private void ripple(View view) {
        TypedValue value = new TypedValue();
        context.getTheme().resolveAttribute(android.R.attr.selectableItemBackground, value, true);
        view.setForeground(context.getDrawable(value.resourceId));
    }

    private void rippleBorderless(View view) {
        TypedValue value = new TypedValue();
        context.getTheme()
                .resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, value, true);
        view.setForeground(context.getDrawable(value.resourceId));
    }

    private TextView text(String value, int appearance, int colorValue) {
        TextView view = new TextView(context);
        TypedValue style = new TypedValue();
        context.getTheme().resolveAttribute(appearance, style, true);
        view.setTextAppearance(style.resourceId);
        view.setTextColor(colorValue);
        view.setText(value);
        return view;
    }

    private ImageView icon(int resource, int colorValue) {
        ImageView image = new ImageView(context);
        image.setImageResource(resource);
        ImageViewCompat.setImageTintList(image, ColorStateList.valueOf(colorValue));
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return image;
    }

    private FrameLayout iconBadge(int resource, int bgColor, int iconColor, int boxDp, int iconDp) {
        FrameLayout badge = new FrameLayout(context);
        badge.setBackground(pillSurface(bgColor, boxDp / 2f));
        badge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        ImageView glyph = icon(resource, iconColor);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(dp(iconDp), dp(iconDp));
        lp.gravity = Gravity.CENTER;
        badge.addView(glyph, lp);
        return badge;
    }

    void heading(String label) {
        TextView title = text(label, attr.textAppearanceLabelLarge, color(androidx.appcompat.R.attr.colorPrimary));
        title.setTypeface(title.getTypeface(), Typeface.BOLD);
        title.setLetterSpacing(0.03f);
        title.setAccessibilityHeading(true);
        title.setPaddingRelative(dp(12), pane.getChildCount() == 0 ? dp(4) : dp(22), dp(12), dp(8));
        pane.addView(title);
    }

    SectionHandle nodeHeading(int count, boolean expanded, Consumer<Boolean> onToggle) {
        return sectionHeading(
                R.id.node_section, context.getString(R.string.local_nodes), count, expanded, onToggle);
    }

    SectionHandle sectionHeading(
            int id,
            String label,
            int count,
            boolean expanded,
            Consumer<Boolean> onToggle,
            View... trailingActions) {
        LinearLayout header = new LinearLayout(context);
        if (id != View.NO_ID) header.setId(id);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setMinimumHeight(dp(48));
        header.setPaddingRelative(dp(10), dp(4), dp(10), dp(4));
        header.setBackground(pillSurface(Color.TRANSPARENT, 14));
        header.setClipToOutline(true);

        TextView title = text(label, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        title.setTypeface(title.getTypeface(), Typeface.BOLD);
        title.setMaxLines(1);
        title.setEllipsize(TextUtils.TruncateAt.END);
        header.addView(title);

        TextView total =
                text(
                        String.valueOf(count),
                        attr.textAppearanceLabelMedium,
                        color(attr.colorOnSecondaryContainer));
        total.setBackground(pillSurface(color(attr.colorSecondaryContainer), 999));
        total.setPaddingRelative(dp(10), dp(3), dp(10), dp(3));
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(-2, -2);
        badgeLp.setMarginStart(dp(10));
        header.addView(total, badgeLp);

        View spacer = new View(context);
        header.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1));

        if (trailingActions != null) {
            for (View trailing : trailingActions) {
                if (trailing == null) continue;
                LinearLayout.LayoutParams actLp = new LinearLayout.LayoutParams(dp(40), dp(40));
                actLp.setMarginEnd(dp(4));
                header.addView(trailing, actLp);
            }
        }

        ImageView arrow = icon(R.drawable.ic_down, color(attr.colorOnSurfaceVariant));
        header.addView(arrow, new LinearLayout.LayoutParams(dp(20), dp(20)));

        header.setAccessibilityHeading(true);
        header.setFocusable(true);
        ripple(header);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        if (pane.getChildCount() > 0) lp.topMargin = dp(14);
        lp.bottomMargin = dp(6);
        pane.addView(header, lp);

        CollapsibleLayout body = new CollapsibleLayout(context);
        group = new LinearLayout(context);
        group.setOrientation(LinearLayout.VERTICAL);
        body.addView(group, new FrameLayout.LayoutParams(-1, -2));
        pane.addView(body, new LinearLayout.LayoutParams(-1, -2));

        SectionHandle handle = new SectionHandle(header, arrow, body, group, expanded);
        sections.add(handle);
        header.setOnClickListener(
                v -> {
                    boolean next = !handle.isExpanded();
                    handle.setExpanded(next, true);
                    if (onToggle != null) onToggle.accept(next);
                });
        return handle;
    }

    void note(String label) {
        TextView note = text(label, attr.textAppearanceBodySmall, color(attr.colorOnSurfaceVariant));
        note.setPaddingRelative(dp(14), dp(10), dp(14), 0);
        pane.addView(note);
    }

    void group() {
        group = new LinearLayout(context);
        group.setOrientation(LinearLayout.VERTICAL);
        pane.addView(group);
    }

    FrameLayout connectionSlot() {
        HeroSlot slot = new HeroSlot(context);
        heroSlot = slot;
        pane.addView(slot, new LinearLayout.LayoutParams(-1, -2));
        return slot;
    }

    /**
     * Icon-guided Material 3 You connection hero card.
     * Uses color role, iconography, and motion instead of verbose status copy.
     */
    void connection(
            FrameLayout host,
            ConnectionVisual visual,
            String nodeTitle,
            String nodeSubtitle,
            MaterialSwitch toggle,
            Runnable recheck,
            Runnable cardClick) {
        int cardBg;
        int fg;
        int subFg;
        int badgeBg;
        int badgeFg;
        switch (visual.tone) {
            case CONNECTED:
                cardBg = color(attr.colorPrimaryContainer);
                fg = color(attr.colorOnPrimaryContainer);
                subFg = ColorUtils.setAlphaComponent(fg, 204);
                badgeBg = color(androidx.appcompat.R.attr.colorPrimary);
                badgeFg = color(attr.colorOnPrimary);
                break;
            case PROGRESS:
                cardBg = color(attr.colorSecondaryContainer);
                fg = color(attr.colorOnSecondaryContainer);
                subFg = ColorUtils.setAlphaComponent(fg, 196);
                badgeBg = ColorUtils.setAlphaComponent(fg, 24);
                badgeFg = fg;
                break;
            case ERROR:
                cardBg = color(attr.colorErrorContainer);
                fg = color(attr.colorOnErrorContainer);
                subFg = ColorUtils.setAlphaComponent(fg, 204);
                badgeBg = color(androidx.appcompat.R.attr.colorError);
                badgeFg = color(attr.colorOnError);
                break;
            default:
                cardBg = color(attr.colorSurfaceContainerHigh);
                fg = color(attr.colorOnSurface);
                subFg = color(attr.colorOnSurfaceVariant);
                badgeBg = color(attr.colorSurfaceContainerHighest);
                badgeFg = color(attr.colorOnSurfaceVariant);
                break;
        }

        HeroCardLayout card = new HeroCardLayout(context);
        card.setPadding(dp(18), dp(18), dp(16), dp(18));
        GradientDrawable cardSurface = pillSurface(cardBg, 28);
        card.setBackground(cardSurface);
        card.setClipToOutline(true);
        if (cardClick != null) {
            ripple(card);
            card.setFocusable(true);
            card.setOnClickListener(v -> cardClick.run());
        }

        LinearLayout mainRow = new LinearLayout(context);
        mainRow.setGravity(Gravity.CENTER_VERTICAL);
        card.addView(mainRow);

        FrameLayout statusBadge = new FrameLayout(context);
        statusBadge.setContentDescription(context.getString(visual.accessibilityStateRes));
        if (visual.spinning) {
            statusBadge.setBackground(pillSurface(badgeBg, 24));
            CircularProgressIndicator spinner = new CircularProgressIndicator(context);
            spinner.setIndeterminate(true);
            spinner.setIndicatorSize(dp(48));
            spinner.setTrackThickness(dp(3));
            spinner.setIndicatorInset(0);
            spinner.setIndicatorColor(color(androidx.appcompat.R.attr.colorPrimary));
            spinner.setTrackColor(ColorUtils.setAlphaComponent(fg, 36));
            FrameLayout.LayoutParams spinLp = new FrameLayout.LayoutParams(dp(48), dp(48));
            spinLp.gravity = Gravity.CENTER;
            statusBadge.addView(spinner, spinLp);

            ImageView glyph = icon(visual.icon, badgeFg);
            FrameLayout.LayoutParams glyphLp = new FrameLayout.LayoutParams(dp(21), dp(21));
            glyphLp.gravity = Gravity.CENTER;
            statusBadge.addView(glyph, glyphLp);
        } else {
            statusBadge.setBackground(pillSurface(badgeBg, 24));
            ImageView glyph = icon(visual.icon, badgeFg);
            FrameLayout.LayoutParams glyphLp = new FrameLayout.LayoutParams(dp(24), dp(24));
            glyphLp.gravity = Gravity.CENTER;
            statusBadge.addView(glyph, glyphLp);
        }
        mainRow.addView(statusBadge, new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout center = new LinearLayout(context);
        center.setOrientation(LinearLayout.VERTICAL);
        center.setPaddingRelative(dp(14), 0, dp(10), 0);

        TextView title = text(nodeTitle, attr.textAppearanceTitleLarge, fg);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18.5f);
        title.setTypeface(title.getTypeface(), Typeface.BOLD);
        title.setMaxLines(1);
        title.setEllipsize(TextUtils.TruncateAt.END);
        title.setAccessibilityHeading(true);
        center.addView(title);

        if (nodeSubtitle != null && !nodeSubtitle.isEmpty()) {
            TextView sub = text(nodeSubtitle, attr.textAppearanceBodySmall, subFg);
            sub.setMaxLines(1);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            sub.setPadding(0, dp(3), 0, 0);
            center.addView(sub);
        }

        LinearLayout metricPill = null;
        if (visual.tone == ConnectionVisual.Tone.CONNECTED && (visual.latency != null || visual.canRecheck)) {
            metricPill = new LinearLayout(context);
            metricPill.setGravity(Gravity.CENTER_VERTICAL);
            metricPill.setBackground(pillSurface(ColorUtils.setAlphaComponent(fg, 24), 999));
            metricPill.setClipToOutline(true);
            metricPill.setPaddingRelative(dp(10), dp(4), dp(10), dp(4));
            metricPill.setMinimumHeight(dp(28));
            metricPill.addView(icon(R.drawable.ic_pulse, fg), new LinearLayout.LayoutParams(dp(14), dp(14)));
            if (visual.latency != null) {
                TextView ms = text(visual.latency, attr.textAppearanceLabelMedium, fg);
                ms.setTypeface(ms.getTypeface(), Typeface.BOLD);
                ms.setPaddingRelative(dp(6), 0, dp(6), 0);
                metricPill.addView(ms);
            }
            if (visual.canRecheck && recheck != null) {
                ImageView refresh = icon(R.drawable.ic_refresh, ColorUtils.setAlphaComponent(fg, 200));
                LinearLayout.LayoutParams refreshLp = new LinearLayout.LayoutParams(dp(14), dp(14));
                if (visual.latency == null) refreshLp.setMarginStart(dp(6));
                metricPill.addView(refresh, refreshLp);
                metricPill.setContentDescription(context.getString(R.string.check_exit));
                ripple(metricPill);
                metricPill.setFocusable(true);
                metricPill.setOnClickListener(v -> recheck.run());
            }
            LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(-2, -2);
            pillLp.topMargin = dp(8);
            center.addView(metricPill, pillLp);
        }

        mainRow.addView(center, new LinearLayout.LayoutParams(0, -2, 1));

        if (toggle.isChecked()) {
            toggle.setThumbIconResource(R.drawable.ic_check);
        }
        toggle.setMinHeight(dp(48));
        mainRow.addView(toggle);

        LinearLayout errorBox = null;
        if (visual.errorReason != null && !visual.errorReason.isEmpty()) {
            errorBox = new LinearLayout(context);
            errorBox.setGravity(Gravity.CENTER_VERTICAL);
            errorBox.setBackground(pillSurface(ColorUtils.setAlphaComponent(fg, 20), 16));
            errorBox.setPaddingRelative(dp(12), dp(10), dp(8), dp(10));
            LinearLayout.LayoutParams boxLp = new LinearLayout.LayoutParams(-1, -2);
            boxLp.topMargin = dp(14);
            card.addView(errorBox, boxLp);

            errorBox.addView(icon(R.drawable.ic_info, fg), new LinearLayout.LayoutParams(dp(18), dp(18)));
            TextView reason = text(visual.errorReason, attr.textAppearanceBodySmall, fg);
            reason.setPaddingRelative(dp(10), 0, dp(6), 0);
            errorBox.addView(reason, new LinearLayout.LayoutParams(0, -2, 1));

            if (visual.canRecheck && recheck != null) {
                ImageButton retry = new AppCompatImageButton(context);
                retry.setImageResource(R.drawable.ic_refresh);
                retry.setContentDescription(context.getString(R.string.check_exit));
                retry.setImageTintList(ColorStateList.valueOf(fg));
                retry.setBackground(pillSurface(ColorUtils.setAlphaComponent(fg, 24), 20));
                retry.setClipToOutline(true);
                ripple(retry);
                retry.setOnClickListener(v -> recheck.run());
                errorBox.addView(retry, new LinearLayout.LayoutParams(dp(40), dp(40)));
            }
        }

        if (host instanceof HeroSlot) {
            mountHeroCard((HeroSlot) host, card, cardSurface, cardBg, mainRow, statusBadge, toggle, metricPill, errorBox);
        } else if (host != null) {
            host.removeAllViews();
            host.addView(card, new FrameLayout.LayoutParams(-1, -2));
        } else {
            pane.addView(card);
        }
    }

    private void mountHeroCard(
            HeroSlot slot,
            HeroCardLayout card,
            GradientDrawable cardSurface,
            int cardBg,
            LinearLayout mainRow,
            View statusBadge,
            View toggle,
            View metricPill,
            View errorBox) {
        boolean canAnimate =
                slot.hasRendered
                        && slot.isLaidOut()
                        && slot.isAttachedToWindow()
                        && ValueAnimator.areAnimatorsEnabled();
        int startHeight = canAnimate ? slot.currentHeight() : 0;
        int startBgColor = slot.currentBgColor;
        float startMainRowHeight = slot.liveMainRowHeight();
        boolean animateMetricPill = canAnimate && metricPill != null && !slot.hadMetricPill;
        boolean animateErrorBox = canAnimate && errorBox != null && !slot.hadErrorBox;

        slot.cancel();
        slot.removeAllViews();
        slot.addView(card, new FrameLayout.LayoutParams(-1, -2));
        slot.currentCard = card;
        slot.currentMainRow = mainRow;
        slot.hasRendered = true;
        slot.hadMetricPill = metricPill != null;
        slot.hadErrorBox = errorBox != null;

        int availableWidth = slot.getWidth() - slot.getPaddingLeft() - slot.getPaddingRight();
        if (canAnimate && startHeight > 0 && availableWidth > 0) {
            card.measure(
                    View.MeasureSpec.makeMeasureSpec(availableWidth, View.MeasureSpec.EXACTLY),
                    View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
            int targetHeight = card.getMeasuredHeight();
            int targetMainRowHeight = mainRow.getMeasuredHeight();
            int deltaHeight = targetHeight - startHeight;
            boolean colorChanged = startBgColor != cardBg;
            if (deltaHeight != 0 || colorChanged || animateMetricPill || animateErrorBox) {
                boolean growing = deltaHeight >= 0;
                float startCenterOffset =
                        startMainRowHeight > 0f ? (startMainRowHeight - targetMainRowHeight) / 2f : 0f;
                float pillOffset = -dp(6);
                float errorOffset = -dp(8);

                if (deltaHeight != 0) card.setAnimatedHeight(startHeight);
                if (colorChanged) cardSurface.setColor(startBgColor);
                if (startCenterOffset != 0f) {
                    statusBadge.setTranslationY(startCenterOffset);
                    toggle.setTranslationY(startCenterOffset);
                }
                if (animateMetricPill) {
                    metricPill.setAlpha(0f);
                    metricPill.setTranslationY(pillOffset);
                    metricPill.setScaleX(0.94f);
                    metricPill.setScaleY(0.94f);
                }
                if (animateErrorBox) {
                    errorBox.setAlpha(0f);
                    errorBox.setTranslationY(errorOffset);
                }

                ValueAnimator anim = ValueAnimator.ofFloat(0f, 1f);
                anim.setDuration(
                        GroupMotion.heroDurationMs(
                                growing,
                                Math.abs(deltaHeight),
                                context.getResources().getDisplayMetrics().density));
                anim.setInterpolator(growing ? EXPAND_INTERPOLATOR : COLLAPSE_INTERPOLATOR);
                anim.addUpdateListener(
                        a -> {
                            float progress = (float) a.getAnimatedValue();
                            if (deltaHeight != 0) {
                                card.setAnimatedHeight(
                                        Math.round(GroupMotion.lerp(startHeight, targetHeight, progress)));
                            }
                            if (colorChanged) {
                                int blended = ColorUtils.blendARGB(startBgColor, cardBg, progress);
                                cardSurface.setColor(blended);
                                slot.currentBgColor = blended;
                            }
                            slot.currentMainRowHeight =
                                    GroupMotion.lerp(startMainRowHeight, targetMainRowHeight, progress);
                            if (startCenterOffset != 0f) {
                                float offset = GroupMotion.lerp(startCenterOffset, 0f, progress);
                                statusBadge.setTranslationY(offset);
                                toggle.setTranslationY(offset);
                            }
                            if (animateMetricPill) {
                                metricPill.setAlpha(GroupMotion.expandAlpha(0f, progress));
                                metricPill.setTranslationY(GroupMotion.lerp(pillOffset, 0f, progress));
                                float scale = GroupMotion.lerp(0.94f, 1f, progress);
                                metricPill.setScaleX(scale);
                                metricPill.setScaleY(scale);
                            }
                            if (animateErrorBox) {
                                errorBox.setAlpha(GroupMotion.expandAlpha(0f, progress));
                                errorBox.setTranslationY(GroupMotion.lerp(errorOffset, 0f, progress));
                            }
                        });
                anim.addListener(
                        new AnimatorListenerAdapter() {
                            private boolean cancelled;

                            @Override
                            public void onAnimationCancel(Animator animation) {
                                cancelled = true;
                            }

                            @Override
                            public void onAnimationEnd(Animator animation) {
                                if (cancelled) return;
                                slot.animator = null;
                                card.setSettled();
                                cardSurface.setColor(cardBg);
                                slot.currentBgColor = cardBg;
                                slot.currentMainRowHeight = targetMainRowHeight;
                                statusBadge.setTranslationY(0f);
                                toggle.setTranslationY(0f);
                                if (metricPill != null) {
                                    metricPill.setAlpha(1f);
                                    metricPill.setTranslationY(0f);
                                    metricPill.setScaleX(1f);
                                    metricPill.setScaleY(1f);
                                }
                                if (errorBox != null) {
                                    errorBox.setAlpha(1f);
                                    errorBox.setTranslationY(0f);
                                }
                            }
                        });
                slot.animator = anim;
                anim.start();
                return;
            }
        }
        slot.currentBgColor = cardBg;
        slot.currentMainRowHeight = mainRow.getMeasuredHeight();
    }

    /** Two-column Material 3 Expressive quick-action tiles below the connection card. */
    TileHandle quickTiles(
            int leftIcon,
            String leftLabel,
            String leftValue,
            Runnable leftClick,
            int rightIcon,
            String rightLabel,
            String rightValue,
            boolean rightBusy,
            Runnable rightClick) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(-1, -2);
        rowLp.topMargin = dp(12);
        pane.addView(row, rowLp);

        LinearLayout left = quickTile(leftIcon, leftLabel, leftValue, false, leftClick, null);
        LinearLayout.LayoutParams leftLp = new LinearLayout.LayoutParams(0, -1, 1);
        leftLp.setMarginEnd(dp(6));
        row.addView(left, leftLp);

        TileHandle[] handle = new TileHandle[1];
        LinearLayout right = quickTile(rightIcon, rightLabel, rightValue, rightBusy, rightClick, handle);
        LinearLayout.LayoutParams rightLp = new LinearLayout.LayoutParams(0, -1, 1);
        rightLp.setMarginStart(dp(6));
        row.addView(right, rightLp);
        return handle[0];
    }

    private LinearLayout quickTile(
            int iconRes,
            String label,
            String value,
            boolean busy,
            Runnable click,
            TileHandle[] outHandle) {
        LinearLayout tile = new LinearLayout(context);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setPadding(dp(16), dp(14), dp(14), dp(14));
        tile.setBackground(pillSurface(color(attr.colorSurfaceContainer), 22));
        tile.setClipToOutline(true);
        ripple(tile);
        tile.setFocusable(true);
        tile.setOnClickListener(v -> click.run());

        LinearLayout top = new LinearLayout(context);
        top.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout badge = new FrameLayout(context);
        badge.setBackground(pillSurface(color(attr.colorSecondaryContainer), 19));
        badge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);

        ImageView glyph = icon(iconRes, color(attr.colorOnSecondaryContainer));
        FrameLayout.LayoutParams glyphLp = new FrameLayout.LayoutParams(dp(20), dp(20));
        glyphLp.gravity = Gravity.CENTER;
        glyph.setVisibility(busy ? View.GONE : View.VISIBLE);
        badge.addView(glyph, glyphLp);

        CircularProgressIndicator spinner = new CircularProgressIndicator(context);
        spinner.setIndeterminate(true);
        spinner.setIndicatorSize(dp(22));
        spinner.setTrackThickness(dp(2.5f));
        spinner.setIndicatorInset(0);
        spinner.setIndicatorColor(color(androidx.appcompat.R.attr.colorPrimary));
        FrameLayout.LayoutParams spLp = new FrameLayout.LayoutParams(dp(22), dp(22));
        spLp.gravity = Gravity.CENTER;
        spinner.setVisibility(busy ? View.VISIBLE : View.GONE);
        badge.addView(spinner, spLp);

        top.addView(badge, new LinearLayout.LayoutParams(dp(38), dp(38)));
        top.addView(new View(context), new LinearLayout.LayoutParams(0, 1, 1));
        top.addView(
                icon(R.drawable.ic_chevron, ColorUtils.setAlphaComponent(color(attr.colorOnSurfaceVariant), 140)),
                new LinearLayout.LayoutParams(dp(18), dp(18)));
        tile.addView(top);

        TextView caption = text(label, attr.textAppearanceLabelMedium, color(attr.colorOnSurfaceVariant));
        caption.setPadding(0, dp(14), 0, dp(2));
        caption.setMaxLines(1);
        caption.setEllipsize(TextUtils.TruncateAt.END);
        tile.addView(caption);

        TextView primaryValue = text(value, attr.textAppearanceTitleMedium, color(attr.colorOnSurface));
        primaryValue.setTypeface(primaryValue.getTypeface(), Typeface.BOLD);
        primaryValue.setMaxLines(1);
        primaryValue.setEllipsize(TextUtils.TruncateAt.END);
        tile.addView(primaryValue);

        if (outHandle != null) outHandle[0] = new TileHandle(primaryValue, glyph, spinner);
        return tile;
    }

    FrameLayout loadingAction(String label, Runnable click) {
        FrameLayout box = new FrameLayout(context);
        box.setContentDescription(label);
        box.setBackground(pillSurface(color(attr.colorSecondaryContainer), 20));
        box.setClipToOutline(true);
        CircularProgressIndicator spinner = new CircularProgressIndicator(context);
        spinner.setIndeterminate(true);
        spinner.setIndicatorSize(dp(20));
        spinner.setTrackThickness(dp(2.5f));
        spinner.setIndicatorInset(0);
        spinner.setIndicatorColor(color(androidx.appcompat.R.attr.colorPrimary));
        FrameLayout.LayoutParams spLp = new FrameLayout.LayoutParams(dp(20), dp(20));
        spLp.gravity = Gravity.CENTER;
        box.addView(spinner, spLp);
        if (click != null) {
            ripple(box);
            box.setFocusable(true);
            box.setOnClickListener(v -> click.run());
        }
        return box;
    }

    ImageButton toggleAction(int image, String label, boolean active, Runnable click) {
        ImageButton button = new AppCompatImageButton(context);
        button.setImageResource(image);
        button.setContentDescription(label);
        button.setStateDescription(context.getString(active ? R.string.state_on : R.string.state_off));
        int tint =
                active
                        ? color(attr.colorOnSecondaryContainer)
                        : color(attr.colorOnSurfaceVariant);
        button.setImageTintList(ColorStateList.valueOf(tint));
        if (active) {
            button.setBackground(pillSurface(color(attr.colorSecondaryContainer), 20));
            button.setClipToOutline(true);
            ripple(button);
        } else {
            button.setBackgroundColor(Color.TRANSPARENT);
            rippleBorderless(button);
        }
        button.setOnClickListener(v -> click.run());
        return button;
    }

    ImageButton action(int image, String label, Runnable click) {
        return action(image, label, false, click);
    }

    ImageButton action(int image, String label, boolean emphasized, Runnable click) {
        ImageButton button = new AppCompatImageButton(context);
        button.setImageResource(image);
        button.setContentDescription(label);
        int tint =
                emphasized
                        ? color(attr.colorOnSecondaryContainer)
                        : color(attr.colorOnSurfaceVariant);
        button.setImageTintList(ColorStateList.valueOf(tint));
        button.setBackgroundColor(Color.TRANSPARENT);
        rippleBorderless(button);
        button.setOnClickListener(v -> click.run());
        return button;
    }

    TextView lastValueChip() {
        return lastChip;
    }

    void updateValueChip(TextView chip, String value, boolean selected) {
        if (chip == null) return;
        if (value == null || value.isEmpty()) {
            chip.setVisibility(View.GONE);
            return;
        }
        LatencyBand band = LatencyBand.of(value);
        int chipBg;
        int chipFg;
        if (band != null) {
            int[] pair = band.colors(context, primary);
            chipBg = pair[0];
            chipFg = pair[1];
            chip.setTypeface(chip.getTypeface(), Typeface.BOLD);
        } else {
            chipBg =
                    selected
                            ? ColorUtils.setAlphaComponent(color(attr.colorOnSecondaryContainer), 24)
                            : color(attr.colorSurfaceContainerHighest);
            chipFg =
                    selected
                            ? color(attr.colorOnSecondaryContainer)
                            : color(attr.colorOnSurfaceVariant);
            chip.setTypeface(Typeface.DEFAULT);
        }
        chip.setText(LatencyBand.display(context, value));
        chip.setTextColor(chipFg);
        chip.setBackground(pillSurface(chipBg, 999));
        chip.setVisibility(View.VISIBLE);
    }

    LinearLayout row(int image, String title, String subtitle, String value, View control, Runnable click) {
        return row(image, title, subtitle, value, control, false, false, false, false, click);
    }

    LinearLayout selectableRow(
            int image,
            String title,
            String subtitle,
            String value,
            View control,
            boolean selected,
            Runnable click) {
        return row(image, title, subtitle, value, control, selected, false, false, true, click);
    }

    private LinearLayout row(
            int image,
            String title,
            String subtitle,
            String value,
            View control,
            boolean selected,
            boolean destructive,
            boolean showChevron,
            boolean reserveChip,
            Runnable click) {
        LinearLayout row = new LinearLayout(context);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(subtitle == null ? 60 : 72));
        row.setPaddingRelative(dp(14), dp(10), dp(14), dp(10));
        row.setClipToOutline(true);
        row.setTag(selected ? Boolean.TRUE : Boolean.FALSE);

        int badgeBg =
                destructive
                        ? color(attr.colorErrorContainer)
                        : selected
                                ? color(androidx.appcompat.R.attr.colorPrimary)
                                : color(attr.colorSurfaceContainerHighest);
        int badgeFg =
                destructive
                        ? color(attr.colorOnErrorContainer)
                        : selected
                                ? color(attr.colorOnPrimary)
                                : color(attr.colorOnSurfaceVariant);
        row.addView(iconBadge(image, badgeBg, badgeFg, 40, 20), new LinearLayout.LayoutParams(dp(40), dp(40)));

        LinearLayout labels = new LinearLayout(context);
        labels.setOrientation(LinearLayout.VERTICAL);
        labels.setPaddingRelative(dp(14), 0, dp(8), 0);

        int titleColor =
                destructive
                        ? color(androidx.appcompat.R.attr.colorError)
                        : selected
                                ? color(attr.colorOnSecondaryContainer)
                                : color(attr.colorOnSurface);
        TextView titleView = text(title, attr.textAppearanceTitleMedium, titleColor);
        if (selected) titleView.setTypeface(titleView.getTypeface(), Typeface.BOLD);
        titleView.setMaxLines(subtitle == null ? 2 : 1);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        labels.addView(titleView);

        if (subtitle != null && !subtitle.isEmpty()) {
            int subColor =
                    selected
                            ? ColorUtils.setAlphaComponent(color(attr.colorOnSecondaryContainer), 196)
                            : color(attr.colorOnSurfaceVariant);
            TextView subView = text(subtitle, attr.textAppearanceBodySmall, subColor);
            subView.setPadding(0, dp(2), 0, 0);
            subView.setMaxLines(1);
            subView.setEllipsize(TextUtils.TruncateAt.END);
            labels.addView(subView);
        }
        row.addView(labels, new LinearLayout.LayoutParams(0, -2, 1));

        lastChip = null;
        if (reserveChip || (value != null && !value.isEmpty())) {
            TextView end = text("", attr.textAppearanceLabelMedium, color(attr.colorOnSurfaceVariant));
            end.setPaddingRelative(dp(10), dp(4), dp(10), dp(4));
            end.setMaxWidth(dp(120));
            end.setSingleLine(true);
            end.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams endLp = new LinearLayout.LayoutParams(-2, -2);
            endLp.setMarginEnd(control != null || showChevron ? dp(6) : 0);
            updateValueChip(end, value, selected);
            row.addView(end, endLp);
            lastChip = end;
        }

        if (control != null) {
            if (control instanceof MaterialSwitch) {
                MaterialSwitch sw = (MaterialSwitch) control;
                if (sw.isChecked()) sw.setThumbIconResource(R.drawable.ic_check);
            }
            int size = control instanceof ImageButton ? dp(44) : -2;
            row.addView(control, new LinearLayout.LayoutParams(size, size));
        } else if (showChevron) {
            row.addView(
                    icon(
                            R.drawable.ic_chevron,
                            ColorUtils.setAlphaComponent(
                                    destructive
                                            ? color(androidx.appcompat.R.attr.colorError)
                                            : color(attr.colorOnSurfaceVariant),
                                    140)),
                    new LinearLayout.LayoutParams(dp(18), dp(18)));
        }

        if (click != null) {
            ripple(row);
            row.setFocusable(true);
            row.setOnClickListener(v -> click.run());
        }

        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(-1, -2);
        if (group.getChildCount() > 0) rowLp.topMargin = dp(2);
        group.addView(row, rowLp);
        applyGroupShapes();
        return row;
    }

    private void applyGroupShapes() {
        int count = group.getChildCount();
        int normalBg = color(attr.colorSurfaceContainer);
        int selectedBg = color(attr.colorSecondaryContainer);
        for (int i = 0; i < count; i++) {
            View child = group.getChildAt(i);
            boolean selected = Boolean.TRUE.equals(child.getTag());
            float top = (i == 0 || selected) ? 20f : 4f;
            float bottom = (i == count - 1 || selected) ? 20f : 4f;
            child.setBackground(shapedSurface(selected ? selectedBg : normalBg, top, bottom));
        }
    }

    void link(int icon, String title, String value, Runnable click) {
        row(icon, title, null, value, null, false, false, click != null, false, click);
    }

    void linkWithSubtitle(int icon, String title, String subtitle, Runnable click) {
        row(icon, title, subtitle, null, null, false, false, click != null, false, click);
    }

    void destructiveLink(int icon, String title, Runnable click) {
        row(icon, title, null, null, null, false, true, false, false, click);
    }
}
