package dev.shadowicbm;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Maps tunnel lifecycle phases to icon-first Material 3 visual state. */
final class ConnectionVisual {
    enum Tone { IDLE, PROGRESS, CONNECTED, ERROR }

    private static final Pattern LATENCY = Pattern.compile("(\\d+\\s*ms)");

    final Tone tone;
    final int icon;
    final boolean spinning;
    final boolean canRecheck;
    final String latency;
    final String errorReason;
    final int accessibilityStateRes;

    private ConnectionVisual(
            Tone tone,
            int icon,
            boolean spinning,
            boolean canRecheck,
            String latency,
            String errorReason,
            int accessibilityStateRes) {
        this.tone = tone;
        this.icon = icon;
        this.spinning = spinning;
        this.canRecheck = canRecheck;
        this.latency = latency;
        this.errorReason = errorReason;
        this.accessibilityStateRes = accessibilityStateRes;
    }

    static ConnectionVisual of(
            TunnelService.Phase phase,
            boolean pendingConsent,
            boolean startRequested,
            String detail) {
        String cleanDetail = detail == null ? "" : detail.trim();
        if (pendingConsent) {
            return new ConnectionVisual(
                    Tone.PROGRESS,
                    R.drawable.ic_vpn_key,
                    true,
                    false,
                    null,
                    null,
                    R.string.state_waiting_vpn_consent);
        }
        if (startRequested) {
            return new ConnectionVisual(
                    Tone.PROGRESS,
                    R.drawable.ic_shield,
                    true,
                    false,
                    null,
                    null,
                    R.string.state_starting);
        }
        if (phase == null) phase = TunnelService.Phase.IDLE;
        switch (phase) {
            case STARTING:
                return new ConnectionVisual(
                        Tone.PROGRESS,
                        R.drawable.ic_shield,
                        true,
                        false,
                        null,
                        null,
                        R.string.state_connecting_vpn);
            case CHECKING:
                return new ConnectionVisual(
                        Tone.PROGRESS,
                        R.drawable.ic_pulse,
                        true,
                        false,
                        null,
                        null,
                        R.string.state_checking_exit);
            case CONNECTED:
                return new ConnectionVisual(
                        Tone.CONNECTED,
                        R.drawable.ic_shield_check,
                        false,
                        true,
                        extractLatency(cleanDetail),
                        null,
                        R.string.state_connected);
            case UNVERIFIED:
                return new ConnectionVisual(
                        Tone.ERROR,
                        R.drawable.ic_shield_warn,
                        false,
                        true,
                        null,
                        cleanDetail.isEmpty() ? null : cleanDetail,
                        R.string.state_exit_check_failed);
            case STOPPING:
                return new ConnectionVisual(
                        Tone.PROGRESS,
                        R.drawable.ic_power,
                        true,
                        false,
                        null,
                        null,
                        R.string.state_disconnecting);
            case FAILED:
                return new ConnectionVisual(
                        Tone.ERROR,
                        R.drawable.ic_shield_error,
                        false,
                        false,
                        null,
                        cleanDetail.isEmpty() ? null : cleanDetail,
                        R.string.state_connection_failed);
            default:
                return new ConnectionVisual(
                        Tone.IDLE,
                        R.drawable.ic_shield_off,
                        false,
                        false,
                        null,
                        null,
                        R.string.state_disconnected);
        }
    }

    static String extractLatency(String detail) {
        if (detail == null || detail.isEmpty()) return null;
        Matcher matcher = LATENCY.matcher(detail);
        return matcher.find() ? matcher.group(1) : null;
    }
}
