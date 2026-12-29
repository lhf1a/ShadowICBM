package dev.shadowicbm;

import static org.junit.Assert.*;

import org.junit.Test;

public final class ConnectionVisualTest {
    @Test
    public void mapsNonErrorPhasesToIconsWithoutVerboseErrorText() {
        ConnectionVisual idle = ConnectionVisual.of(TunnelService.Phase.IDLE, false, false, "");
        assertEquals(ConnectionVisual.Tone.IDLE, idle.tone);
        assertEquals(R.drawable.ic_shield_off, idle.icon);
        assertFalse(idle.spinning);
        assertFalse(idle.canRecheck);
        assertNull(idle.latency);
        assertNull(idle.errorReason);

        ConnectionVisual consent =
                ConnectionVisual.of(TunnelService.Phase.IDLE, true, false, "ignore");
        assertEquals(ConnectionVisual.Tone.PROGRESS, consent.tone);
        assertEquals(R.drawable.ic_vpn_key, consent.icon);
        assertTrue(consent.spinning);
        assertNull(consent.errorReason);

        ConnectionVisual starting =
                ConnectionVisual.of(
                        TunnelService.Phase.STARTING, false, false, "正在启动 shoes 和系统 VPN");
        assertEquals(ConnectionVisual.Tone.PROGRESS, starting.tone);
        assertEquals(R.drawable.ic_shield, starting.icon);
        assertTrue(starting.spinning);
        assertNull(starting.errorReason);

        ConnectionVisual checking =
                ConnectionVisual.of(
                        TunnelService.Phase.CHECKING, false, false, "正在验证 www.gstatic.com");
        assertEquals(ConnectionVisual.Tone.PROGRESS, checking.tone);
        assertEquals(R.drawable.ic_pulse, checking.icon);
        assertTrue(checking.spinning);
        assertNull(checking.errorReason);

        ConnectionVisual stopping =
                ConnectionVisual.of(TunnelService.Phase.STOPPING, false, false, "正在释放 VPN");
        assertEquals(ConnectionVisual.Tone.PROGRESS, stopping.tone);
        assertEquals(R.drawable.ic_power, stopping.icon);
        assertTrue(stopping.spinning);
        assertNull(stopping.errorReason);
    }

    @Test
    public void connectedStateExtractsCompactLatencyAndEnablesRecheck() {
        ConnectionVisual connected =
                ConnectionVisual.of(TunnelService.Phase.CONNECTED, false, false, "出口探测 128 ms");
        assertEquals(ConnectionVisual.Tone.CONNECTED, connected.tone);
        assertEquals(R.drawable.ic_shield_check, connected.icon);
        assertFalse(connected.spinning);
        assertTrue(connected.canRecheck);
        assertEquals("128 ms", connected.latency);
        assertNull(connected.errorReason);
    }

    @Test
    public void errorPhasesSurfaceIconAndDiagnosticReason() {
        ConnectionVisual unverified =
                ConnectionVisual.of(
                        TunnelService.Phase.UNVERIFIED, false, false, "无法连接节点端口，请检查端口");
        assertEquals(ConnectionVisual.Tone.ERROR, unverified.tone);
        assertEquals(R.drawable.ic_shield_warn, unverified.icon);
        assertTrue(unverified.canRecheck);
        assertEquals("无法连接节点端口，请检查端口", unverified.errorReason);

        ConnectionVisual failed =
                ConnectionVisual.of(
                        TunnelService.Phase.FAILED, false, false, "系统 VPN 授权已取消");
        assertEquals(ConnectionVisual.Tone.ERROR, failed.tone);
        assertEquals(R.drawable.ic_shield_error, failed.icon);
        assertFalse(failed.canRecheck);
        assertEquals("系统 VPN 授权已取消", failed.errorReason);
    }

    @Test
    public void vibratesOnConnectExceptWhenRefreshingAlreadyConnectedTunnel() {
        assertTrue(TunnelService.shouldVibrateOnConnect(null));
        assertTrue(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.IDLE));
        assertTrue(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.STARTING));
        assertTrue(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.CHECKING));
        assertTrue(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.UNVERIFIED));
        assertTrue(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.FAILED));
        assertFalse(TunnelService.shouldVibrateOnConnect(TunnelService.Phase.CONNECTED));
    }

    @Test
    public void hasActiveConnectionTracksRunningAndSwitchingPhases() {
        TunnelService.Phase prevPhase = TunnelService.phase;
        boolean prevSwitching = TunnelService.switchingNode;
        try {
            TunnelService.switchingNode = false;
            TunnelService.phase = TunnelService.Phase.IDLE;
            assertFalse(TunnelService.hasActiveConnection());
            TunnelService.phase = TunnelService.Phase.FAILED;
            assertFalse(TunnelService.hasActiveConnection());
            TunnelService.phase = TunnelService.Phase.STOPPING;
            assertFalse(TunnelService.hasActiveConnection());

            TunnelService.phase = TunnelService.Phase.STARTING;
            assertTrue(TunnelService.hasActiveConnection());
            TunnelService.phase = TunnelService.Phase.CHECKING;
            assertTrue(TunnelService.hasActiveConnection());
            TunnelService.phase = TunnelService.Phase.CONNECTED;
            assertTrue(TunnelService.hasActiveConnection());
            TunnelService.phase = TunnelService.Phase.UNVERIFIED;
            assertTrue(TunnelService.hasActiveConnection());

            TunnelService.phase = TunnelService.Phase.STOPPING;
            TunnelService.switchingNode = true;
            assertTrue(TunnelService.hasActiveConnection());
        } finally {
            TunnelService.phase = prevPhase;
            TunnelService.switchingNode = prevSwitching;
        }
    }
}
