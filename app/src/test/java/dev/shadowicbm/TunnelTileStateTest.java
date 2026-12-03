package dev.shadowicbm;

import static org.junit.Assert.*;

import android.service.quicksettings.Tile;

import org.junit.Test;

public final class TunnelTileStateTest {
    @Test
    public void mapsTunnelPhasesToQuickSettingsTileStateAndSubtitle() {
        TunnelTileService.State idleEmpty =
                TunnelTileService.resolveState(TunnelService.Phase.IDLE, "", null);
        assertEquals(Tile.STATE_INACTIVE, idleEmpty.tileState);
        assertNull(idleEmpty.subtitle);
        assertEquals(R.string.tile_no_node, idleEmpty.subtitleRes);

        TunnelTileService.State idleNode =
                TunnelTileService.resolveState(TunnelService.Phase.IDLE, "", "Tokyo 01");
        assertEquals(Tile.STATE_INACTIVE, idleNode.tileState);
        assertEquals("Tokyo 01", idleNode.subtitle);
        assertEquals(0, idleNode.subtitleRes);

        TunnelTileService.State starting =
                TunnelTileService.resolveState(TunnelService.Phase.STARTING, "Tokyo 01", "Tokyo 01");
        assertEquals(Tile.STATE_ACTIVE, starting.tileState);
        assertNull(starting.subtitle);
        assertEquals(R.string.tile_connecting, starting.subtitleRes);

        TunnelTileService.State connected =
                TunnelTileService.resolveState(TunnelService.Phase.CONNECTED, "Tokyo 01", "Tokyo 01");
        assertEquals(Tile.STATE_ACTIVE, connected.tileState);
        assertEquals("Tokyo 01", connected.subtitle);
        assertEquals(0, connected.subtitleRes);

        TunnelTileService.State unverified =
                TunnelTileService.resolveState(TunnelService.Phase.UNVERIFIED, "Tokyo 01", "Tokyo 01");
        assertEquals(Tile.STATE_ACTIVE, unverified.tileState);
        assertNull(unverified.subtitle);
        assertEquals(R.string.tile_exit_issue, unverified.subtitleRes);

        TunnelTileService.State stopping =
                TunnelTileService.resolveState(TunnelService.Phase.STOPPING, "Tokyo 01", "Tokyo 01");
        assertEquals(Tile.STATE_INACTIVE, stopping.tileState);
        assertNull(stopping.subtitle);
        assertEquals(R.string.tile_disconnecting, stopping.subtitleRes);

        TunnelTileService.State failed =
                TunnelTileService.resolveState(TunnelService.Phase.FAILED, "", "Tokyo 01");
        assertEquals(Tile.STATE_INACTIVE, failed.tileState);
        assertNull(failed.subtitle);
        assertEquals(R.string.tile_failed, failed.subtitleRes);
    }
}
