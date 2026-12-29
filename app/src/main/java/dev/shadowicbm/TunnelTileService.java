package dev.shadowicbm;

import android.app.Activity;
import android.app.PendingIntent;
import android.app.StatusBarManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.widget.Toast;

/** Quick Settings tile for one-tap VPN connection toggle. */
public final class TunnelTileService extends TileService {
    static final String EXTRA_AUTO_CONNECT = "dev.shadowicbm.AUTO_CONNECT";

    static final class State {
        final int tileState;
        final String subtitle;
        final int subtitleRes;

        State(int tileState, String subtitle, int subtitleRes) {
            this.tileState = tileState;
            this.subtitle = subtitle;
            this.subtitleRes = subtitleRes;
        }

        String resolveSubtitle(Context context) {
            return subtitle != null ? subtitle : context.getString(subtitleRes);
        }
    }

    private final Runnable onUpdate = this::refresh;

    static State resolveState(
            TunnelService.Phase phase, String activeNodeName, String selectedNodeName) {
        if (phase == null) phase = TunnelService.Phase.IDLE;
        String selected =
                selectedNodeName != null && !selectedNodeName.isEmpty() ? selectedNodeName : null;
        String active =
                activeNodeName != null && !activeNodeName.isEmpty() ? activeNodeName : selected;
        switch (phase) {
            case CONNECTED:
                return new State(Tile.STATE_ACTIVE, active, active == null ? R.string.tile_no_node : 0);
            case STARTING:
            case CHECKING:
                return new State(Tile.STATE_ACTIVE, null, R.string.tile_connecting);
            case UNVERIFIED:
                return new State(Tile.STATE_ACTIVE, null, R.string.tile_exit_issue);
            case STOPPING:
                return new State(Tile.STATE_INACTIVE, null, R.string.tile_disconnecting);
            case FAILED:
                return new State(Tile.STATE_INACTIVE, null, R.string.tile_failed);
            default:
                return new State(
                        Tile.STATE_INACTIVE,
                        selected,
                        selected == null ? R.string.tile_no_node : 0);
        }
    }

    static void sync(Context context) {
        if (context == null) return;
        try {
            Context app = context.getApplicationContext();
            requestListeningState(app, new ComponentName(app, TunnelTileService.class));
        } catch (RuntimeException ignored) {
        }
    }

    static void requestAdd(Activity activity) {
        if (Build.VERSION.SDK_INT >= 33) {
            StatusBarManager manager = activity.getSystemService(StatusBarManager.class);
            if (manager != null) {
                manager.requestAddTileService(
                        new ComponentName(activity, TunnelTileService.class),
                        activity.getString(R.string.app_name),
                        Icon.createWithResource(activity, R.drawable.ic_icbm),
                        activity.getMainExecutor(),
                        result -> {
                            if (result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED) {
                                Toast.makeText(activity, R.string.tile_added, Toast.LENGTH_SHORT)
                                        .show();
                            } else if (result
                                    == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) {
                                Toast.makeText(
                                                activity,
                                                R.string.tile_already_added,
                                                Toast.LENGTH_SHORT)
                                        .show();
                            }
                        });
                return;
            }
        }
        Toast.makeText(
                        activity,
                        activity.getString(
                                R.string.tile_add_manual, activity.getString(R.string.app_name)),
                        Toast.LENGTH_LONG)
                .show();
    }

    @Override
    public void onTileAdded() {
        super.onTileAdded();
        refresh();
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        TunnelService.listeners.add(onUpdate);
        refresh();
    }

    @Override
    public void onStopListening() {
        TunnelService.listeners.remove(onUpdate);
        super.onStopListening();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (TunnelService.phase == TunnelService.Phase.STOPPING) return;
        if (TunnelService.busy()) {
            startService(new Intent(this, TunnelService.class).setAction(TunnelService.STOP));
            refresh();
            return;
        }
        TunnelTarget.ResolvedTarget selected;
        try (NodeStore store = new NodeStore(this)) {
            selected = store.selectedTarget();
        }
        if (selected == null) {
            collapseAndOpen(false);
            return;
        }
        try {
            if (VpnService.prepare(this) != null) {
                collapseAndOpen(true);
                return;
            }
            startForegroundService(
                    new Intent(this, TunnelService.class)
                            .setAction(TunnelService.CONNECT)
                            .putExtra("node", selected.key)
                            .putExtra("nodeName", selected.title));
            refresh();
        } catch (RuntimeException e) {
            collapseAndOpen(true);
        }
    }

    private void collapseAndOpen(boolean autoConnect) {
        Intent intent =
                new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        if (autoConnect) intent.putExtra(EXTRA_AUTO_CONNECT, true);
        if (Build.VERSION.SDK_INT >= 34) {
            PendingIntent pending =
                    PendingIntent.getActivity(
                            this,
                            2,
                            intent,
                            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            startActivityAndCollapse(pending);
        } else {
            startActivityAndCollapse(intent);
        }
    }

    private void refresh() {
        Tile tile = getQsTile();
        if (tile == null) return;
        TunnelTarget.ResolvedTarget selected;
        try (NodeStore store = new NodeStore(this)) {
            selected = store.selectedTarget();
        }
        String selectedLabel = selected == null ? null : selected.title;
        String activeLabel =
                TunnelService.activeSubNodeName.isEmpty()
                        ? TunnelService.nodeName
                        : TunnelService.nodeName + " · " + TunnelService.activeSubNodeName;
        State state = resolveState(TunnelService.phase, activeLabel, selectedLabel);
        tile.setLabel(getString(R.string.app_name));
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_icbm));
        tile.setState(state.tileState);
        tile.setSubtitle(state.resolveSubtitle(this));
        tile.updateTile();
    }
}
