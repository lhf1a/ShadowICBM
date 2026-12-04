package dev.shadowicbm;

import android.app.Application;
import android.graphics.Bitmap;
import android.os.Handler;
import android.os.Looper;

import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.MutableLiveData;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class AddNodeModel extends AndroidViewModel {
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    final MutableLiveData<Result> state = new MutableLiveData<>();
    private volatile boolean closed;

    static final class Result {
        final boolean busy, success;
        final String message;

        Result(boolean busy, boolean success, String message) {
            this.busy = busy;
            this.success = success;
            this.message = message;
        }
    }

    public AddNodeModel(Application app) {
        super(app);
    }

    private String str(int res, Object... args) {
        return args.length == 0
                ? getApplication().getString(res)
                : getApplication().getString(res, args);
    }

    void save(boolean subscription, String input, String name) {
        Result last = state.getValue();
        if (last != null && last.busy) return;
        state.setValue(new Result(true, false, ""));
        io.execute(
                () -> {
                    try (NodeStore store = new NodeStore(getApplication())) {
                        String message;
                        if (subscription) {
                            SubscriptionFeed feed = SubscriptionFeed.fetch(input);
                            if (closed) return;
                            int count =
                                    store.saveSubscription(input, name, feed, TunnelService.busy());
                            message =
                                    feed.skipped == 0
                                            ? str(R.string.subscription_saved, count)
                                            : str(
                                                    R.string.subscription_saved_skipped,
                                                    count,
                                                    feed.skipped);
                        } else {
                            if (closed) return;
                            message =
                                    store.importLinks(input) == 0
                                            ? str(R.string.node_already_exists)
                                            : str(R.string.node_saved);
                        }
                        state.postValue(new Result(false, true, message));
                    } catch (IllegalArgumentException e) {
                        state.postValue(new Result(false, false, e.getMessage()));
                    } catch (SubscriptionFeed.FetchException e) {
                        state.postValue(new Result(false, false, e.getMessage()));
                    } catch (IOException e) {
                        // Network exceptions can contain a full subscription URL with credentials.
                        state.postValue(
                                new Result(false, false, str(R.string.subscription_download_failed)));
                    } catch (RuntimeException e) {
                        state.postValue(new Result(false, false, str(R.string.node_save_failed)));
                    }
                });
    }

    void update(String oldKey, String link) {
        Result last = state.getValue();
        if (last != null && last.busy) return;
        if (TunnelService.busy()) {
            state.setValue(
                    new Result(false, false, str(R.string.disconnect_vpn_before_edit_node)));
            return;
        }
        state.setValue(new Result(true, false, ""));
        io.execute(
                () -> {
                    try (NodeStore store = new NodeStore(getApplication())) {
                        if (closed) return;
                        store.updateNode(oldKey, link);
                        state.postValue(new Result(false, true, str(R.string.node_updated)));
                    } catch (IllegalArgumentException e) {
                        state.postValue(new Result(false, false, e.getMessage()));
                    } catch (RuntimeException e) {
                        state.postValue(new Result(false, false, str(R.string.node_save_failed)));
                    }
                });
    }

    void delete(String key) {
        Result last = state.getValue();
        if (last != null && last.busy) return;
        if (TunnelService.busy() && key != null && key.equals(TunnelService.activeNodeKey)) {
            state.setValue(
                    new Result(false, false, str(R.string.disconnect_vpn_before_delete_node)));
            return;
        }
        state.setValue(new Result(true, false, ""));
        io.execute(
                () -> {
                    try (NodeStore store = new NodeStore(getApplication())) {
                        if (closed) return;
                        ProxyNode selected = store.selected();
                        if (TunnelService.isNodeInUse(key, selected == null ? null : selected.key)) {
                            state.postValue(
                                    new Result(
                                            false,
                                            false,
                                            str(R.string.disconnect_vpn_before_delete_node)));
                            return;
                        }
                        store.removeNodes(key);
                        state.postValue(new Result(false, true, str(R.string.node_deleted)));
                    } catch (RuntimeException e) {
                        state.postValue(new Result(false, false, str(R.string.node_delete_failed)));
                    }
                });
    }

    void saveQrToGallery(Bitmap bitmap, String label, Consumer<Boolean> callback) {
        if (closed) return;
        io.execute(
                () -> {
                    boolean saved;
                    try {
                        NodeShareQr.saveToGallery(getApplication(), bitmap, label);
                        saved = true;
                    } catch (IOException | RuntimeException e) {
                        saved = false;
                    }
                    boolean ok = saved;
                    main.post(() -> callback.accept(ok));
                });
    }

    @Override
    protected void onCleared() {
        closed = true;
        io.shutdownNow();
    }
}
