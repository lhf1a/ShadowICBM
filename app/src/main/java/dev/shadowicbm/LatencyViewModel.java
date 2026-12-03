package dev.shadowicbm;

import android.app.Application;
import android.os.Handler;
import android.os.Looper;

import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.MutableLiveData;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Measures node latency asynchronously across a bounded background pool so the UI stays responsive
 * even with large subscriptions, surviving configuration changes.
 */
public final class LatencyViewModel extends AndroidViewModel {
    static final class Event {
        final String key;
        final String reading;
        final String progress;
        final boolean reset;

        Event(String key, String reading, String progress, boolean reset) {
            this.key = key;
            this.reading = reading;
            this.progress = progress;
            this.reset = reset;
        }
    }

    private static final int TCP_CONCURRENCY = 12;
    private static final int HTTPS_CONCURRENCY = 4;

    private final ExecutorService pool = Executors.newFixedThreadPool(TCP_CONCURRENCY);
    private final Handler main = new Handler(Looper.getMainLooper());
    final MutableLiveData<String> progress = new MutableLiveData<>();
    final MutableLiveData<Event> updates = new MutableLiveData<>();
    private final Map<String, String> results = new ConcurrentHashMap<>();
    private final List<Future<?>> activeTasks = new ArrayList<>();
    private int generation;

    public LatencyViewModel(Application application) {
        super(application);
    }

    String result(String key) {
        return results.get(key);
    }

    void forget(String key) {
        results.remove(key);
    }

    void measure(List<ProxyNode> nodes, boolean https) {
        if (progress.getValue() != null || nodes.isEmpty()) return;
        results.clear();
        int total = nodes.size();
        String initial = "0 / " + total;
        progress.setValue(initial);
        updates.setValue(new Event(null, null, initial, true));

        int current = ++generation;
        AtomicInteger completed = new AtomicInteger(0);
        int parallelism = https ? HTTPS_CONCURRENCY : TCP_CONCURRENCY;
        java.util.concurrent.Semaphore permits = new java.util.concurrent.Semaphore(parallelism);

        synchronized (activeTasks) {
            activeTasks.clear();
            for (ProxyNode node : nodes) {
                Future<?> task =
                        pool.submit(
                                () -> {
                                    boolean acquired = false;
                                    try {
                                        permits.acquire();
                                        acquired = true;
                                        if (Thread.currentThread().isInterrupted()) return;
                                        String reading = measureSingle(node, https);
                                        if (Thread.currentThread().isInterrupted()) return;
                                        int done = completed.incrementAndGet();
                                        String nextProgress =
                                                done >= total ? null : done + " / " + total;
                                        main.post(
                                                () -> {
                                                    if (current != generation) return;
                                                    results.put(node.key, reading);
                                                    progress.setValue(nextProgress);
                                                    updates.setValue(
                                                            new Event(
                                                                    node.key,
                                                                    reading,
                                                                    nextProgress,
                                                                    false));
                                                });
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    } finally {
                                        if (acquired) permits.release();
                                    }
                                });
                activeTasks.add(task);
            }
        }
    }

    private String measureSingle(ProxyNode node, boolean https) {
        try {
            long ms = TunnelService.measureNode(getApplication(), node, https);
            return ms >= 0 ? ms + " ms" : LatencyBand.UNREACHABLE;
        } catch (Exception | LinkageError e) {
            return LatencyBand.UNREACHABLE;
        }
    }

    void clear() {
        generation++;
        cancelTasks();
        results.clear();
        progress.setValue(null);
        updates.setValue(new Event(null, null, null, true));
    }

    private void cancelTasks() {
        synchronized (activeTasks) {
            for (Future<?> task : activeTasks) task.cancel(true);
            activeTasks.clear();
        }
    }

    @Override
    protected void onCleared() {
        generation++;
        cancelTasks();
        pool.shutdownNow();
    }
}
