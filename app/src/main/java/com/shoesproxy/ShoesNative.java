package com.shoesproxy;

public final class ShoesNative {
    static {
        System.loadLibrary("shoes");
    }

    public interface ProtectCallback {
        boolean protect(int fd);
    }

    public static native int init(String logLevel);

    public static native String getVersion();

    public static native int setLogFile(String logPath);

    public static native long start(String configYaml, Object protectCallback);

    public static native void stop(long handle);

    public static native boolean isRunning();

    public static native String checkConfig(String configYaml);

    public static native String startServer(String configYaml);

    public static native void stopServer(long handle);
}
