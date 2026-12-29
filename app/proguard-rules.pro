# Keep JNI entrypoints and callback invoked from libshoes.so
-keep class com.shoesproxy.ShoesNative {
    public static native <methods>;
}
-keep interface com.shoesproxy.ShoesNative$ProtectCallback {
    public boolean protect(int);
}
-keep class * implements com.shoesproxy.ShoesNative$ProtectCallback {
    public boolean protect(int);
}

# Keep SnakeYAML safe construction classes used by Clash YAML subscription parsing
-keep class org.yaml.snakeyaml.** { *; }
-dontwarn org.yaml.snakeyaml.**

# Keep zxing-cpp JNI classes and fields accessed from libzxingcpp_android.so
-keep class zxingcpp.** { *; }

# Keep ZXing core classes used for QR encoding and fallback decoding
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**

# Strip debug/info/warn Android logs in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
}
