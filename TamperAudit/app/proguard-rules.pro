# Keep RootBeer JNI and reflection classes intact
-keep class com.scottyab.rootbeer.** { *; }
-dontwarn com.scottyab.rootbeer.**

# Keep NativeTamperDetector JNI methods and signatures
-keep class com.tamperaudit.detectors.NativeTamperDetector {
    native <methods>;
}
-keep class com.tamperaudit.detectors.NativeTamperDetector$** { *; }

# Keep Android Service invoked from manifest
-keep class com.tamperaudit.detectors.IsolatedAuditService { *; }

# Keep model classes intact
-keep class com.tamperaudit.model.** { *; }
