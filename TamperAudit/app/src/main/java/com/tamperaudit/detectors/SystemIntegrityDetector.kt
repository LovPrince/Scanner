package com.tamperaudit.detectors

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File

object SystemIntegrityDetector {

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. Multi-method fingerprint comparison (VD Infos style spoof detection)
        val buildFingerprint = Build.FINGERPRINT
        val propFingerprint = DetectorUtils.readProp("ro.build.fingerprint")
        val spoofed = propFingerprint.isNotEmpty() && buildFingerprint != propFingerprint
        add(CheckResult(
            id = "fingerprint_spoof",
            name = "Build Fingerprint Consistency",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "VD Infos multi-method",
            status = if (spoofed) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (spoofed) {
                "MISMATCH — Build.FINGERPRINT != ro.build.fingerprint\nJava: $buildFingerprint\nProp: $propFingerprint"
            } else {
                "Fingerprint consistent across methods"
            }
        ))

        // 2. Spoof probe across multiple Build fields vs SystemProperties
        val buildChecks = listOf(
            Triple("Build.MODEL", Build.MODEL, "ro.product.model"),
            Triple("Build.MANUFACTURER", Build.MANUFACTURER, "ro.product.manufacturer"),
            Triple("Build.BRAND", Build.BRAND, "ro.product.brand"),
            Triple("Build.DEVICE", Build.DEVICE, "ro.product.device"),
            Triple("Build.ID", Build.ID, "ro.build.id"),
            Triple("Build.TAGS", Build.TAGS, "ro.build.tags")
        )
        val mismatches = buildChecks.mapNotNull { (label, javaVal, propKey) ->
            val propVal = DetectorUtils.readProp(propKey)
            if (propVal.isNotEmpty() && javaVal != propVal) {
                "$label ($javaVal) != $propKey ($propVal)"
            } else {
                null
            }
        }
        add(CheckResult(
            id = "build_props_spoof",
            name = "Build Properties Consistency",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "VD Infos multi-method",
            status = if (mismatches.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (mismatches.isEmpty()) "All Build.* fields match SystemProperties" else "${mismatches.size} property mismatch(es) detected",
            findings = mismatches
        ))

        // 3. /proc/cmdline sandbox conformance (VD Infos)
        val cmdlineAccessible = DetectorUtils.readFileText("/proc/cmdline") != null
        add(CheckResult(
            id = "proc_cmdline",
            name = "/proc/cmdline Access",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "VD Infos sandbox conformance",
            status = if (cmdlineAccessible) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (cmdlineAccessible) {
                "/proc/cmdline is readable (sandbox non-conformant)"
            } else {
                "/proc/cmdline denied (expected)"
            }
        ))

        // 4. /proc/1/maps access (init maps — root indicator)
        val initMapsAccessible = DetectorUtils.readFileText("/proc/1/maps") != null
        add(CheckResult(
            id = "proc_init_maps",
            name = "/proc/1/maps Access (init)",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "VD Infos sandbox conformance",
            status = if (initMapsAccessible) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (initMapsAccessible) {
                "/proc/1/maps readable — elevated privileges!"
            } else {
                "/proc/1/maps denied (expected)"
            }
        ))

        // 5. /system/build.prop writable
        val buildPropWritable = try {
            File("/system/build.prop").canWrite()
        } catch (_: Exception) {
            false
        }
        add(CheckResult(
            id = "build_prop_writable",
            name = "/system/build.prop Writable",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "VD Infos sandbox conformance",
            status = if (buildPropWritable) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (buildPropWritable) "/system/build.prop is WRITABLE (root!)" else "/system/build.prop read-only (expected)"
        ))

        // 6. Device encryption state
        val cryptoState = DetectorUtils.readProp("ro.crypto.state")
        add(CheckResult(
            id = "device_encryption",
            name = "File/Disk Encryption",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "Android Security",
            status = when (cryptoState) {
                "encrypted" -> CheckStatus.PASS
                "unencrypted" -> CheckStatus.FAIL
                "" -> CheckStatus.UNSUPPORTED
                else -> CheckStatus.WARN
            },
            detail = "ro.crypto.state = ${cryptoState.ifEmpty { "unavailable" }}"
        ))

        // 7. Lock screen / device PIN security
        val kg = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isDeviceSecure = kg?.isDeviceSecure
        add(CheckResult(
            id = "device_lock_screen",
            name = "Screen Lock Security",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "Android Security",
            status = when (isDeviceSecure) {
                true -> CheckStatus.PASS
                false -> CheckStatus.WARN
                null -> CheckStatus.UNSUPPORTED
            },
            detail = when (isDeviceSecure) {
                true -> "Device secured with PIN/pattern/biometrics"
                false -> "No lock screen PIN/password configured"
                null -> "KeyguardManager unavailable"
            }
        ))

        // 8. App debuggable flag check
        val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        add(CheckResult(
            id = "app_debuggable",
            name = "App FLAG_DEBUGGABLE",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "Tamper Protection",
            status = if (isDebuggable) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (isDebuggable) "Running a debuggable build (FLAG_DEBUGGABLE set)" else "Release non-debuggable build"
        ))
    }
}
