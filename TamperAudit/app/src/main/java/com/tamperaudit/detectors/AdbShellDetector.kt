package com.tamperaudit.detectors

import android.content.Context
import android.provider.Settings
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File

object AdbShellDetector {

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. USB Debugging enabled
        val usbDebug = Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.ADB_ENABLED, 0
        ) == 1
        add(CheckResult(
            id = "usb_debugging",
            name = "USB Debugging (ADB)",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure + Ruru",
            status = if (usbDebug) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (usbDebug) "USB debugging is ON" else "USB debugging is OFF"
        ))

        // 2. LADB / Wireless ADB (Android 11+)
        val wirelessAdb = try {
            Settings.Global.getInt(context.contentResolver, "adb_wifi_enabled", 0) == 1
        } catch (_: Exception) {
            false
        }
        add(CheckResult(
            id = "wireless_adb",
            name = "Wireless ADB (LADB)",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = if (wirelessAdb) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (wirelessAdb) "Wireless ADB (LADB) is active!" else "Wireless ADB not detected"
        ))

        // 3. Developer options
        val devOptions = Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0
        ) == 1
        add(CheckResult(
            id = "developer_options",
            name = "Developer Options",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure + Ruru",
            status = if (devOptions) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (devOptions) "Developer options are enabled" else "Developer options disabled"
        ))

        // 4. Shizuku temp files
        val shizukuFiles = listOf(
            "/data/local/tmp/shizuku",
            "/data/local/tmp/rish",
            "/data/local/tmp/rish_shizuku.dex"
        )
        val shizukuFound = shizukuFiles.filter { File(it).exists() }
        add(CheckResult(
            id = "shizuku_temp",
            name = "Shizuku Temp Files",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = if (shizukuFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (shizukuFound.isEmpty()) "No Shizuku temp files" else "Shizuku temp files found!",
            findings = shizukuFound
        ))

        // 5. Shizuku package
        val shizukuInstalled = DetectorUtils.isPackageInstalled(context, "moe.shizuku.privileged.api")
        add(CheckResult(
            id = "shizuku_package",
            name = "Shizuku Package",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = if (shizukuInstalled) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (shizukuInstalled) "Shizuku is installed" else "Shizuku not found"
        ))

        // 6. ADB port 5555 open
        val adbPortOpen = DetectorUtils.canConnectLocalPort(5555, 150)
        add(CheckResult(
            id = "adb_port",
            name = "ADB TCP Port (5555)",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure + Duck ADB Runtime",
            status = if (adbPortOpen) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (adbPortOpen) "ADB TCP port 5555 is OPEN!" else "ADB port 5555 closed"
        ))

        // 7. /proc/net/tcp & tcp6 — parse listening port 5555 accurately
        val tcpLines = DetectorUtils.readFileLines("/proc/net/tcp").orEmpty()
        val tcp6Lines = DetectorUtils.readFileLines("/proc/net/tcp6").orEmpty()
        val adbInTcp = DetectorUtils.isPortListeningInProcNet(tcpLines, 5555) ||
            DetectorUtils.isPortListeningInProcNet(tcp6Lines, 5555)
        add(CheckResult(
            id = "adb_tcp_proc",
            name = "ADB Daemon in /proc/net/tcp",
            category = CheckCategory.ADB_SHELL,
            source = "Duck ADB Runtime",
            status = if (adbInTcp) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (adbInTcp) "ADB daemon listening on port 5555" else "No ADB listener in /proc/net/tcp"
        ))

        // 8. Accessibility services (overlay/hook vector)
        val enabledServices = Settings.Secure.getString(
            context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ).orEmpty()
        val servicesList = enabledServices.split(":").filter { it.isNotBlank() && it != "null" }
        add(CheckResult(
            id = "accessibility_services",
            name = "Accessibility Services Active",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = if (servicesList.isNotEmpty()) CheckStatus.WARN else CheckStatus.PASS,
            detail = if (servicesList.isNotEmpty()) "${servicesList.size} accessibility service(s) active" else "No accessibility services active",
            findings = servicesList
        ))
    }
}
