package com.tamperaudit.detectors

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

internal object DetectorUtils {

    fun readProp(key: String): String = runCatching {
        val c = Class.forName("android.os.SystemProperties")
        c.getMethod("get", String::class.java).invoke(null, key) as? String ?: ""
    }.getOrDefault("")

    fun isPackageInstalled(context: Context, packageName: String): Boolean {
        val pm = context.packageManager
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun getInstalledPackageCount(context: Context): Int {
        val pm = context.packageManager
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0)).size
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0).size
            }
        } catch (_: Exception) {
            -1
        }
    }

    fun canConnectLocalPort(port: Int, timeoutMs: Int = 150): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    fun readFileText(path: String): String? = try {
        File(path).readText()
    } catch (_: Exception) {
        null
    }

    fun readFileLines(path: String): List<String>? = try {
        File(path).readLines()
    } catch (_: Exception) {
        null
    }

    fun isPortListeningInProcNet(lines: List<String>, targetPort: Int): Boolean {
        val hexPort = targetPort.toString(16).uppercase().padStart(4, '0')
        return lines.drop(1).any { rawLine ->
            val cols = rawLine.trim().split(Regex("\\s+"))
            if (cols.size >= 4) {
                val localPort = cols[1].substringAfter(':', "").uppercase()
                val state = cols[3].uppercase()
                // 0A = TCP_LISTEN
                localPort == hexPort && state == "0A"
            } else {
                false
            }
        }
    }
}
