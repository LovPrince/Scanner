package com.tamperaudit.detectors

import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus

object MountMemoryDetector {

    fun run(): List<CheckResult> = buildList {

        // 1. Mount namespace anomalies (/proc/self/mounts & /proc/self/mountinfo)
        val mountAnomalies = checkMountAnomalies()
        add(CheckResult(
            id = "mount_anomalies",
            name = "Mount Namespace Anomalies",
            category = CheckCategory.MOUNT_MEMORY,
            source = "Duck Detector Mount",
            status = if (mountAnomalies.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (mountAnomalies.isEmpty()) "No suspicious mounts detected" else "${mountAnomalies.size} suspicious mount(s) found",
            findings = mountAnomalies.take(15)
        ))

        // 2. Anonymous executable (rwxp) memory regions in /proc/self/maps
        val rwxRegions = checkAnonymousRwxMaps()
        add(CheckResult(
            id = "rwx_memory_regions",
            name = "Anonymous RWX Memory Pages",
            category = CheckCategory.MOUNT_MEMORY,
            source = "Duck Memory",
            status = if (rwxRegions.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (rwxRegions.isEmpty()) "No anonymous rwxp memory pages" else "${rwxRegions.size} anonymous rwxp region(s) found",
            findings = rwxRegions.take(10)
        ))

        // 3. Dangerous dynamic linker environment variables
        val envFindings = buildList {
            val ldPreload = System.getenv("LD_PRELOAD")
            if (!ldPreload.isNullOrBlank()) add("LD_PRELOAD=$ldPreload")
            val ldLib = System.getenv("LD_LIBRARY_PATH")
            if (!ldLib.isNullOrBlank() && (ldLib.contains("/data/local/tmp") || ldLib.contains("/data/adb"))) {
                add("LD_LIBRARY_PATH=$ldLib")
            }
        }
        add(CheckResult(
            id = "env_preload",
            name = "Linker Preload Environment",
            category = CheckCategory.MOUNT_MEMORY,
            source = "Native Runtime",
            status = if (envFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (envFindings.isEmpty()) "No LD_PRELOAD / suspicious linker env" else "Suspicious linker environment variable(s)",
            findings = envFindings
        ))
    }

    internal fun checkMountAnomalies(): List<String> {
        val anomalies = mutableListOf<String>()
        val mounts = DetectorUtils.readFileLines("/proc/self/mounts").orEmpty()
        for (line in mounts) {
            val parts = line.split(" ")
            if (parts.size < 3) continue
            val source = parts[0]
            val mountPoint = parts[1]
            val fsType = parts[2]
            val lower = line.lowercase()

            if (lower.contains("/magisk") || lower.contains("/.magisk") ||
                lower.contains("/data/adb/") || source.equals("KSU", ignoreCase = true) ||
                source.equals("APatch", ignoreCase = true)) {
                anomalies.add("Root mount: $source -> $mountPoint ($fsType)")
            } else if ((mountPoint == "/system" || mountPoint == "/system/bin" || mountPoint == "/system/xbin") &&
                (fsType == "tmpfs" || fsType == "overlay")) {
                anomalies.add("$fsType on $mountPoint ($source)")
            }
        }
        return anomalies.distinct()
    }

    private fun checkAnonymousRwxMaps(): List<String> {
        val findings = mutableListOf<String>()
        val lines = DetectorUtils.readFileLines("/proc/self/maps").orEmpty()
        for (line in lines) {
            val cols = line.trim().split(Regex("\\s+"), limit = 6)
            if (cols.size >= 2) {
                val perms = cols[1]
                val path = cols.getOrNull(5).orEmpty()
                if (perms == "rwxp" && path.isEmpty()) {
                    findings.add(line.trim())
                }
            }
        }
        return findings
    }
}
