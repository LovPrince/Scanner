package com.tamperaudit.detectors

import android.content.Context
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.BufferedReader
import java.io.File
import java.io.FileReader

object HookInjectionDetector {

    private val XPOSED_PACKAGES = listOf(
        "de.robv.android.xposed.installer",
        "com.rovo98.xposedinstaller",
        "org.meowcat.edxposed.manager",
        "com.github.tehcneko.alinker",
        "io.github.lsposed.manager",
        "org.lsposed.manager"
    )

    private val HOOK_LIBS = listOf(
        "xposed", "edxposed", "lspd", "frida", "libgadget",
        "substrate", "cydia", "riru", "zygisk",
        "libwhale", "sandhook", "yahfa", "libpine"
    )

    private val HOOK_CLASSES = listOf(
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "com.saurik.substrate.MS",
        "org.lsposed.lspd.core.Startup",
        "com.elderdrivers.riru.edxp.Main"
    )

    private val FRIDA_PORTS = listOf(27042, 27043)

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. Xposed packages
        val xposedFound = XPOSED_PACKAGES.filter { DetectorUtils.isPackageInstalled(context, it) }
        add(CheckResult(
            id = "xposed_packages",
            name = "Xposed / LSPosed Packages",
            category = CheckCategory.HOOK_INJECTION,
            source = "Duck Detector + Ruru",
            status = if (xposedFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (xposedFound.isEmpty()) "No Xposed framework packages" else "${xposedFound.size} package(s) found",
            findings = xposedFound
        ))

        // 2. Injected .so in /proc/self/maps (properly deduplicated per library token)
        val seenLibs = mutableSetOf<String>()
        val mapsFindings = mutableListOf<String>()
        try {
            BufferedReader(FileReader("/proc/self/maps")).use { reader ->
                reader.lineSequence().forEach { line ->
                    val lower = line.lowercase()
                    for (lib in HOOK_LIBS) {
                        if (lower.contains(lib) && seenLibs.add(lib)) {
                            mapsFindings.add("$lib in maps: ${line.trim()}")
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        add(CheckResult(
            id = "injected_libs",
            name = "Injected Libraries (/proc/self/maps)",
            category = CheckCategory.HOOK_INJECTION,
            source = "VD Infos + Duck Memory",
            status = if (mapsFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (mapsFindings.isEmpty()) "No hook libraries in memory maps" else "${mapsFindings.size} suspicious lib(s)",
            findings = mapsFindings.take(10)
        ))

        // 3. Hook classes / stack trace check
        val hookClassesFound = HOOK_CLASSES.filter { className ->
            runCatching { Class.forName(className); true }.getOrDefault(false)
        }
        val stackHooks = Throwable().stackTrace
            .map { it.className }
            .filter { cls ->
                cls.contains("xposed", ignoreCase = true) ||
                    cls.contains("lsposed", ignoreCase = true) ||
                    cls.contains("edxposed", ignoreCase = true) ||
                    cls.contains("substrate", ignoreCase = true)
            }
            .distinct()
        val runtimeHooks = hookClassesFound + stackHooks
        add(CheckResult(
            id = "hook_runtime_classes",
            name = "Hook Framework Classes & Stack",
            category = CheckCategory.HOOK_INJECTION,
            source = "Ruru + RootBeer",
            status = if (runtimeHooks.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (runtimeHooks.isEmpty()) "No hook classes or stack frames found" else "${runtimeHooks.size} hook runtime indicator(s)",
            findings = runtimeHooks
        ))

        // 4. Zygisk presence
        val zygiskFiles = listOf(
            "/data/adb/modules/.zygisk",
            "/dev/null/.zygisk",
            "/data/adb/magisk/zygisk",
            "/data/adb/modules/zygisksu"
        )
        val zygiskFound = zygiskFiles.filter { File(it).exists() }
        val zygiskProp = DetectorUtils.readProp("ro.zygisk.enabled")
        val zygiskFindings = buildList {
            addAll(zygiskFound)
            if (zygiskProp.isNotEmpty()) add("ro.zygisk.enabled=$zygiskProp")
        }
        add(CheckResult(
            id = "zygisk",
            name = "Zygisk",
            category = CheckCategory.HOOK_INJECTION,
            source = "Duck Detector Zygisk",
            status = if (zygiskFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (zygiskFindings.isEmpty()) "No Zygisk artifacts" else "Zygisk indicators detected",
            findings = zygiskFindings
        ))

        // 5. Riru
        val riruFiles = listOf(
            "/system/lib/libriru.so", "/system/lib64/libriru.so",
            "/data/adb/riru", "/data/misc/riru"
        )
        val riruFound = riruFiles.filter { File(it).exists() }
        add(CheckResult(
            id = "riru",
            name = "Riru",
            category = CheckCategory.HOOK_INJECTION,
            source = "Duck Detector + VD Infos",
            status = if (riruFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (riruFound.isEmpty()) "No Riru artifacts" else "Riru files detected",
            findings = riruFound
        ))

        // 6. Frida port check
        val openFridaPorts = FRIDA_PORTS.filter { DetectorUtils.canConnectLocalPort(it, 100) }
        add(CheckResult(
            id = "frida_port",
            name = "Frida Server Port (27042/27043)",
            category = CheckCategory.HOOK_INJECTION,
            source = "DuckDuckGoose / VD Infos",
            status = if (openFridaPorts.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (openFridaPorts.isEmpty()) "Frida ports closed" else "Frida server port open: ${openFridaPorts.joinToString()}",
            findings = openFridaPorts.map { "127.0.0.1:$it open" }
        ))

        // 7. Frida process/thread name in /proc
        val fridaProc = scanProcForName(listOf("frida", "gum-js-loop", "gmain", "linjector"))
        add(CheckResult(
            id = "frida_process",
            name = "Frida / Linjector Process & Threads",
            category = CheckCategory.HOOK_INJECTION,
            source = "DuckDuckGoose",
            status = if (fridaProc.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (fridaProc.isEmpty()) "No Frida process or thread detected" else "Suspicious process/thread found",
            findings = fridaProc
        ))

        // 8. LSPosed files
        val lsposedFiles = listOf(
            "/data/adb/lspd",
            "/data/misc/lspd",
            "/data/adb/modules/lsposed",
            "/data/adb/modules/zygisk_lsposed"
        )
        val lsposedFound = lsposedFiles.filter { File(it).exists() }
        add(CheckResult(
            id = "lsposed_files",
            name = "LSPosed Files",
            category = CheckCategory.HOOK_INJECTION,
            source = "Duck Detector LSPosed",
            status = if (lsposedFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (lsposedFound.isEmpty()) "No LSPosed artifacts" else "LSPosed artifacts found",
            findings = lsposedFound
        ))

        // 9. /proc/self/status TracerPid
        val tracerPid = readTracerPid()
        add(CheckResult(
            id = "tracer_pid",
            name = "TracerPid (Debugger Attached)",
            category = CheckCategory.HOOK_INJECTION,
            source = "Native / VD Infos",
            status = if (tracerPid == 0) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (tracerPid == 0) "No debugger attached (TracerPid=0)" else "Debugger detected! TracerPid=$tracerPid"
        ))
    }

    private fun scanProcForName(names: List<String>): List<String> {
        val findings = mutableListOf<String>()
        // Check own process threads (/proc/self/task/*/comm) - always readable without root
        try {
            File("/proc/self/task").listFiles()?.forEach { taskDir ->
                val comm = DetectorUtils.readFileText(File(taskDir, "comm").path)?.trim().orEmpty()
                for (name in names) {
                    if (comm.contains(name, ignoreCase = true)) {
                        findings.add("Thread ${taskDir.name}: $comm")
                    }
                }
            }
        } catch (_: Exception) {
        }
        // Check visible /proc/<pid>/cmdline entries
        try {
            File("/proc").listFiles()?.forEach { pidDir ->
                if (pidDir.name.all { it.isDigit() }) {
                    val cmdline = DetectorUtils.readFileText(File(pidDir, "cmdline").path)
                        ?.trim()
                        ?.replace('\u0000', ' ')
                        .orEmpty()
                    for (name in names) {
                        if (cmdline.contains(name, ignoreCase = true)) {
                            findings.add("PID ${pidDir.name}: $cmdline")
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return findings.distinct()
    }

    private fun readTracerPid(): Int {
        return DetectorUtils.readFileLines("/proc/self/status")
            ?.firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(":")
            ?.trim()
            ?.toIntOrNull() ?: 0
    }
}
