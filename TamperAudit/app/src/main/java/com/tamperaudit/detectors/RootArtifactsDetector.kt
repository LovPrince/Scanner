package com.tamperaudit.detectors

import android.content.Context
import android.os.Build
import com.scottyab.rootbeer.RootBeer
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File

object RootArtifactsDetector {

    private val SU_PATHS = listOf(
        "/sbin/su", "/system/bin/su", "/system/xbin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
        "/su/bin/su", "/magisk/.core/bin/su", "/sbin/.magisk/mirror/bin/su",
        "/debug_ramdisk/su", "/system/bin/.ext/.su", "/system/usr/we-need-root/su"
    )

    private val ROOT_PACKAGES = listOf(
        "com.topjohnwu.magisk", "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk", "com.noshufou.android.su",
        "com.thirdparty.superuser", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.zachspong.temprootremovejb",
        "com.ramdroid.appquarantine", "com.koushikdutta.rommanager",
        "com.yellowes.su", "com.kingroot.kinguser", "com.kingo.root"
    )

    private val DANGEROUS_PROPS = mapOf(
        "ro.debuggable" to "1",
        "ro.secure" to "0",
        "service.adb.root" to "1",
        "ro.build.type" to "userdebug"
    )

    private val ADB_ROOT_DIRS = listOf(
        "/data/adb/magisk",
        "/data/adb/modules",
        "/data/adb/ksu",
        "/data/adb/ap"
    )

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. SU Binary
        val suFound = SU_PATHS.filter { File(it).exists() }
        add(CheckResult(
            id = "su_binary",
            name = "SU Binary",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer + VD Infos",
            status = if (suFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (suFound.isEmpty()) "No su binary found" else "${suFound.size} su binary path(s) found",
            findings = suFound
        ))

        // 2. Root packages
        val rootPkgsFound = ROOT_PACKAGES.filter { DetectorUtils.isPackageInstalled(context, it) }
        add(CheckResult(
            id = "root_packages",
            name = "Root Manager Apps",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer + Ruru",
            status = if (rootPkgsFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (rootPkgsFound.isEmpty()) "No root manager apps found" else "${rootPkgsFound.size} root app(s) found",
            findings = rootPkgsFound
        ))

        // 3. Test-keys build
        val buildTags = Build.TAGS ?: ""
        val isTestKeys = buildTags.contains("test-keys")
        add(CheckResult(
            id = "test_keys",
            name = "Test-Keys Build",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer",
            status = if (isTestKeys) CheckStatus.FAIL else CheckStatus.PASS,
            detail = "Build.TAGS = ${buildTags.ifEmpty { "empty" }}"
        ))

        // 4. Dangerous props
        val dangerousPropsFound = DANGEROUS_PROPS.entries.mapNotNull { (key, dangerValue) ->
            val value = DetectorUtils.readProp(key)
            if (value == dangerValue) "$key=$value" else null
        }
        add(CheckResult(
            id = "dangerous_props",
            name = "Dangerous System Properties",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer + VD Infos",
            status = if (dangerousPropsFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (dangerousPropsFound.isEmpty()) "No dangerous props detected" else "${dangerousPropsFound.size} dangerous prop(s)",
            findings = dangerousPropsFound
        ))

        // 5. BusyBox
        val busyboxPaths = listOf("/system/xbin/busybox", "/system/bin/busybox", "/sbin/busybox", "/data/adb/magisk/busybox")
        val busyboxFound = busyboxPaths.filter { File(it).exists() }
        add(CheckResult(
            id = "busybox",
            name = "BusyBox Binary",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer",
            status = if (busyboxFound.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (busyboxFound.isEmpty()) "BusyBox not found" else "BusyBox present",
            findings = busyboxFound
        ))

        // 6. RootBeer native check
        val nativeRooted = runCatching { RootBeer(context).checkForRootNative() }.getOrDefault(false)
        add(CheckResult(
            id = "native_root",
            name = "Native Root Check",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer native",
            status = if (nativeRooted) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (nativeRooted) "Native root artifacts detected" else "No native root artifacts"
        ))

        // 7. /data/local/tmp writability
        val tmpWritable = try {
            val f = File("/data/local/tmp/tamperaudit_probe_${System.currentTimeMillis()}")
            f.createNewFile().also { if (it) f.delete() }
        } catch (_: Exception) {
            false
        }
        add(CheckResult(
            id = "data_local_tmp",
            name = "/data/local/tmp Writable",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "VD Infos",
            status = if (tmpWritable) CheckStatus.FAIL else CheckStatus.PASS,
            detail = if (tmpWritable) "/data/local/tmp is writable from app sandbox" else "/data/local/tmp not writable (expected)"
        ))

        // 8. KernelSU
        val kernelsuPkgs = listOf("me.weishu.kernelsu", "io.github.kernelsu")
        val ksuFound = kernelsuPkgs.filter { DetectorUtils.isPackageInstalled(context, it) }
        val ksuPropVal = DetectorUtils.readProp("ro.kernelsu")
        val ksuDirExists = File("/data/adb/ksu").exists()
        val ksuIndicators = buildList {
            ksuFound.forEach { add("Package: $it") }
            if (ksuPropVal.isNotEmpty()) add("ro.kernelsu=$ksuPropVal")
            if (ksuDirExists) add("Dir: /data/adb/ksu")
        }
        add(CheckResult(
            id = "kernelsu",
            name = "KernelSU",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "VD Infos",
            status = if (ksuIndicators.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (ksuIndicators.isEmpty()) "No KernelSU indicators" else "${ksuIndicators.size} KernelSU indicator(s) found",
            findings = ksuIndicators
        ))

        // 9. APatch
        val apatchPkg = "me.bmax.apatch"
        val apatchFound = DetectorUtils.isPackageInstalled(context, apatchPkg)
        val apatchDir = File("/data/adb/ap").exists()
        val apatchFindings = buildList {
            if (apatchFound) add("Package: $apatchPkg")
            if (apatchDir) add("Dir: /data/adb/ap")
        }
        add(CheckResult(
            id = "apatch",
            name = "APatch",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "VD Infos",
            status = if (apatchFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (apatchFindings.isEmpty()) "No APatch indicators" else "APatch artifacts detected",
            findings = apatchFindings
        ))

        // 10. /data/adb root module directories
        val adbDirsFound = ADB_ROOT_DIRS.filter { File(it).exists() }
        add(CheckResult(
            id = "adb_root_dirs",
            name = "/data/adb Root Directories",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "Duck Detector",
            status = if (adbDirsFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (adbDirsFound.isEmpty()) "No /data/adb root directories accessible" else "${adbDirsFound.size} directory(ies) accessible",
            findings = adbDirsFound
        ))
    }
}
