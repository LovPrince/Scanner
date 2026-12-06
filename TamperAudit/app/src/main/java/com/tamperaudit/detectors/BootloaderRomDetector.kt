package com.tamperaudit.detectors

import android.os.Build
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File

object BootloaderRomDetector {

    private val CUSTOM_ROM_PROPS = listOf(
        "ro.lineage.version", "ro.cm.version",
        "ro.havoc.version", "ro.pixel.version", "ro.crdroid.version",
        "ro.evolution.version", "ro.corvus.version", "ro.superior.version",
        "ro.potato.version", "ro.fluid.version", "ro.arrow.version",
        "ro.xtended.version", "ro.graphene.version", "ro.paranoidandroid.version",
        "org.pixelexperience.version", "ro.bliss.version", "ro.derpfest.version"
    )

    private val CUSTOM_ROM_FILES = listOf(
        "/system/etc/lineage-build.prop",
        "/system/etc/cm-build.prop",
        "/system/addon.d/50-lineage.sh",
        "/system/addon.d"
    )

    fun run(): List<CheckResult> = buildList {

        // 1. Bootloader state
        val verifiedBootState = DetectorUtils.readProp("ro.boot.verifiedbootstate")
        val flashLocked = DetectorUtils.readProp("ro.boot.flash.locked")
        val vbmetaState = DetectorUtils.readProp("ro.boot.vbmeta.device_state")

        val status = when {
            verifiedBootState == "green" -> CheckStatus.PASS
            verifiedBootState == "yellow" -> CheckStatus.WARN
            verifiedBootState == "orange" || verifiedBootState == "red" -> CheckStatus.FAIL
            vbmetaState == "unlocked" || flashLocked == "0" || Build.BOOTLOADER == "unlocked" -> CheckStatus.FAIL
            vbmetaState == "locked" || flashLocked == "1" -> CheckStatus.PASS
            else -> CheckStatus.UNSUPPORTED
        }

        val detailParts = buildList {
            if (verifiedBootState.isNotEmpty()) add("ro.boot.verifiedbootstate=$verifiedBootState")
            if (flashLocked.isNotEmpty()) add("ro.boot.flash.locked=$flashLocked")
            if (vbmetaState.isNotEmpty()) add("ro.boot.vbmeta.device_state=$vbmetaState")
        }
        add(CheckResult(
            id = "bootloader_state",
            name = "Bootloader State",
            category = CheckCategory.BOOTLOADER_ROM,
            source = "Duck Detector Bootloader",
            status = status,
            detail = if (detailParts.isEmpty()) "Bootloader state properties unavailable" else detailParts.joinToString(", ")
        ))

        // 2. Verified boot / dm-verity mode
        val verifyMode = DetectorUtils.readProp("ro.boot.verifymode")
            .ifEmpty { DetectorUtils.readProp("ro.boot.veritymode") }
        add(CheckResult(
            id = "verified_boot",
            name = "Verified Boot (dm-verity)",
            category = CheckCategory.BOOTLOADER_ROM,
            source = "Duck Detector Bootloader",
            status = when (verifyMode.lowercase()) {
                "enforcing" -> CheckStatus.PASS
                "" -> if (vbmetaState == "locked") CheckStatus.PASS else CheckStatus.UNSUPPORTED
                else -> CheckStatus.WARN
            },
            detail = "verity/verify mode = ${verifyMode.ifEmpty { vbmetaState.ifEmpty { "not available" } }}"
        ))

        // 3. Build type
        val buildType = Build.TYPE
        add(CheckResult(
            id = "build_type",
            name = "Build Type",
            category = CheckCategory.BOOTLOADER_ROM,
            source = "Duck Custom ROM",
            status = when (buildType) {
                "user" -> CheckStatus.PASS
                "userdebug" -> CheckStatus.WARN
                "eng" -> CheckStatus.FAIL
                else -> CheckStatus.WARN
            },
            detail = "Build.TYPE = $buildType"
        ))

        // 4. Custom ROM props
        val romPropsFound = CUSTOM_ROM_PROPS.mapNotNull { key ->
            val v = DetectorUtils.readProp(key)
            if (v.isNotEmpty()) "$key = $v" else null
        }
        add(CheckResult(
            id = "custom_rom_props",
            name = "Custom ROM Properties",
            category = CheckCategory.BOOTLOADER_ROM,
            source = "Duck Custom ROM",
            status = if (romPropsFound.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (romPropsFound.isEmpty()) "No custom ROM props detected" else "${romPropsFound.size} ROM prop(s) found",
            findings = romPropsFound
        ))

        // 5. Custom ROM files
        val romFilesFound = CUSTOM_ROM_FILES.filter { File(it).exists() }
        add(CheckResult(
            id = "custom_rom_files",
            name = "Custom ROM Files",
            category = CheckCategory.BOOTLOADER_ROM,
            source = "Duck Custom ROM",
            status = if (romFilesFound.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (romFilesFound.isEmpty()) "No custom ROM files found" else "${romFilesFound.size} file(s) found",
            findings = romFilesFound
        ))
    }
}
