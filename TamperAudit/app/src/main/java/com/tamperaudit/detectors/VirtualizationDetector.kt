package com.tamperaudit.detectors

import android.content.Context
import android.os.Build
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File

object VirtualizationDetector {

    private val EMU_PROP_RULES = listOf(
        "ro.kernel.qemu" to listOf("1"),
        "ro.hardware" to listOf("goldfish", "ranchu", "vbox86", "ttVM_x86"),
        "ro.product.device" to listOf("generic", "generic_x86", "generic_x86_64", "vbox86p"),
        "ro.build.characteristics" to listOf("emulator")
    )

    private val VIRT_FILES = listOf(
        "/dev/vboxguest", "/dev/vboxuser",
        "/proc/xen", "/sys/bus/xen",
        "/dev/virtio-ports", "/dev/qemu_pipe", "/dev/socket/qemud",
        "/.virt"
    )

    private val VM_PACKAGES = listOf(
        "com.vmos.pro", "com.vmos.app", "com.ys.vmos",
        "com.qihoo.virtapp", "io.va.exposed", "io.twoyi.app",
        "com.f1player.play", "com.gs.vphonegaga"
    )

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. Emulator properties & Build indicators
        val emuFindings = mutableListOf<String>()
        for ((key, expectedValues) in EMU_PROP_RULES) {
            val actual = DetectorUtils.readProp(key)
            if (actual in expectedValues) {
                emuFindings.add("$key=$actual")
            }
        }
        if (Build.FINGERPRINT.startsWith("generic") || Build.FINGERPRINT.contains("vbox") ||
            Build.FINGERPRINT.contains("sdk_gphone")) {
            emuFindings.add("Build.FINGERPRINT=${Build.FINGERPRINT}")
        }
        if (Build.MODEL.contains("Android SDK built for") || Build.MODEL.contains("Emulator")) {
            emuFindings.add("Build.MODEL=${Build.MODEL}")
        }
        add(CheckResult(
            id = "emulator_props",
            name = "Emulator Properties",
            category = CheckCategory.VIRTUALIZATION,
            source = "Duck Detector Virtualization",
            status = if (emuFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (emuFindings.isEmpty()) "No emulator props detected" else "${emuFindings.size} emulator indicator(s)",
            findings = emuFindings.distinct()
        ))

        // 2. Virtualization-related files
        val virtFilesFound = VIRT_FILES.filter { File(it).exists() }
        add(CheckResult(
            id = "virt_files",
            name = "Virtualization Device Files",
            category = CheckCategory.VIRTUALIZATION,
            source = "Duck Detector Virtualization",
            status = if (virtFilesFound.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (virtFilesFound.isEmpty()) "No virt files detected" else "${virtFilesFound.size} virt file(s) found",
            findings = virtFilesFound
        ))

        // 3. VM / Container apps
        val virtAppsFound = VM_PACKAGES.filter { DetectorUtils.isPackageInstalled(context, it) }
        add(CheckResult(
            id = "virt_apps",
            name = "Virtual Machine Apps",
            category = CheckCategory.VIRTUALIZATION,
            source = "Duck Detector Virtualization",
            status = if (virtAppsFound.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (virtAppsFound.isEmpty()) "No VM container apps" else "${virtAppsFound.size} VM app(s) found",
            findings = virtAppsFound
        ))

        // 4. CPU info check (emulators often show QEMU/KVM)
        val cpuInfo = DetectorUtils.readFileText("/proc/cpuinfo").orEmpty()
        val cpuFlags = listOf("hypervisor", "QEMU", "kvm").filter {
            cpuInfo.contains(it, ignoreCase = true)
        }
        add(CheckResult(
            id = "cpu_virt",
            name = "CPU Virtualization Flags",
            category = CheckCategory.VIRTUALIZATION,
            source = "Duck Detector Virtualization",
            status = if (cpuFlags.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (cpuFlags.isEmpty()) "No virtualization CPU flags" else "Matched in /proc/cpuinfo: ${cpuFlags.joinToString()}",
            findings = cpuFlags
        ))

        // 5. UID == 0 (running as root user - indicates virtual container)
        val uid = android.os.Process.myUid()
        add(CheckResult(
            id = "uid_check",
            name = "Process UID",
            category = CheckCategory.VIRTUALIZATION,
            source = "VD Infos",
            status = if (uid == 0) CheckStatus.FAIL else CheckStatus.PASS,
            detail = "Process UID = $uid ${if (uid == 0) "(ROOT!)" else "(normal app sandbox)"}"
        ))
    }
}
