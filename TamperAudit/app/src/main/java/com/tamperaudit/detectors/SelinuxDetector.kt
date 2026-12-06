package com.tamperaudit.detectors

import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus

object SelinuxDetector {

    fun run(): List<CheckResult> = buildList {

        // 1. SELinux Enforcement Mode
        val selinuxProp = DetectorUtils.readProp("ro.boot.selinux")
        val enforceRaw = DetectorUtils.readFileText("/sys/fs/selinux/enforce")?.trim().orEmpty()
        val isPermissive = selinuxProp.equals("permissive", ignoreCase = true) || enforceRaw == "0"
        val status = when {
            isPermissive -> CheckStatus.FAIL
            enforceRaw == "1" -> CheckStatus.PASS
            selinuxProp.equals("enforcing", ignoreCase = true) -> CheckStatus.PASS
            else -> CheckStatus.PASS // Modern Android denies direct /sys/fs/selinux/enforce read to untrusted_app -> enforcing
        }
        val detail = when {
            isPermissive -> "SELinux is PERMISSIVE (enforce=$enforceRaw, ro.boot.selinux=$selinuxProp)"
            enforceRaw == "1" -> "SELinux is Enforcing (enforce=1)"
            else -> "SELinux Enforcing (/sys/fs/selinux/enforce restricted by policy)"
        }
        add(CheckResult(
            id = "selinux_mode",
            name = "SELinux Enforcement Mode",
            category = CheckCategory.SELINUX,
            source = "Duck SELinux",
            status = status,
            detail = detail
        ))

        // 2. Process SELinux security context (/proc/self/attr/current)
        val rawContext = DetectorUtils.readFileText("/proc/self/attr/current")
            ?.trim('\u0000', '\n', ' ')
            .orEmpty()
        val suspiciousCtx = rawContext.isNotEmpty() && (
            rawContext.contains(":su:", ignoreCase = true) ||
                rawContext.contains("magisk", ignoreCase = true) ||
                rawContext.contains(":init:", ignoreCase = true) ||
                rawContext.contains(":kernel:", ignoreCase = true) ||
                rawContext.contains(":shell:", ignoreCase = true)
            )
        add(CheckResult(
            id = "selinux_context",
            name = "Process SELinux Context",
            category = CheckCategory.SELINUX,
            source = "Duck SELinux + VD Infos",
            status = when {
                rawContext.isEmpty() -> CheckStatus.UNSUPPORTED
                suspiciousCtx -> CheckStatus.FAIL
                else -> CheckStatus.PASS
            },
            detail = if (rawContext.isEmpty()) "Could not read /proc/self/attr/current" else "Context: $rawContext"
        ))

        // 3. Seccomp sandbox filter status (/proc/self/status)
        val seccompVal = DetectorUtils.readFileLines("/proc/self/status")
            ?.firstOrNull { it.startsWith("Seccomp:") }
            ?.substringAfter(":")
            ?.trim()
            ?.toIntOrNull()
        add(CheckResult(
            id = "seccomp_status",
            name = "Seccomp Syscall Filter",
            category = CheckCategory.SELINUX,
            source = "Android Sandbox",
            status = when (seccompVal) {
                2 -> CheckStatus.PASS
                1 -> CheckStatus.PASS
                0 -> CheckStatus.WARN
                else -> CheckStatus.UNSUPPORTED
            },
            detail = when (seccompVal) {
                2 -> "Seccomp mode 2 (SECCOMP_MODE_FILTER active)"
                1 -> "Seccomp mode 1 (strict)"
                0 -> "Seccomp disabled (mode 0)"
                else -> "Seccomp field unavailable"
            }
        ))
    }
}
