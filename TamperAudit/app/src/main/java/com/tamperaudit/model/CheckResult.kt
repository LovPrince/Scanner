package com.tamperaudit.model

enum class CheckStatus { PASS, WARN, FAIL, RUNNING, UNSUPPORTED }

enum class CheckCategory(val displayName: String) {
    ROOT_ARTIFACTS("Root Artifacts"),
    HOOK_INJECTION("Hook / Injection"),
    ADB_SHELL("ADB & Shell Access"),
    BOOTLOADER_ROM("Bootloader & ROM"),
    SYSTEM_INTEGRITY("System Integrity"),
    DANGEROUS_APPS("Dangerous Apps"),
    MOUNT_MEMORY("Mount & Memory"),
    TEE_ATTESTATION("TEE / Attestation"),
    VIRTUALIZATION("Virtualization"),
    SELINUX("SELinux"),
    PLAY_INTEGRITY("Play Integrity")
}

data class CheckResult(
    val id: String,
    val name: String,
    val category: CheckCategory,
    val source: String,           // which tool this replicates
    val status: CheckStatus = CheckStatus.RUNNING,
    val detail: String = "",
    val findings: List<String> = emptyList(),
    val remediation: String = ""
)

data class RiskSummary(
    val totalChecks: Int,
    val passed: Int,
    val warned: Int,
    val failed: Int,
    val unsupported: Int,
    val scanDurationMs: Long = 0L
) {
    val riskLevel: RiskLevel
        get() = when {
            failed >= 5 -> RiskLevel.COMPROMISED
            failed >= 2 || warned >= 4 -> RiskLevel.SUSPICIOUS
            failed == 1 || warned >= 2 -> RiskLevel.ELEVATED
            else -> RiskLevel.CLEAN
        }

    val score: Int
        get() {
            val evaluated = (totalChecks - unsupported).coerceAtLeast(1)
            return ((passed.toFloat() / evaluated) * 100).toInt().coerceIn(0, 100)
        }
}

enum class RiskLevel(val label: String, val colorHex: String) {
    CLEAN("Clean", "#00E5FF"),
    ELEVATED("Elevated", "#FFB300"),
    SUSPICIOUS("Suspicious", "#FF6D00"),
    COMPROMISED("Compromised", "#FF3B5C")
}
