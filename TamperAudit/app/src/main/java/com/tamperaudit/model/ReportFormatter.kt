package com.tamperaudit.model

import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportFormatter {

    data class DeviceMeta(
        val manufacturer: String,
        val model: String,
        val androidVersion: String,
        val apiLevel: Int,
        val securityPatch: String,
        val abi: String
    )

    fun currentDeviceMeta(): DeviceMeta = DeviceMeta(
        manufacturer = Build.MANUFACTURER.orEmpty(),
        model = Build.MODEL.orEmpty(),
        androidVersion = Build.VERSION.RELEASE.orEmpty(),
        apiLevel = Build.VERSION.SDK_INT,
        securityPatch = Build.VERSION.SECURITY_PATCH.orEmpty(),
        abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()
    )

    fun formatTextReport(
        results: List<CheckResult>,
        summary: RiskSummary,
        meta: DeviceMeta = currentDeviceMeta(),
        timestampMs: Long = System.currentTimeMillis()
    ): String = buildString {
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(Date(timestampMs))
        appendLine("========================================")
        appendLine("TAMPER AUDIT SECURITY REPORT")
        appendLine("Made by Princee")
        appendLine("========================================")
        appendLine("Timestamp     : $dateStr")
        appendLine("Device        : ${meta.manufacturer} ${meta.model}".trim())
        appendLine("Android       : ${meta.androidVersion} (API ${meta.apiLevel})")
        if (meta.securityPatch.isNotEmpty()) {
            appendLine("Security Patch: ${meta.securityPatch}")
        }
        if (meta.abi.isNotEmpty()) {
            appendLine("Primary ABI   : ${meta.abi}")
        }
        appendLine("Risk Level    : ${summary.riskLevel.label.uppercase()}")
        appendLine("IntegrityScore: ${summary.score}%")
        appendLine("Scan Duration : ${summary.scanDurationMs} ms")
        appendLine(
            "Counts        : ${summary.passed} passed, ${summary.warned} warned, " +
                "${summary.failed} failed, ${summary.unsupported} unsupported (total ${summary.totalChecks})"
        )
        appendLine()

        val grouped = results.groupBy { it.category }
        for (cat in CheckCategory.values()) {
            val catResults = grouped[cat] ?: continue
            appendLine("--- ${cat.displayName} ---")
            for (r in catResults) {
                appendLine("[${r.status.name}] ${r.name} (${r.source})")
                if (r.detail.isNotBlank()) {
                    appendLine("  Detail: ${r.detail.replace("\n", " | ")}")
                }
                for (f in r.findings) {
                    appendLine("  * $f")
                }
            }
            appendLine()
        }
    }

    fun formatJsonReport(
        results: List<CheckResult>,
        summary: RiskSummary,
        meta: DeviceMeta = currentDeviceMeta(),
        timestampMs: Long = System.currentTimeMillis()
    ): String {
        val root = JSONObject()
        root.put("app", "TamperAudit")
        root.put("author", "Princee")
        root.put("timestampMs", timestampMs)
        root.put("device", JSONObject().apply {
            put("manufacturer", meta.manufacturer)
            put("model", meta.model)
            put("androidVersion", meta.androidVersion)
            put("apiLevel", meta.apiLevel)
            put("securityPatch", meta.securityPatch)
            put("abi", meta.abi)
        })
        root.put("summary", JSONObject().apply {
            put("riskLevel", summary.riskLevel.name)
            put("score", summary.score)
            put("totalChecks", summary.totalChecks)
            put("passed", summary.passed)
            put("warned", summary.warned)
            put("failed", summary.failed)
            put("unsupported", summary.unsupported)
            put("scanDurationMs", summary.scanDurationMs)
        })
        val checksArray = JSONArray()
        for (r in results) {
            checksArray.put(JSONObject().apply {
                put("id", r.id)
                put("name", r.name)
                put("category", r.category.name)
                put("source", r.source)
                put("status", r.status.name)
                put("detail", r.detail)
                put("findings", JSONArray(r.findings))
            })
        }
        root.put("checks", checksArray)
        return root.toString(2)
    }
}
