package com.tamperaudit.model

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportFormatterTest {

    private val meta = ReportFormatter.DeviceMeta(
        manufacturer = "Google",
        model = "Pixel 8",
        androidVersion = "14",
        apiLevel = 34,
        securityPatch = "2024-06-05",
        abi = "arm64-v8a"
    )

    private val results = listOf(
        CheckResult(
            id = "su_binary",
            name = "SU Binary",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer",
            status = CheckStatus.FAIL,
            detail = "1 su binary path(s) found",
            findings = listOf("/system/xbin/su")
        ),
        CheckResult(
            id = "selinux_mode",
            name = "SELinux Enforcement Mode",
            category = CheckCategory.SELINUX,
            source = "Duck SELinux",
            status = CheckStatus.PASS,
            detail = "SELinux is Enforcing"
        )
    )

    private val summary = RiskSummary(
        totalChecks = 2,
        passed = 1,
        warned = 0,
        failed = 1,
        unsupported = 0,
        scanDurationMs = 35L
    )

    @Test
    fun `formatTextReport includes summary and findings`() {
        val text = ReportFormatter.formatTextReport(results, summary, meta, timestampMs = 1700000000000L)
        assertTrue(text.contains("TAMPER AUDIT SECURITY REPORT"))
        assertTrue(text.contains("Made by Princee"))
        assertTrue(text.contains("Google Pixel 8"))
        assertTrue(text.contains("ELEVATED"))
        assertTrue(text.contains("/system/xbin/su"))
        assertTrue(text.contains("35 ms"))
    }

    @Test
    fun `formatJsonReport produces valid JSON with summary and checks`() {
        val jsonText = ReportFormatter.formatJsonReport(results, summary, meta, timestampMs = 1700000000000L)
        val obj = JSONObject(jsonText)
        assertEquals("Princee", obj.getString("author"))
        assertEquals(50, obj.getJSONObject("summary").getInt("score"))
        assertEquals("ELEVATED", obj.getJSONObject("summary").getString("riskLevel"))
        assertEquals(2, obj.getJSONArray("checks").length())
    }
}
