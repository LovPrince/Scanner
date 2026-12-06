package com.tamperaudit.model

import org.junit.Assert.assertEquals
import org.junit.Test

class RiskSummaryTest {

    @Test
    fun `riskLevel returns CLEAN when no failures and at most one warning`() {
        val summary = RiskSummary(totalChecks = 10, passed = 9, warned = 1, failed = 0, unsupported = 0)
        assertEquals(RiskLevel.CLEAN, summary.riskLevel)
        assertEquals(90, summary.score)
    }

    @Test
    fun `riskLevel returns ELEVATED for 1 failure or 2 warnings`() {
        assertEquals(RiskLevel.ELEVATED, RiskSummary(10, 8, 1, 1, 0).riskLevel)
        assertEquals(RiskLevel.ELEVATED, RiskSummary(10, 8, 2, 0, 0).riskLevel)
    }

    @Test
    fun `riskLevel returns SUSPICIOUS for 2 to 4 failures or 4+ warnings`() {
        assertEquals(RiskLevel.SUSPICIOUS, RiskSummary(10, 8, 0, 2, 0).riskLevel)
        assertEquals(RiskLevel.SUSPICIOUS, RiskSummary(10, 6, 4, 0, 0).riskLevel)
    }

    @Test
    fun `riskLevel returns COMPROMISED for 5 or more failures`() {
        assertEquals(RiskLevel.COMPROMISED, RiskSummary(10, 5, 0, 5, 0).riskLevel)
    }

    @Test
    fun `score handles all unsupported safely without divide by zero`() {
        val summary = RiskSummary(totalChecks = 3, passed = 0, warned = 0, failed = 0, unsupported = 3)
        assertEquals(0, summary.score)
    }

    @Test
    fun `score excludes unsupported checks from denominator`() {
        val summary = RiskSummary(totalChecks = 10, passed = 4, warned = 1, failed = 0, unsupported = 5)
        assertEquals(80, summary.score)
    }
}
