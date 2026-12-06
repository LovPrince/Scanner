package com.tamperaudit.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RemediationGuideTest {

    @Test
    fun `forCheck prefers explicit remediation when provided`() {
        val result = CheckResult(
            id = "su_binary",
            name = "SU Binary",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer",
            status = CheckStatus.FAIL,
            remediation = "Custom tip"
        )
        assertEquals("Custom tip", RemediationGuide.forCheck(result))
    }

    @Test
    fun `forCheck falls back to built-in tip for known id`() {
        val result = CheckResult(
            id = "usb_debugging",
            name = "USB Debugging",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = CheckStatus.WARN
        )
        assertTrue(RemediationGuide.forCheck(result).contains("Developer options"))
    }
}
