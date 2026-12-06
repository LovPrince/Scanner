package com.tamperaudit.ui

import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class ScanViewModelFilterTest {

    private val sampleResults = listOf(
        CheckResult(
            id = "su_binary",
            name = "SU Binary",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "RootBeer",
            status = CheckStatus.FAIL,
            detail = "su binary found",
            findings = listOf("/system/bin/su")
        ),
        CheckResult(
            id = "usb_debugging",
            name = "USB Debugging",
            category = CheckCategory.ADB_SHELL,
            source = "Disclosure",
            status = CheckStatus.WARN,
            detail = "USB debugging is ON"
        ),
        CheckResult(
            id = "selinux_mode",
            name = "SELinux Mode",
            category = CheckCategory.SELINUX,
            source = "Duck SELinux",
            status = CheckStatus.PASS,
            detail = "Enforcing"
        )
    )

    @Test
    fun `filterResults filters by status accurately`() {
        assertEquals(3, ScanViewModel.filterResults(sampleResults, StatusFilter.ALL, "").size)
        assertEquals(listOf("su_binary"), ScanViewModel.filterResults(sampleResults, StatusFilter.FAIL, "").map { it.id })
        assertEquals(listOf("usb_debugging"), ScanViewModel.filterResults(sampleResults, StatusFilter.WARN, "").map { it.id })
        assertEquals(listOf("selinux_mode"), ScanViewModel.filterResults(sampleResults, StatusFilter.PASS, "").map { it.id })
    }

    @Test
    fun `filterResults searches across name, source, detail, and findings`() {
        assertEquals(listOf("su_binary"), ScanViewModel.filterResults(sampleResults, StatusFilter.ALL, "/system/bin/su").map { it.id })
        assertEquals(listOf("usb_debugging"), ScanViewModel.filterResults(sampleResults, StatusFilter.ALL, "disclosure").map { it.id })
        assertEquals(listOf("selinux_mode"), ScanViewModel.filterResults(sampleResults, StatusFilter.ALL, "enforcing").map { it.id })
    }
}
