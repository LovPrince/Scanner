package com.tamperaudit.detectors

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DetectorUtilsTest {

    @Test
    fun `isPortListeningInProcNet matches listening port 5555 only`() {
        val header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
        val listening5555 = "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 12345"
        val closed5555 = "   1: 0100007F:15B3 00000000:0000 06 00000000:00000000 00:00000000 00000000  2000        0 12346"
        val remoteMatch = "   2: 0100007F:9999 0100007F:15B3 01 00000000:00000000 00:00000000 00000000  1000        0 15B30"

        assertTrue(DetectorUtils.isPortListeningInProcNet(listOf(header, listening5555), 5555))
        assertFalse(DetectorUtils.isPortListeningInProcNet(listOf(header, closed5555), 5555))
        assertFalse(DetectorUtils.isPortListeningInProcNet(listOf(header, remoteMatch), 5555))
    }
}
