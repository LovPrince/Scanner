package com.tamperaudit.detectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyAttestationRevocationCheckerTest {

    private val sampleCrlJson = """
        {
          "entries": {
            "1a2b3c4d": {
              "status": "REVOKED",
              "reason": "KEY_COMPROMISE"
            },
            "deadbeef": {
              "status": "SUSPENDED",
              "reason": "SOFTWARE_FLAW"
            }
          }
        }
    """.trimIndent()

    @Test
    fun `findRevokedSerials matches revoked and suspended serials with leading zero normalization`() {
        val matches = KeyAttestationRevocationChecker.findRevokedSerials(
            sampleCrlJson,
            listOf("001A2B3C4D", "DEADBEEF", "99999999")
        )
        assertEquals(2, matches.size)
        assertEquals("1a2b3c4d", matches[0].serialHex)
        assertEquals("REVOKED", matches[0].status)
        assertEquals("KEY_COMPROMISE", matches[0].reason)
        assertEquals("deadbeef", matches[1].serialHex)
        assertEquals("SUSPENDED", matches[1].status)
    }

    @Test
    fun `findRevokedSerials returns empty when chain serials are clean`() {
        val matches = KeyAttestationRevocationChecker.findRevokedSerials(
            sampleCrlJson,
            listOf("abcdef0123", "11223344")
        )
        assertTrue(matches.isEmpty())
    }
}
