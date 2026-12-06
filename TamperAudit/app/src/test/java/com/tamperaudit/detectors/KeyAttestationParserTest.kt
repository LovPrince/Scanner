package com.tamperaudit.detectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class KeyAttestationParserTest {

    private fun derTlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        writeLength(out, content.size)
        out.write(content)
        return out.toByteArray()
    }

    private fun derContextHighTag(tagNum: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0xBF) // context-specific (0x80) | constructed (0x20) | high-tag (0x1F)
        // Encode tagNum in base-128 (supports >= 128)
        val chunks = mutableListOf<Int>()
        var v = tagNum
        chunks.add(v and 0x7F)
        v = v ushr 7
        while (v > 0) {
            chunks.add((v and 0x7F) or 0x80)
            v = v ushr 7
        }
        for (i in chunks.indices.reversed()) {
            out.write(chunks[i])
        }
        writeLength(out, content.size)
        out.write(content)
        return out.toByteArray()
    }

    private fun writeLength(out: ByteArrayOutputStream, len: Int) {
        if (len < 128) {
            out.write(len)
        } else if (len <= 0xFF) {
            out.write(0x81)
            out.write(len)
        } else {
            out.write(0x82)
            out.write((len ushr 8) and 0xFF)
            out.write(len and 0xFF)
        }
    }

    private fun derInt(value: Int): ByteArray {
        val bytes = mutableListOf<Byte>()
        var v = value
        do {
            bytes.add(0, (v and 0xFF).toByte())
            v = v ushr 8
        } while (v > 0)
        return derTlv(0x02, bytes.toByteArray())
    }

    private fun derEnum(value: Int): ByteArray = derTlv(0x0A, byteArrayOf(value.toByte()))

    private fun derBool(value: Boolean): ByteArray = derTlv(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0x00))

    private fun buildKeyDescription(
        attSecLevel: Int,
        kmSecLevel: Int,
        challenge: ByteArray,
        deviceLocked: Boolean,
        bootState: Int
    ): ByteArray {
        val rootOfTrustSeq = derTlv(
            0x30,
            derTlv(0x04, byteArrayOf(0xAA.toByte(), 0xBB.toByte())) +
                derBool(deviceLocked) +
                derEnum(bootState)
        )
        val teeAuthList = derTlv(
            0x30,
            derContextHighTag(704, rootOfTrustSeq) +
                derContextHighTag(705, derInt(140000)) +
                derContextHighTag(706, derInt(202406))
        )
        val swAuthList = derTlv(0x30, byteArrayOf())
        val keyDesc = derTlv(
            0x30,
            derInt(4) +
                derEnum(attSecLevel) +
                derInt(41) +
                derEnum(kmSecLevel) +
                derTlv(0x04, challenge) +
                derTlv(0x04, byteArrayOf()) +
                swAuthList +
                teeAuthList
        )
        // Wrap in outer OCTET STRING as returned by X509Certificate.getExtensionValue
        return derTlv(0x04, keyDesc)
    }

    @Test
    fun `parseExtensionValue extracts TEE locked verified RootOfTrust`() {
        val challenge = "tamperaudit_probe".toByteArray()
        val ext = buildKeyDescription(
            attSecLevel = 1,
            kmSecLevel = 1,
            challenge = challenge,
            deviceLocked = true,
            bootState = 0
        )

        val parsed = KeyAttestationParser.parseExtensionValue(ext, challenge)
        assertNotNull(parsed)
        assertEquals(KeyAttestationParser.SecurityLevel.TRUSTED_ENVIRONMENT, parsed!!.attestationSecurityLevel)
        assertEquals(KeyAttestationParser.SecurityLevel.TRUSTED_ENVIRONMENT, parsed.keymasterSecurityLevel)
        assertEquals(true, parsed.challengeMatches)
        assertEquals(140000, parsed.osVersion)
        assertEquals(202406, parsed.osPatchLevel)
        assertNotNull(parsed.rootOfTrust)
        assertTrue(parsed.rootOfTrust!!.deviceLocked)
        assertEquals(KeyAttestationParser.VerifiedBootState.VERIFIED, parsed.rootOfTrust!!.verifiedBootState)
        assertEquals("aabb", parsed.rootOfTrust!!.verifiedBootKeyHex)
    }

    @Test
    fun `parseExtensionValue detects unlocked bootloader and unverified boot state`() {
        val challenge = "tamperaudit_probe".toByteArray()
        val ext = buildKeyDescription(
            attSecLevel = 2,
            kmSecLevel = 2,
            challenge = challenge,
            deviceLocked = false,
            bootState = 2
        )

        val parsed = KeyAttestationParser.parseExtensionValue(ext, "wrong".toByteArray())
        assertNotNull(parsed)
        assertEquals(KeyAttestationParser.SecurityLevel.STRONGBOX, parsed!!.attestationSecurityLevel)
        assertEquals(false, parsed.challengeMatches)
        assertFalse(parsed.rootOfTrust!!.deviceLocked)
        assertEquals(KeyAttestationParser.VerifiedBootState.UNVERIFIED, parsed.rootOfTrust!!.verifiedBootState)
    }
}
