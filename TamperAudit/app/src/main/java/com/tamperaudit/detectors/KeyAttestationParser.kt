package com.tamperaudit.detectors

object KeyAttestationParser {

    enum class SecurityLevel(val code: Int, val label: String) {
        SOFTWARE(0, "Software"),
        TRUSTED_ENVIRONMENT(1, "TrustedEnvironment"),
        STRONGBOX(2, "StrongBox");

        companion object {
            fun fromCode(code: Int): SecurityLevel? = entries.firstOrNull { it.code == code }
        }
    }

    enum class VerifiedBootState(val code: Int, val label: String) {
        VERIFIED(0, "Verified (Green)"),
        SELF_SIGNED(1, "Self-Signed (Yellow)"),
        UNVERIFIED(2, "Unverified / Unlocked (Orange)"),
        FAILED(3, "Failed (Red)");

        companion object {
            fun fromCode(code: Int): VerifiedBootState? = entries.firstOrNull { it.code == code }
        }
    }

    data class RootOfTrust(
        val verifiedBootKeyHex: String,
        val deviceLocked: Boolean,
        val verifiedBootState: VerifiedBootState?,
        val verifiedBootHashHex: String?
    )

    data class ParsedAttestation(
        val attestationVersion: Int,
        val attestationSecurityLevel: SecurityLevel?,
        val keymasterVersion: Int,
        val keymasterSecurityLevel: SecurityLevel?,
        val challengeMatches: Boolean?,
        val rootOfTrust: RootOfTrust?,
        val osVersion: Int?,
        val osPatchLevel: Int?
    )

    private class DerCursor(private val data: ByteArray, var pos: Int, val end: Int) {
        fun hasRemaining(): Boolean = pos < end

        fun readElement(): DerElement? {
            if (pos >= end) return null
            val b0 = data[pos++].toInt() and 0xFF
            val tagClass = (b0 ushr 6) and 0x03
            val constructed = (b0 and 0x20) != 0
            var tagNum = b0 and 0x1F
            if (tagNum == 0x1F) {
                tagNum = 0
                while (true) {
                    if (pos >= end) return null
                    val b = data[pos++].toInt() and 0xFF
                    tagNum = (tagNum shl 7) or (b and 0x7F)
                    if ((b and 0x80) == 0) break
                }
            }

            if (pos >= end) return null
            val len0 = data[pos++].toInt() and 0xFF
            val length = if ((len0 and 0x80) == 0) {
                len0
            } else {
                val lenBytes = len0 and 0x7F
                if (lenBytes == 0 || lenBytes > 4 || pos + lenBytes > end) return null
                var len = 0
                repeat(lenBytes) {
                    len = (len shl 8) or (data[pos++].toInt() and 0xFF)
                }
                len
            }

            if (length < 0 || pos + length > end) return null
            val valueStart = pos
            val valueEnd = pos + length
            pos = valueEnd
            return DerElement(tagClass, constructed, tagNum, data, valueStart, valueEnd)
        }
    }

    private class DerElement(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNum: Int,
        val buffer: ByteArray,
        val start: Int,
        val end: Int
    ) {
        fun children(): List<DerElement> {
            val cursor = DerCursor(buffer, start, end)
            val list = mutableListOf<DerElement>()
            while (cursor.hasRemaining()) {
                val el = cursor.readElement() ?: break
                list.add(el)
            }
            return list
        }

        fun asInt(): Int {
            var value = 0
            for (i in start until end) {
                value = (value shl 8) or (buffer[i].toInt() and 0xFF)
            }
            return value
        }

        fun asBoolean(): Boolean = start < end && buffer[start].toInt() != 0

        fun asBytes(): ByteArray = buffer.copyOfRange(start, end)
    }

    fun parseExtensionValue(
        extensionBytes: ByteArray,
        expectedChallenge: ByteArray? = null
    ): ParsedAttestation? {
        return runCatching {
            val outer = DerCursor(extensionBytes, 0, extensionBytes.size).readElement() ?: return null
            // X509Certificate.getExtensionValue wraps extension bytes in an OCTET STRING (tag 0x04)
            val keyDescEl = if (outer.tagClass == 0 && outer.tagNum == 4) {
                DerCursor(outer.buffer, outer.start, outer.end).readElement() ?: return null
            } else {
                outer
            }

            if (keyDescEl.tagClass != 0 || keyDescEl.tagNum != 16) return null // SEQUENCE
            val fields = keyDescEl.children()
            if (fields.size < 8) return null

            val attVersion = fields[0].asInt()
            val attSecLevel = SecurityLevel.fromCode(fields[1].asInt())
            val kmVersion = fields[2].asInt()
            val kmSecLevel = SecurityLevel.fromCode(fields[3].asInt())
            val challengeBytes = fields[4].asBytes()
            val challengeMatches = expectedChallenge?.contentEquals(challengeBytes)

            val softwareAuths = parseAuthorizationList(fields[6])
            val teeAuths = parseAuthorizationList(fields[7])

            val rootOfTrust = teeAuths.rootOfTrust ?: softwareAuths.rootOfTrust
            val osVersion = teeAuths.osVersion ?: softwareAuths.osVersion
            val osPatchLevel = teeAuths.osPatchLevel ?: softwareAuths.osPatchLevel

            ParsedAttestation(
                attestationVersion = attVersion,
                attestationSecurityLevel = attSecLevel,
                keymasterVersion = kmVersion,
                keymasterSecurityLevel = kmSecLevel,
                challengeMatches = challengeMatches,
                rootOfTrust = rootOfTrust,
                osVersion = osVersion,
                osPatchLevel = osPatchLevel
            )
        }.getOrNull()
    }

    private data class AuthListData(
        val rootOfTrust: RootOfTrust? = null,
        val osVersion: Int? = null,
        val osPatchLevel: Int? = null
    )

    private fun parseAuthorizationList(seq: DerElement): AuthListData {
        var rootOfTrust: RootOfTrust? = null
        var osVersion: Int? = null
        var osPatchLevel: Int? = null

        for (entry in seq.children()) {
            if (entry.tagClass != 2) continue // context-specific
            val inner = entry.children().firstOrNull() ?: continue
            when (entry.tagNum) {
                704 -> rootOfTrust = parseRootOfTrust(inner)
                705 -> osVersion = inner.asInt()
                706 -> osPatchLevel = inner.asInt()
            }
        }
        return AuthListData(rootOfTrust, osVersion, osPatchLevel)
    }

    private fun parseRootOfTrust(seq: DerElement): RootOfTrust? {
        val items = seq.children()
        if (items.size < 3) return null
        val bootKeyHex = items[0].asBytes().joinToString("") { "%02x".format(it) }
        val locked = items[1].asBoolean()
        val bootState = VerifiedBootState.fromCode(items[2].asInt())
        val bootHashHex = items.getOrNull(3)?.asBytes()?.joinToString("") { "%02x".format(it) }
        return RootOfTrust(
            verifiedBootKeyHex = bootKeyHex,
            deviceLocked = locked,
            verifiedBootState = bootState,
            verifiedBootHashHex = bootHashHex
        )
    }
}
