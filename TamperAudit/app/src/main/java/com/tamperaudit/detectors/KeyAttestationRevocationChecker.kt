package com.tamperaudit.detectors

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.cert.X509Certificate

object KeyAttestationRevocationChecker {

    private const val STATUS_URL = "https://android.googleapis.com/attestation/status"

    data class RevokedCert(
        val serialHex: String,
        val status: String,
        val reason: String
    )

    sealed class CrlCheckOutcome {
        data class Checked(val totalEntries: Int, val revokedMatches: List<RevokedCert>) : CrlCheckOutcome()
        data class Unavailable(val error: String) : CrlCheckOutcome()
    }

    fun checkChain(chain: List<X509Certificate>): CrlCheckOutcome {
        val serials = chain.map { it.serialNumber.toString(16).lowercase() }
        val json = fetchStatusJson()
            ?: return CrlCheckOutcome.Unavailable("Google CRL unreachable (offline or timeout)")
        return runCatching {
            val root = JSONObject(json)
            val entries = root.optJSONObject("entries")
            val total = entries?.length() ?: 0
            val matches = findRevokedSerials(json, serials)
            CrlCheckOutcome.Checked(totalEntries = total, revokedMatches = matches)
        }.getOrElse {
            CrlCheckOutcome.Unavailable("Failed to parse Google CRL response")
        }
    }

    internal fun findRevokedSerials(statusJson: String, serialNumbersHex: List<String>): List<RevokedCert> {
        val root = JSONObject(statusJson)
        val entries = root.optJSONObject("entries") ?: return emptyList()
        val matches = mutableListOf<RevokedCert>()
        for (rawSerial in serialNumbersHex) {
            val normalized = rawSerial.trimStart('0').ifEmpty { "0" }.lowercase()
            val entry = entries.optJSONObject(normalized) ?: continue
            val status = entry.optString("status", "UNKNOWN")
            val reason = entry.optString("reason", "UNSPECIFIED")
            if (status.equals("REVOKED", ignoreCase = true) ||
                status.equals("SUSPENDED", ignoreCase = true)
            ) {
                matches.add(RevokedCert(normalized, status, reason))
            }
        }
        return matches
    }

    private fun fetchStatusJson(): String? = runCatching {
        val conn = (URL(STATUS_URL).openConnection() as HttpURLConnection).apply {
            connectTimeout = 3000
            readTimeout = 3000
            requestMethod = "GET"
            setRequestProperty("Accept", "application/json")
        }
        try {
            if (conn.responseCode in 200..299) {
                conn.inputStream.bufferedReader().use { it.readText() }
            } else {
                null
            }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()
}
