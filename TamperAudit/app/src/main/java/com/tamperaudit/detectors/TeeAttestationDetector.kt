package com.tamperaudit.detectors

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

object TeeAttestationDetector {

    private const val KEY_ALIAS = "tamperaudit_tee_probe"
    private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    private val PROBE_CHALLENGE = "tamperaudit_probe".toByteArray()

    fun run(): List<CheckResult> = buildList {
        val keyStore = runCatching {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        }.getOrNull()

        if (keyStore == null) {
            add(unsupportedResult("tee_hardware_backing", "Hardware Keystore Backing", "Android Keystore", "AndroidKeyStore unavailable"))
            add(unsupportedResult("tee_attestation_chain", "Key Attestation Certificate Chain", "TEE Attestation", "AndroidKeyStore unavailable"))
            add(unsupportedResult("tee_root_of_trust", "Hardware Root of Trust (ASN.1)", "TEE Key Attestation", "AndroidKeyStore unavailable"))
            return@buildList
        }

        var attestationSupported = true
        val generated = runCatching {
            generateProbeKey(withAttestation = true)
        }.recoverCatching {
            attestationSupported = false
            generateProbeKey(withAttestation = false)
        }.isSuccess

        if (!generated) {
            add(unsupportedResult("tee_hardware_backing", "Hardware Keystore Backing", "Android Keystore", "Could not generate Keystore probe key"))
            add(unsupportedResult("tee_attestation_chain", "Key Attestation Certificate Chain", "TEE Attestation", "Key generation unsupported"))
            add(unsupportedResult("tee_root_of_trust", "Hardware Root of Trust (ASN.1)", "TEE Key Attestation", "Key generation unsupported"))
            return@buildList
        }

        try {
            // 1. Hardware backing / security level check
            val privateKey = keyStore.getKey(KEY_ALIAS, null)
            val keyInfo = runCatching {
                val factory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
                factory.getKeySpec(privateKey, KeyInfo::class.java)
            }.getOrNull()

            if (keyInfo == null) {
                add(unsupportedResult("tee_hardware_backing", "Hardware Keystore Backing", "Android Keystore", "KeyInfo unavailable"))
            } else {
                val (status, detail) = evaluateSecurityLevel(keyInfo)
                add(CheckResult(
                    id = "tee_hardware_backing",
                    name = "Hardware Keystore Backing",
                    category = CheckCategory.TEE_ATTESTATION,
                    source = "Android Keystore",
                    status = status,
                    detail = detail
                ))
            }

            // 2. Certificate chain & attestation extension presence
            val chain = runCatching {
                keyStore.getCertificateChain(KEY_ALIAS)?.filterIsInstance<X509Certificate>().orEmpty()
            }.getOrDefault(emptyList())

            if (!attestationSupported || chain.isEmpty()) {
                add(CheckResult(
                    id = "tee_attestation_chain",
                    name = "Key Attestation Certificate Chain",
                    category = CheckCategory.TEE_ATTESTATION,
                    source = "TEE Attestation",
                    status = CheckStatus.WARN,
                    detail = "Key attestation unsupported or empty chain (common on emulators/broken TEE)"
                ))
                add(unsupportedResult(
                    "tee_root_of_trust",
                    "Hardware Root of Trust (ASN.1)",
                    "TEE Key Attestation",
                    "No attestation certificate available"
                ))
            } else {
                val leaf = chain.first()
                val extBytes = leaf.getExtensionValue(ATTESTATION_OID)
                val rootCert = chain.last()
                val rootSubject = rootCert.subjectX500Principal.name
                val rootSha256 = runCatching {
                    MessageDigest.getInstance("SHA-256")
                        .digest(rootCert.encoded)
                        .joinToString(":") { "%02X".format(it) }
                }.getOrDefault("unknown")
                val rootSelfSignedOk = runCatching {
                    rootCert.verify(rootCert.publicKey)
                    true
                }.getOrDefault(false)
                val rootValidDates = runCatching {
                    rootCert.checkValidity()
                    true
                }.getOrDefault(false)
                val softwareRoot = rootSubject.contains("Software", ignoreCase = true) ||
                    rootSubject.contains("Emulator", ignoreCase = true)
                val knownGoogleSubject = rootSubject.contains("f92009e853b6b045", ignoreCase = true) ||
                    rootSubject.contains("Google", ignoreCase = true)

                val chainSummaries = chain.mapIndexed { idx, cert ->
                    "[$idx] ${cert.subjectX500Principal.name}"
                } + listOf("Root SHA-256: $rootSha256", "Root valid now: $rootValidDates")

                val chainStatus = when {
                    extBytes == null || chain.size < 2 -> CheckStatus.WARN
                    !rootSelfSignedOk || softwareRoot -> CheckStatus.FAIL
                    !rootValidDates || !knownGoogleSubject -> CheckStatus.WARN
                    else -> CheckStatus.PASS
                }
                add(CheckResult(
                    id = "tee_attestation_chain",
                    name = "Key Attestation Certificate Chain",
                    category = CheckCategory.TEE_ATTESTATION,
                    source = "TEE Attestation",
                    status = chainStatus,
                    detail = "Chain=${chain.size}, selfSigned=$rootSelfSignedOk, validNow=$rootValidDates, googleRoot=$knownGoogleSubject\nRoot: $rootSubject",
                    findings = chainSummaries
                ))

                // 3. Parse ASN.1 KeyDescription & RootOfTrust + cross-check system properties
                val parsed = extBytes?.let { KeyAttestationParser.parseExtensionValue(it, PROBE_CHALLENGE) }
                if (parsed == null) {
                    add(CheckResult(
                        id = "tee_root_of_trust",
                        name = "Hardware Root of Trust (ASN.1)",
                        category = CheckCategory.TEE_ATTESTATION,
                        source = "TEE Key Attestation",
                        status = CheckStatus.WARN,
                        detail = "Attestation extension missing or failed ASN.1 DER parsing"
                    ))
                } else {
                    val rot = parsed.rootOfTrust
                    val sysBootState = DetectorUtils.readProp("ro.boot.verifiedbootstate")
                    val bootMismatch = rot != null && sysBootState == "green" &&
                        rot.verifiedBootState != KeyAttestationParser.VerifiedBootState.VERIFIED
                    val expectedPatchInt = Build.VERSION.SECURITY_PATCH
                        .replace("-", "")
                        .take(6)
                        .toIntOrNull()
                    val patchMismatch = expectedPatchInt != null && parsed.osPatchLevel != null &&
                        parsed.osPatchLevel != expectedPatchInt

                    val rotStatus = when {
                        parsed.challengeMatches == false || bootMismatch -> CheckStatus.FAIL
                        parsed.attestationSecurityLevel == KeyAttestationParser.SecurityLevel.SOFTWARE -> CheckStatus.WARN
                        rot == null -> CheckStatus.WARN
                        !rot.deviceLocked -> CheckStatus.FAIL
                        rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.UNVERIFIED ||
                            rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.FAILED -> CheckStatus.FAIL
                        rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.SELF_SIGNED || patchMismatch -> CheckStatus.WARN
                        else -> CheckStatus.PASS
                    }
                    val details = buildList {
                        add("attestationLevel=${parsed.attestationSecurityLevel?.label ?: "Unknown"}")
                        add("keymasterLevel=${parsed.keymasterSecurityLevel?.label ?: "Unknown"}")
                        if (rot != null) {
                            add("deviceLocked=${rot.deviceLocked}")
                            add("verifiedBoot=${rot.verifiedBootState?.label ?: "Unknown"}")
                            if (bootMismatch) {
                                add("SPOOF: ro.boot.verifiedbootstate=green disagrees with TEE RootOfTrust!")
                            }
                            if (rot.verifiedBootKeyHex.isNotEmpty()) {
                                add("bootKey=${rot.verifiedBootKeyHex.take(16)}...")
                            }
                        } else {
                            add("rootOfTrust=not present")
                        }
                        parsed.osPatchLevel?.let {
                            add("teeOsPatchLevel=$it (build=${Build.VERSION.SECURITY_PATCH})")
                        }
                    }
                    add(CheckResult(
                        id = "tee_root_of_trust",
                        name = "Hardware Root of Trust (ASN.1)",
                        category = CheckCategory.TEE_ATTESTATION,
                        source = "TEE Key Attestation",
                        status = rotStatus,
                        detail = if (rot != null) {
                            "Locked=${rot.deviceLocked}, Boot=${rot.verifiedBootState?.label ?: "Unknown"}, Attest=${parsed.attestationSecurityLevel?.label ?: "Unknown"}"
                        } else {
                            "Attestation level=${parsed.attestationSecurityLevel?.label ?: "Unknown"} (no RootOfTrust)"
                        },
                        findings = details
                    ))
                }

                // 4. Live Google Hardware Keybox Revocation Check (CRL)
                when (val crl = KeyAttestationRevocationChecker.checkChain(chain)) {
                    is KeyAttestationRevocationChecker.CrlCheckOutcome.Checked -> {
                        val revoked = crl.revokedMatches
                        add(CheckResult(
                            id = "tee_keybox_revocation",
                            name = "Google Keybox Revocation (CRL)",
                            category = CheckCategory.TEE_ATTESTATION,
                            source = "Google Attestation Status",
                            status = if (revoked.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
                            detail = if (revoked.isEmpty()) {
                                "No revoked certificates in chain (${crl.totalEntries} CRL entries checked)"
                            } else {
                                "REVOKED/SUSPENDED keybox certificate detected!"
                            },
                            findings = revoked.map { "${it.serialHex}: ${it.status} (${it.reason})" },
                            remediation = "This device's attestation keybox is revoked by Google (common with leaked TrickyStore keyboxes)."
                        ))
                    }
                    is KeyAttestationRevocationChecker.CrlCheckOutcome.Unavailable -> {
                        add(CheckResult(
                            id = "tee_keybox_revocation",
                            name = "Google Keybox Revocation (CRL)",
                            category = CheckCategory.TEE_ATTESTATION,
                            source = "Google Attestation Status",
                            status = CheckStatus.UNSUPPORTED,
                            detail = crl.error
                        ))
                    }
                }
            }
        } finally {
            runCatching { keyStore.deleteEntry(KEY_ALIAS) }
        }
    }

    private fun unsupportedResult(id: String, name: String, source: String, detail: String) =
        CheckResult(
            id = id,
            name = name,
            category = CheckCategory.TEE_ATTESTATION,
            source = source,
            status = CheckStatus.UNSUPPORTED,
            detail = detail
        )

    private fun generateProbeKey(withAttestation: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (withAttestation) {
            builder.setAttestationChallenge(PROBE_CHALLENGE)
        }
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    private fun evaluateSecurityLevel(keyInfo: KeyInfo): Pair<CheckStatus, String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (keyInfo.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                    CheckStatus.PASS to "StrongBox hardware security module"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                    CheckStatus.PASS to "Trusted Execution Environment (TEE)"
                KeyProperties.SECURITY_LEVEL_SOFTWARE ->
                    CheckStatus.WARN to "Software-only Keystore (no TEE backing)"
                else ->
                    CheckStatus.UNSUPPORTED to "Security level code: ${keyInfo.securityLevel}"
            }
        } else {
            @Suppress("DEPRECATION")
            val inHw = keyInfo.isInsideSecureHardware
            if (inHw) {
                CheckStatus.PASS to "Key stored inside secure hardware (TEE)"
            } else {
                CheckStatus.WARN to "Key NOT inside secure hardware (software-backed)"
            }
        }
    }
}
