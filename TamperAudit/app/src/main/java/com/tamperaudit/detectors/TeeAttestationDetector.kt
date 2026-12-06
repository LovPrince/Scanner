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
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

object TeeAttestationDetector {

    private const val KEY_ALIAS = "tamperaudit_tee_probe"
    private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    fun run(): List<CheckResult> = buildList {
        val keyStore = runCatching {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        }.getOrNull()

        if (keyStore == null) {
            add(CheckResult(
                id = "tee_hardware_backing",
                name = "Hardware Keystore Backing",
                category = CheckCategory.TEE_ATTESTATION,
                source = "Android Keystore",
                status = CheckStatus.UNSUPPORTED,
                detail = "AndroidKeyStore unavailable"
            ))
            add(CheckResult(
                id = "tee_attestation_chain",
                name = "Key Attestation Certificate Chain",
                category = CheckCategory.TEE_ATTESTATION,
                source = "TEE Attestation",
                status = CheckStatus.UNSUPPORTED,
                detail = "AndroidKeyStore unavailable"
            ))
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
            add(CheckResult(
                id = "tee_hardware_backing",
                name = "Hardware Keystore Backing",
                category = CheckCategory.TEE_ATTESTATION,
                source = "Android Keystore",
                status = CheckStatus.UNSUPPORTED,
                detail = "Could not generate Keystore probe key"
            ))
            add(CheckResult(
                id = "tee_attestation_chain",
                name = "Key Attestation Certificate Chain",
                category = CheckCategory.TEE_ATTESTATION,
                source = "TEE Attestation",
                status = CheckStatus.UNSUPPORTED,
                detail = "Key generation unsupported"
            ))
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
                add(CheckResult(
                    id = "tee_hardware_backing",
                    name = "Hardware Keystore Backing",
                    category = CheckCategory.TEE_ATTESTATION,
                    source = "Android Keystore",
                    status = CheckStatus.UNSUPPORTED,
                    detail = "KeyInfo unavailable"
                ))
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
            } else {
                val leaf = chain.first()
                val hasAttestationExt = leaf.getExtensionValue(ATTESTATION_OID) != null
                val rootSubject = chain.last().subjectX500Principal.name
                val chainSummaries = chain.mapIndexed { idx, cert ->
                    "[$idx] ${cert.subjectX500Principal.name}"
                }
                add(CheckResult(
                    id = "tee_attestation_chain",
                    name = "Key Attestation Certificate Chain",
                    category = CheckCategory.TEE_ATTESTATION,
                    source = "TEE Attestation",
                    status = if (hasAttestationExt && chain.size >= 2) CheckStatus.PASS else CheckStatus.WARN,
                    detail = "Chain length=${chain.size}, attestationExt=$hasAttestationExt\nRoot: $rootSubject",
                    findings = chainSummaries
                ))
            }
        } finally {
            runCatching { keyStore.deleteEntry(KEY_ALIAS) }
        }
    }

    private fun generateProbeKey(withAttestation: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (withAttestation) {
            builder.setAttestationChallenge("tamperaudit_probe".toByteArray())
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
