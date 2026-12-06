package com.tamperaudit.detectors

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import java.io.File
import java.security.MessageDigest

object PlayIntegrityDetector {

    private val PIF_PROPS = listOf(
        "ro.build.pif",
        "persist.sys.pihooks",
        "persist.sys.pihooks.disable",
        "ro.product.first_api_level.pif"
    )

    private val INTEGRITY_BYPASS_PATHS = listOf(
        "/data/adb/modules/playintegrityfix",
        "/data/adb/modules/tricky_store",
        "/data/adb/tricky_store",
        "/data/adb/pif.json",
        "/data/adb/modules/playcurl"
    )

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. Play Integrity Fix / TrickyStore spoof indicators
        val pifFindings = buildList {
            PIF_PROPS.forEach { prop ->
                val v = DetectorUtils.readProp(prop)
                if (v.isNotEmpty()) add("$prop = $v")
            }
            INTEGRITY_BYPASS_PATHS.filter { File(it).exists() }.forEach { path ->
                add("Path: $path")
            }
        }
        add(CheckResult(
            id = "play_integrity_fix",
            name = "Play Integrity Bypass Indicators",
            category = CheckCategory.PLAY_INTEGRITY,
            source = "Duck Play Integrity Fix",
            status = if (pifFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (pifFindings.isEmpty()) "No PIF / TrickyStore bypass artifacts" else "${pifFindings.size} bypass indicator(s) found",
            findings = pifFindings
        ))

        // 2. Google Play Services & microG status
        val hasGms = DetectorUtils.isPackageInstalled(context, "com.google.android.gms")
        val hasVending = DetectorUtils.isPackageInstalled(context, "com.android.vending")
        val hasMicroG = DetectorUtils.isPackageInstalled(context, "org.microg.gms.droidguard") ||
            DetectorUtils.isPackageInstalled(context, "com.google.android.gms.policy_sidecar_aps")
        add(CheckResult(
            id = "gms_environment",
            name = "Google Play Services Environment",
            category = CheckCategory.PLAY_INTEGRITY,
            source = "Play Integrity",
            status = when {
                hasMicroG -> CheckStatus.WARN
                hasGms && hasVending -> CheckStatus.PASS
                else -> CheckStatus.WARN
            },
            detail = "GMS=$hasGms, PlayStore=$hasVending, microG=$hasMicroG"
        ))

        // 3. Self APK signing certificate SHA-256
        val sigHashes = getOwnSignatureSha256(context)
        add(CheckResult(
            id = "apk_signature",
            name = "APK Signing Certificate",
            category = CheckCategory.PLAY_INTEGRITY,
            source = "Tamper Protection",
            status = if (sigHashes.isNotEmpty()) CheckStatus.PASS else CheckStatus.UNSUPPORTED,
            detail = if (sigHashes.isNotEmpty()) "SHA-256: ${sigHashes.first()}" else "Could not read APK signature",
            findings = sigHashes
        ))
    }

    @Suppress("DEPRECATION")
    private fun getOwnSignatureSha256(context: Context): List<String> {
        return runCatching {
            val pm = context.packageManager
            val pkgName = context.packageName
            val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(pkgName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return emptyList()
                if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
            } else {
                val info = pm.getPackageInfo(pkgName, PackageManager.GET_SIGNATURES)
                info.signatures
            } ?: return emptyList()

            sigs.map { sig ->
                val digest = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
                digest.joinToString(":") { "%02X".format(it) }
            }
        }.getOrDefault(emptyList())
    }
}
