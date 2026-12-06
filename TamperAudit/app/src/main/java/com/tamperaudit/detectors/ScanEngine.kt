package com.tamperaudit.detectors

import android.content.Context
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import com.tamperaudit.model.RiskSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

object ScanEngine {

    suspend fun runAll(context: Context): List<CheckResult> = withContext(Dispatchers.IO) {
        coroutineScope {
            val root = async { RootArtifactsDetector.run(context) }
            val hook = async { HookInjectionDetector.run(context) }
            val adb = async { AdbShellDetector.run(context) }
            val boot = async { BootloaderRomDetector.run() }
            val selinux = async { SelinuxDetector.run() }
            val sys = async { SystemIntegrityDetector.run(context) }
            val mount = async { MountMemoryDetector.run() }
            val tee = async { TeeAttestationDetector.run() }
            val play = async { PlayIntegrityDetector.run(context) }
            val apps = async { DangerousAppsDetector.run(context) }
            val virt = async { VirtualizationDetector.run(context) }
            val native = async { NativeTamperDetector.run(context) }
            val isolated = async { IsolatedProcessDetector.run(context) }

            root.await() +
                hook.await() +
                adb.await() +
                boot.await() +
                selinux.await() +
                sys.await() +
                mount.await() +
                tee.await() +
                play.await() +
                apps.await() +
                virt.await() +
                native.await() +
                isolated.await()
        }
    }

    fun buildSummary(results: List<CheckResult>): RiskSummary {
        return RiskSummary(
            totalChecks = results.size,
            passed = results.count { it.status == CheckStatus.PASS },
            warned = results.count { it.status == CheckStatus.WARN },
            failed = results.count { it.status == CheckStatus.FAIL },
            unsupported = results.count { it.status == CheckStatus.UNSUPPORTED }
        )
    }
}
