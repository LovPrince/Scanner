package com.tamperaudit.detectors

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

object IsolatedProcessDetector {

    suspend fun run(context: Context): List<CheckResult> {
        val appContext = context.applicationContext
        val bundle = withTimeoutOrNull(4000L) {
            queryIsolatedService(appContext)
        }

        if (bundle == null) {
            return listOf(
                CheckResult(
                    id = "isolated_process_tamper",
                    name = "Isolated Process Tamper Scan",
                    category = CheckCategory.HOOK_INJECTION,
                    source = "Hunter / Momo Isolated Process",
                    status = CheckStatus.UNSUPPORTED,
                    detail = "Isolated audit service timed out or failed to bind"
                )
            )
        }

        val isoUid = bundle.getInt(IsolatedAuditService.KEY_UID, -1)
        val libLoaded = bundle.getBoolean(IsolatedAuditService.KEY_LIB_LOADED, false)
        val findings = bundle.getStringArrayList(IsolatedAuditService.KEY_FINDINGS).orEmpty()
        val isoPropsRaw = bundle.getStringArrayList(IsolatedAuditService.KEY_PROPS).orEmpty()
        val tracerPid = bundle.getInt(IsolatedAuditService.KEY_TRACER_PID, 0)

        val allFindings = buildList {
            addAll(findings)
            if (tracerPid > 0) add("Isolated process TracerPid=$tracerPid")
        }

        val tamperCheck = CheckResult(
            id = "isolated_process_tamper",
            name = "Isolated Process Tamper Scan",
            category = CheckCategory.HOOK_INJECTION,
            source = "Hunter / Momo Isolated Process",
            status = when {
                !libLoaded -> CheckStatus.UNSUPPORTED
                allFindings.isNotEmpty() -> CheckStatus.FAIL
                else -> CheckStatus.PASS
            },
            detail = if (!libLoaded) {
                "Native library not loaded in isolated UID=$isoUid"
            } else if (allFindings.isEmpty()) {
                "Clean scan inside isolated UID=$isoUid"
            } else {
                "${allFindings.size} anomaly(ies) detected inside isolated UID=$isoUid"
            },
            findings = allFindings.take(15),
            remediation = "Global Zygisk/Xposed/mount hooks leaked into Android's isolated sandbox. Disable root/hooking modules and reboot."
        )

        val isoPropMap = isoPropsRaw.associate { entry ->
            val idx = entry.indexOf('=')
            if (idx > 0) entry.substring(0, idx) to entry.substring(idx + 1) else entry to ""
        }
        val crossFindings = buildList {
            val isoFp = isoPropMap["ro.build.fingerprint"]
            if (!isoFp.isNullOrEmpty() && isoFp != Build.FINGERPRINT) {
                add("Build.FINGERPRINT (${Build.FINGERPRINT}) != isolated ($isoFp)")
            }
            val isoModel = isoPropMap["ro.product.model"]
            if (!isoModel.isNullOrEmpty() && isoModel != Build.MODEL) {
                add("Build.MODEL (${Build.MODEL}) != isolated ($isoModel)")
            }
            val mainBoot = DetectorUtils.readProp("ro.boot.verifiedbootstate")
            val isoBoot = isoPropMap["ro.boot.verifiedbootstate"]
            if (!isoBoot.isNullOrEmpty() && mainBoot.isNotEmpty() && isoBoot != mainBoot) {
                add("ro.boot.verifiedbootstate spoofed in main process ($mainBoot vs isolated $isoBoot)")
            }
        }

        val propsCheck = CheckResult(
            id = "isolated_props_crosscheck",
            name = "Isolated vs Main Process Props",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "Momo / Native Test IPC",
            status = if (crossFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (crossFindings.isEmpty()) {
                "Main process matches isolated UID=$isoUid (${isoPropMap.size} props)"
            } else {
                "${crossFindings.size} per-app property spoof discrepancy(ies)"
            },
            findings = crossFindings,
            remediation = "A per-app spoofing module (PIF/Xposed/Magisk) is altering properties in the main app process."
        )

        return listOf(tamperCheck, propsCheck)
    }

    private suspend fun queryIsolatedService(context: Context): Bundle? =
        suspendCancellableCoroutine { cont ->
            var unbound = false
            lateinit var connection: ServiceConnection

            fun safeUnbind() {
                if (!unbound) {
                    unbound = true
                    runCatching { context.unbindService(connection) }
                }
            }

            val replyHandler = object : Handler(Looper.getMainLooper()) {
                override fun handleMessage(msg: Message) {
                    if (msg.what == IsolatedAuditService.MSG_AUDIT_RESULT) {
                        safeUnbind()
                        if (cont.isActive) {
                            cont.resume(msg.data)
                        }
                    }
                }
            }
            val replyMessenger = Messenger(replyHandler)

            connection = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                    runCatching {
                        val remote = Messenger(service)
                        val msg = Message.obtain(null, IsolatedAuditService.MSG_RUN_AUDIT).apply {
                            replyTo = replyMessenger
                        }
                        remote.send(msg)
                    }.onFailure {
                        safeUnbind()
                        if (cont.isActive) cont.resume(null)
                    }
                }

                override fun onServiceDisconnected(name: ComponentName?) {
                    safeUnbind()
                    if (cont.isActive) cont.resume(null)
                }
            }

            cont.invokeOnCancellation { safeUnbind() }

            val intent = Intent(context, IsolatedAuditService::class.java)
            val bound = runCatching {
                context.bindService(intent, connection, Context.BIND_AUTO_CREATE)
            }.getOrDefault(false)

            if (!bound) {
                safeUnbind()
                if (cont.isActive) cont.resume(null)
            }
        }
}
