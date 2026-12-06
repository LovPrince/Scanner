package com.tamperaudit.detectors

import android.content.Context
import android.os.Build
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus

object NativeTamperDetector {

    data class IsolatedSnapshot(
        val libraryLoaded: Boolean,
        val findings: List<String>,
        val props: List<String>,
        val tracerPid: Int
    )

    private val libraryLoaded: Boolean by lazy {
        runCatching {
            System.loadLibrary("tamperaudit_native")
            true
        }.getOrDefault(false)
    }

    private val HMA_PROBE_PACKAGES = arrayOf(
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "io.github.lsposed.manager",
        "org.lsposed.manager",
        "com.tsng.hidemyapplist",
        "com.rtk.gameguardian",
        "com.chelpus.lackypatch"
    )

    private external fun nativeCheckRootPaths(): Array<String>
    private external fun nativeScanProcMaps(): Array<String>
    private external fun nativeCheckLibcHooks(): Array<String>
    private external fun nativeScanMountInfo(): Array<String>
    private external fun nativeCheckStealthAndSepolicy(): Array<String>
    private external fun nativeCheckProcFdAndEnv(): Array<String>
    private external fun nativeCheckHiddenAppData(packageNames: Array<String>): Array<String>
    private external fun nativeGetTracerPid(): Int
    private external fun nativeReadSystemProps(): Array<String>
    private external fun nativeCheckFridaPorts(): IntArray

    fun collectIsolatedSnapshot(): IsolatedSnapshot {
        if (!libraryLoaded) {
            return IsolatedSnapshot(false, emptyList(), emptyList(), -1)
        }
        val findings = buildList {
            addAll(runCatching { nativeScanProcMaps().toList() }.getOrDefault(emptyList())
                .filter { !it.startsWith("RWX:") })
            addAll(runCatching { nativeCheckLibcHooks().toList() }.getOrDefault(emptyList()))
            addAll(runCatching { nativeScanMountInfo().toList() }.getOrDefault(emptyList()))
            addAll(runCatching { nativeCheckProcFdAndEnv().toList() }.getOrDefault(emptyList()))
        }
        val props = runCatching { nativeReadSystemProps().toList() }.getOrDefault(emptyList())
        val tracer = runCatching { nativeGetTracerPid() }.getOrDefault(-1)
        return IsolatedSnapshot(true, findings, props, tracer)
    }

    fun run(context: Context): List<CheckResult> = buildList {
        if (!libraryLoaded) {
            add(CheckResult(
                id = "native_jni_status",
                name = "Native C++ Syscall Engine",
                category = CheckCategory.SYSTEM_INTEGRITY,
                source = "Native JNI (libtamperaudit_native.so)",
                status = CheckStatus.UNSUPPORTED,
                detail = "Native library failed to load"
            ))
            return@buildList
        }

        // 1. Direct syscall faccessat root/tamper paths
        val rootPaths = runCatching { nativeCheckRootPaths().toList() }.getOrDefault(emptyList())
        add(CheckResult(
            id = "native_syscall_root_paths",
            name = "Native Syscall Root Paths",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "Native C++ (SYS_faccessat)",
            status = if (rootPaths.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (rootPaths.isEmpty()) "No su/magisk/ksu paths via raw syscall" else "${rootPaths.size} path(s) accessible via raw syscall",
            findings = rootPaths
        ))

        // 2. Direct syscall /proc/self/maps scan (hooks, anonymous rwxp, memfd, deleted .so, duplicate libc)
        val mapEntries = runCatching { nativeScanProcMaps().toList() }.getOrDefault(emptyList())
        val criticalMapHits = mapEntries.filter { !it.startsWith("RWX:") }
        val rwxHits = mapEntries.filter { it.startsWith("RWX:") }.map { it.removePrefix("RWX:") }
        add(CheckResult(
            id = "native_syscall_proc_maps",
            name = "Native Syscall Memory & Unlinked Libs",
            category = CheckCategory.HOOK_INJECTION,
            source = "Native C++ (SYS_openat)",
            status = when {
                criticalMapHits.isNotEmpty() -> CheckStatus.FAIL
                rwxHits.isNotEmpty() -> CheckStatus.WARN
                else -> CheckStatus.PASS
            },
            detail = when {
                criticalMapHits.isNotEmpty() -> "${criticalMapHits.size} hook/memfd/deleted-lib anomaly(ies)"
                rwxHits.isNotEmpty() -> "${rwxHits.size} anonymous rwxp page(s) in native maps"
                else -> "Clean native /proc/self/maps scan"
            },
            findings = (criticalMapHits + rwxHits).take(15)
        ))

        // 3. libc.so inline-hook & dlsym/PLT-GOT integrity check
        val libcHooks = runCatching { nativeCheckLibcHooks().toList() }.getOrDefault(emptyList())
        add(CheckResult(
            id = "native_libc_inline_hooks",
            name = "libc Inline & PLT/GOT Hooks",
            category = CheckCategory.HOOK_INJECTION,
            source = "Native C++ (Hunter / Native Test)",
            status = if (libcHooks.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (libcHooks.isEmpty()) "No libc symbol redirection or prologue trampolines" else "${libcHooks.size} libc hook(s) detected",
            findings = libcHooks
        ))

        // 4. Native /proc/self/mountinfo & mounts discrepancy check
        val mountFindings = runCatching { nativeScanMountInfo().toList() }.getOrDefault(emptyList())
        add(CheckResult(
            id = "native_mountinfo_audit",
            name = "Native /proc/self/mountinfo Audit",
            category = CheckCategory.MOUNT_MEMORY,
            source = "Native C++ (Duck / Hunter Mount)",
            status = if (mountFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (mountFindings.isEmpty()) "No suspicious mountinfo entries or discrepancies" else "${mountFindings.size} mount anomaly(ies) in mountinfo",
            findings = mountFindings.take(15)
        ))

        // 5. Stealth syscall errno discrepancies & Dirty Sepolicy probes
        val stealthAndPolicy = runCatching { nativeCheckStealthAndSepolicy().toList() }.getOrDefault(emptyList())
        val errnoHits = stealthAndPolicy.filter { it.startsWith("ERRNO:") }
        val sepolicyHits = stealthAndPolicy.filter { it.startsWith("SEPOLICY_") }

        add(CheckResult(
            id = "native_syscall_errno_stealth",
            name = "Syscall Errno Discrepancy (SUSFS)",
            category = CheckCategory.ROOT_ARTIFACTS,
            source = "Native C++ (KKND / Native Test)",
            status = if (errnoHits.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (errnoHits.isEmpty()) "No faccessat/fstatat/openat errno spoofing" else "${errnoHits.size} syscall errno discrepancy(ies)",
            findings = errnoHits
        ))

        add(CheckResult(
            id = "native_dirty_sepolicy",
            name = "Dirty SELinux Policy Probes",
            category = CheckCategory.SELINUX,
            source = "Native C++ (Dirty Sepolicy)",
            status = if (sepolicyHits.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (sepolicyHits.isEmpty()) "Restricted paths denied; sepolicy protected" else "${sepolicyHits.size} dirty sepolicy indicator(s)",
            findings = sepolicyHits
        ))

        // 6. Native /proc/self/fd & getenv() injection audit
        val fdEnvHits = runCatching { nativeCheckProcFdAndEnv().toList() }.getOrDefault(emptyList())
        add(CheckResult(
            id = "native_fd_and_env",
            name = "Native Open FDs & Linker Env",
            category = CheckCategory.MOUNT_MEMORY,
            source = "Native C++ (Hunter /proc/self/fd)",
            status = if (fdEnvHits.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (fdEnvHits.isEmpty()) "No suspicious open FDs or LD_PRELOAD/CLASSPATH" else "${fdEnvHits.size} suspicious FD/env handle(s)",
            findings = fdEnvHits
        ))

        // 7. Hide My Applist side-channel probe (/data/data errno vs PackageManager)
        val diskPresentPkgs = runCatching { nativeCheckHiddenAppData(HMA_PROBE_PACKAGES).toList() }
            .getOrDefault(emptyList())
        val hiddenPkgs = diskPresentPkgs.filter { pkg -> !DetectorUtils.isPackageInstalled(context, pkg) }
        add(CheckResult(
            id = "native_hma_side_channel",
            name = "Hidden App List Probe (HMA)",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Native C++ (Hunter / Ruru)",
            status = if (hiddenPkgs.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (hiddenPkgs.isEmpty()) "No PackageManager vs /data/data discrepancies" else "${hiddenPkgs.size} hidden app(s) detected on disk!",
            findings = hiddenPkgs.map { "$it hidden from PackageManager" }
        ))

        // 8. Direct syscall TracerPid check
        val tracerPid = runCatching { nativeGetTracerPid() }.getOrDefault(-1)
        add(CheckResult(
            id = "native_syscall_tracer_pid",
            name = "Native Syscall TracerPid",
            category = CheckCategory.HOOK_INJECTION,
            source = "Native C++ (SYS_openat)",
            status = when {
                tracerPid < 0 -> CheckStatus.UNSUPPORTED
                tracerPid > 0 -> CheckStatus.FAIL
                else -> CheckStatus.PASS
            },
            detail = when {
                tracerPid < 0 -> "Could not read /proc/self/status natively"
                tracerPid > 0 -> "Debugger attached! Native TracerPid=$tracerPid"
                else -> "TracerPid=0 (native syscall)"
            }
        ))

        // 9. Native __system_property_get cross-check vs Java Build/SystemProperties
        val rawProps = runCatching { nativeReadSystemProps().toList() }.getOrDefault(emptyList())
        val propMap = rawProps.associate { entry ->
            val idx = entry.indexOf('=')
            if (idx > 0) entry.substring(0, idx) to entry.substring(idx + 1) else entry to ""
        }
        val crossFindings = buildList {
            val nativeFp = propMap["ro.build.fingerprint"]
            if (!nativeFp.isNullOrEmpty() && nativeFp != Build.FINGERPRINT) {
                add("Build.FINGERPRINT mismatch vs native __system_property_get ($nativeFp)")
            }
            val nativeModel = propMap["ro.product.model"]
            if (!nativeModel.isNullOrEmpty() && nativeModel != Build.MODEL) {
                add("Build.MODEL mismatch vs native __system_property_get ($nativeModel)")
            }
            val javaBoot = DetectorUtils.readProp("ro.boot.verifiedbootstate")
            val nativeBoot = propMap["ro.boot.verifiedbootstate"]
            if (!nativeBoot.isNullOrEmpty() && javaBoot.isNotEmpty() && nativeBoot != javaBoot) {
                add("ro.boot.verifiedbootstate hooked in Java ($javaBoot vs native $nativeBoot)")
            }
            if (propMap["ro.debuggable"] == "1") add("ro.debuggable=1")
            if (propMap["ro.secure"] == "0") add("ro.secure=0")
            if (propMap["ro.boot.selinux"] == "permissive") add("ro.boot.selinux=permissive")
            if (propMap["ro.kernel.qemu"] == "1") add("ro.kernel.qemu=1")
        }
        add(CheckResult(
            id = "native_sysprops_crosscheck",
            name = "Native SystemProperties Cross-Check",
            category = CheckCategory.SYSTEM_INTEGRITY,
            source = "Native C++ (__system_property_get)",
            status = if (crossFindings.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (crossFindings.isEmpty()) {
                "Native properties match Java layer (${propMap.size} props)"
            } else {
                "${crossFindings.size} discrepancy/dangerous prop(s) in native layer"
            },
            findings = crossFindings
        ))

        // 10. Native Frida socket probe
        val openPorts = runCatching { nativeCheckFridaPorts().toList() }.getOrDefault(emptyList())
        add(CheckResult(
            id = "native_frida_socket",
            name = "Native Frida Socket Probe",
            category = CheckCategory.HOOK_INJECTION,
            source = "Native C++ (POSIX connect)",
            status = if (openPorts.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (openPorts.isEmpty()) "Frida ports closed (native socket)" else "Open port(s): ${openPorts.joinToString()}",
            findings = openPorts.map { "127.0.0.1:$it open" }
        ))
    }
}
