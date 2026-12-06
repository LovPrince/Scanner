package com.tamperaudit.model

object RemediationGuide {

    private val TIPS_BY_ID = mapOf(
        "su_binary" to "Root su binaries were found on the filesystem. Unroot the device or flash stock firmware to restore integrity.",
        "root_packages" to "A root manager app is installed. Uninstall it and unroot if you require banking or enterprise app compliance.",
        "native_syscall_root_paths" to "Root or Magisk/KernelSU/APatch directories are accessible from the app sandbox.",
        "native_syscall_errno_stealth" to "Filesystem syscalls return conflicting errors, indicating kernel-level root hiding (e.g., SUSFS).",
        "xposed_packages" to "Xposed/LSPosed hooking framework detected. Uninstall the framework and reboot.",
        "injected_libs" to "Hooking/instrumentation libraries are loaded inside this app's memory space.",
        "native_libc_inline_hooks" to "System C library (libc.so) functions appear hooked in memory, indicating runtime injection.",
        "frida_port" to "A Frida server is listening locally. Stop frida-server on the device.",
        "usb_debugging" to "Disable USB Debugging in Settings > Developer options when not actively debugging.",
        "wireless_adb" to "Disable Wireless Debugging in Settings > Developer options to prevent local/network shell access.",
        "developer_options" to "Turn off Developer options in Settings if you want a consumer-locked device state.",
        "bootloader_state" to "The bootloader is unlocked. Relocking it (which wipes device data) restores Verified Boot.",
        "selinux_mode" to "SELinux is permissive instead of enforcing, weakening Android app isolation.",
        "native_dirty_sepolicy" to "Restricted system files were accessible or policy rules appear modified.",
        "device_lock_screen" to "Set a screen lock PIN, pattern, password, or biometric in Settings > Security.",
        "device_encryption" to "Device storage reports unencrypted. Enable full-disk/file-based encryption or flash stock.",
        "play_integrity_fix" to "Play Integrity spoofing modules or properties were detected on this device.",
        "tee_root_of_trust" to "Hardware key attestation reports an unlocked bootloader, unverified boot, or spoof mismatch.",
        "dangerous_apps" to "Tamper, cheat, or packet-interception apps are installed. Remove them if testing clean compliance.",
        "native_hma_side_channel" to "App directories exist on disk while hidden from PackageManager (Hide My Applist detected).",
        "emulator_props" to "Device properties match an Android emulator or virtualized environment."
    )

    fun forCheck(result: CheckResult): String {
        if (result.remediation.isNotBlank()) return result.remediation
        return TIPS_BY_ID[result.id].orEmpty()
    }
}
