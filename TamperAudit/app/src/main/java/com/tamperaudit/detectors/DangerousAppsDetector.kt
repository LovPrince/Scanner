package com.tamperaudit.detectors

import android.content.Context
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus

object DangerousAppsDetector {

    // Focused on tamper/cheat/hide/reverse-engineering tools without overlapping Root/Hook detectors
    private val DANGEROUS_PACKAGES = mapOf(
        // Cheat / game hack tools
        "com.zune.gamekiller" to "GameKiller",
        "org.sbtools.gamehack" to "SB Game Hacker",
        "com.rtk.gameguardian" to "GameGuardian",
        "catch_.me_.if_.you_.can_" to "CatchMeIfYouCan",
        "com.chelpus.lackypatch" to "Lucky Patcher",
        "com.dimonvideo.luckypatcher" to "Lucky Patcher",
        "com.android.vending.billing.InAppBillingService.COIN" to "Lucky Patcher Mod",
        // Analysis / MITM / hooking tools
        "com.saurik.substrate" to "Cydia Substrate",
        "mobi.meow.android.hooker" to "Android Hooker",
        "com.guoshi.httpcanary" to "HttpCanary",
        "app.greyshirts.sslcapture" to "Packet Capture",
        "com.emanuelef.remote_capture" to "PCAPdroid",
        "com.termux" to "Termux",
        // Hide tools
        "com.tsng.hidemyapplist" to "Hide My App List",
        "com.aefyr.hideme" to "HideMe",
        "org.lsposed.shamiko" to "Shamiko",
        // Mod / Tweak managers
        "com.ceco.oreo.gravitybox" to "GravityBox",
        "name.monwf.customanager" to "CustomManager",
        // Privacy / Anonymity browsers
        "org.torproject.android" to "Tor Browser (Orbot)",
        "org.torproject.torbrowser" to "Tor Browser"
    )

    private val VPN_PACKAGES = listOf(
        "com.expressvpn.vpn", "com.nordvpn.android", "com.privateinternetaccess.android",
        "com.protonvpn.android", "org.strongswan.android", "net.mullvad.mullvadvpn",
        "com.wireguard.android", "com.cloudflare.onedotonedotonedotone"
    )

    private val CLONE_PACKAGES = mapOf(
        "com.lbe.parallel.intl" to "Parallel Space",
        "com.excelliance.dualaid" to "Dual Space",
        "com.bly.dualspace" to "DualSpace",
        "com.fengniao.parallelspace" to "Parallel Space Lite",
        "com.ludashi.superboost" to "Ludashi"
    )

    fun run(context: Context): List<CheckResult> = buildList {

        // 1. Dangerous / Tamper packages scan
        val foundDangerous = DANGEROUS_PACKAGES.entries
            .filter { (pkg, _) -> DetectorUtils.isPackageInstalled(context, pkg) }
            .map { (pkg, name) -> "$name ($pkg)" }

        add(CheckResult(
            id = "dangerous_apps",
            name = "Dangerous / Tamper Apps",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Duck Detector + Ruru + VD Infos",
            status = if (foundDangerous.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (foundDangerous.isEmpty()) "No dangerous apps found" else "${foundDangerous.size} dangerous app(s) found",
            findings = foundDangerous
        ))

        // 2. VPN installed
        val foundVpn = VPN_PACKAGES.filter { DetectorUtils.isPackageInstalled(context, it) }
        add(CheckResult(
            id = "vpn_apps",
            name = "VPN Apps",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Ruru",
            status = if (foundVpn.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (foundVpn.isEmpty()) "No VPN apps detected" else "${foundVpn.size} VPN app(s) found",
            findings = foundVpn
        ))

        // 3. Total installed packages count (anomaly if too low = virtual env / isolated profile)
        val installedCount = DetectorUtils.getInstalledPackageCount(context)
        add(CheckResult(
            id = "package_count",
            name = "Installed Package Count",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Ruru + VD Infos",
            status = when {
                installedCount < 0 -> CheckStatus.UNSUPPORTED
                installedCount < 20 -> CheckStatus.WARN
                else -> CheckStatus.PASS
            },
            detail = if (installedCount >= 0) "$installedCount apps installed" else "Could not query packages"
        ))

        // 4. Clone / multi-space detection (Ruru)
        val foundClone = CLONE_PACKAGES.entries
            .filter { (pkg, _) -> DetectorUtils.isPackageInstalled(context, pkg) }
            .map { (pkg, name) -> "$name ($pkg)" }
        add(CheckResult(
            id = "clone_apps",
            name = "App Clone / Virtual Space",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Ruru",
            status = if (foundClone.isEmpty()) CheckStatus.PASS else CheckStatus.WARN,
            detail = if (foundClone.isEmpty()) "No clone/virtual space apps" else "${foundClone.size} clone app(s) detected",
            findings = foundClone
        ))

        // 5. PackageManager list vs direct query cross-check (Applist Detector / Ruru)
        val pm = context.packageManager
        val installedSet = runCatching {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(android.content.pm.PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }.map { it.packageName }.toSet()
        }.getOrNull()

        val applistDiscrepancies = if (installedSet != null && installedSet.isNotEmpty()) {
            DANGEROUS_PACKAGES.keys.filter { pkg ->
                val viaInfo = DetectorUtils.isPackageInstalled(context, pkg)
                val viaLaunch = pm.getLaunchIntentForPackage(pkg) != null
                (viaInfo || viaLaunch) && pkg !in installedSet
            }
        } else {
            emptyList()
        }
        add(CheckResult(
            id = "pm_applist_consistency",
            name = "PackageManager List Consistency",
            category = CheckCategory.DANGEROUS_APPS,
            source = "Ruru / Applist Detector",
            status = if (applistDiscrepancies.isEmpty()) CheckStatus.PASS else CheckStatus.FAIL,
            detail = if (applistDiscrepancies.isEmpty()) {
                "getInstalledPackages matches direct queries"
            } else {
                "${applistDiscrepancies.size} package(s) filtered from app list!"
            },
            findings = applistDiscrepancies
        ))
    }
}
