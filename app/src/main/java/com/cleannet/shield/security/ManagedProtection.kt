package com.cleannet.shield.security

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.UserManager
import com.cleannet.shield.storage.ShieldStore
import com.cleannet.shield.network.ShieldVpnService

class ShieldAdminReceiver : DeviceAdminReceiver()

/** Explicit, optional device-owner policy. No lockdown on a split tunnel. */
class ManagedProtection(private val context: Context) {
    private val dpm = requireNotNull(context.getSystemService(DevicePolicyManager::class.java))
    private val admin = ComponentName(context, ShieldAdminReceiver::class.java)
    private val prefs = context.getSharedPreferences("managed_policy", Context.MODE_PRIVATE)
    val isOwner: Boolean get() = dpm.isDeviceOwnerApp(context.packageName)
    private val keys = listOf(UserManager.DISALLOW_CONFIG_VPN, UserManager.DISALLOW_CONFIG_PRIVATE_DNS,
        UserManager.DISALLOW_CONFIG_DATE_TIME)
    fun status(): String = if (!isOwner) "Normal installation" else runCatching {
        val restrictions = dpm.getUserRestrictions(admin)
        if (dpm.getAlwaysOnVpnPackage(admin) == context.packageName && keys.all { restrictions.getBoolean(it) } && dpm.isUninstallBlocked(admin, context.packageName))
            "Managed VPN, settings and app uninstall restricted (no lockdown)" else "Device owner; policy incomplete"
    }.getOrDefault("Managed policy unavailable")

    @Synchronized fun enable(): String {
        if (!isOwner) return "Device Owner provisioning required"
        if (!ShieldStore(context).active || !ShieldVpnService.currentlyRunning.get()) return "Start filtering first"
        return try {
            val prior = dpm.getAlwaysOnVpnPackage(admin)
            if (prior != null && prior != context.packageName) return "Existing managed VPN; not changed"
            if (prior == context.packageName && dpm.isAlwaysOnVpnLockdownEnabled(admin)) return "Existing lockdown; not changed"
            val old = dpm.getUserRestrictions(admin)
            val ownsUninstall = !dpm.isUninstallBlocked(admin, context.packageName) || prefs.getBoolean("owns_uninstall", false)
            val added = keys.filterNot { old.getBoolean(it) }.toSet()
            val owned = prefs.getStringSet("added", emptySet()).orEmpty().toSet() + added
            // Journal intended changes before applying them, so partial failures can be recovered.
            check(prefs.edit().putStringSet("added", owned).putBoolean("owns_vpn", prior == null || prefs.getBoolean("owns_vpn", false)).putBoolean("owns_uninstall", ownsUninstall).commit())
            if (prior == null) dpm.setAlwaysOnVpnPackage(admin, context.packageName, false)
            added.forEach { dpm.addUserRestriction(admin, it) }
            if (ownsUninstall) dpm.setUninstallBlocked(admin, context.packageName, true)
            status()
        } catch (e: Exception) { "Policy application incomplete: ${e.javaClass.simpleName}. Review status; recovery available after expiry." }
    }
    @Synchronized fun release(): String {
        if (!isOwner) return "Device Owner provisioning required"
        if (ShieldStore(context).active) return "Strict period has not expired"
        return try {
            prefs.getStringSet("added", emptySet()).orEmpty().toSet().forEach { dpm.clearUserRestriction(admin, it) }
            if (prefs.getBoolean("owns_vpn", false) && dpm.getAlwaysOnVpnPackage(admin) == context.packageName)
                dpm.setAlwaysOnVpnPackage(admin, null, false)
            if (prefs.getBoolean("owns_uninstall", false)) dpm.setUninstallBlocked(admin, context.packageName, false)
            check(prefs.edit().clear().commit())
            "CleanNet-managed restrictions released"
        } catch (e: Exception) { "Release incomplete: ${e.javaClass.simpleName}" }
    }
}
