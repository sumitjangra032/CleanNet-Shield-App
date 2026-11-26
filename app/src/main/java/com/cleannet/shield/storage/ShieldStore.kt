package com.cleannet.shield.storage

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.cleannet.shield.ProtectionPolicy
import com.cleannet.shield.filter.DomainFilter
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/** Local-only preferences. Not secure against root, app-data deletion or OS-level tampering. */
private object SharedFilterState {
    val current = AtomicReference(DomainFilter(emptySet()))
    val logLock = Any()
}

class ShieldStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("shield_local_v1", Context.MODE_PRIVATE)
    val filter: AtomicReference<DomainFilter> get() = SharedFilterState.current
    val sourceFile: File get() = File(context.filesDir, "adult_domains.txt")
    val active: Boolean get() = remainingMillis() > 0
    val listCount: Int get() = filter.get().blockedCount
    val activeSources: Int get() = prefs.getInt("active_sources", 0)
    val lastUpdate: Long get() = prefs.getLong("list_updated_at", 0L)
    val serviceRunning: Boolean get() = prefs.getBoolean("vpn_running", false)
    val lastError: String get() = prefs.getString("last_error", "") ?: ""
    val deadlineWall: Long get() = prefs.getLong("deadline_wall", 0)
    val startedElapsed: Long get() = prefs.getLong("started_elapsed", 0)
    val bootTag: Long get() = prefs.getLong("boot_tag", 0)
    private fun bootCount(): Int = try {
        Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
    } catch (_: Exception) { -1 }

    fun load() = synchronized(SharedFilterState) {
        if (filter.get().blockedCount > 0) return@synchronized
        val domains = runCatching {
            if (sourceFile.exists() && sourceFile.length() <= 64L * 1024 * 1024)
                sourceFile.useLines { com.cleannet.shield.filter.BlocklistParser.parse(it) }
            else emptySet()
        }.getOrDefault(emptySet())
        if (domains.size >= 1000) filter.set(DomainFilter(domains))
    }
    fun replaceFilter(next: DomainFilter) = synchronized(SharedFilterState) { filter.set(next) }
    @Synchronized fun startLock() {
        if (active) return
        if (listCount <= 0) throw IllegalStateException("No valid blocklist available")
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val success = prefs.edit()
            .putLong("deadline_wall", now + ProtectionPolicy.STRICT_LOCK_MILLIS)
            .putLong("started_elapsed", elapsed)
            .putLong("boot_tag", now - elapsed)
            .putInt("boot_count", bootCount())
            .commit()
        if (!success) throw IllegalStateException("Could not persist strict lock")
    }
    /** Conservative: never shorten a lock on clock rollback. Cross-reboot offline time cannot be trusted. */
    fun remainingMillis(): Long {
        val deadline = deadlineWall
        if (deadline <= 0L) return 0L
        val wall = deadline - System.currentTimeMillis()
        val elapsedNow = SystemClock.elapsedRealtime()
        val boot = System.currentTimeMillis() - elapsedNow
        val storedBootCount = prefs.getInt("boot_count", -1)
        val currentBootCount = bootCount()
        val sameBoot = startedElapsed <= elapsedNow && if (storedBootCount >= 0 && currentBootCount >= 0)
            storedBootCount == currentBootCount else kotlin.math.abs(boot - bootTag) < 60_000
        // Monotonic duration is authoritative within the same boot; wall clock is a restart fallback.
        val elapsedRemainder = ProtectionPolicy.STRICT_LOCK_MILLIS - (elapsedNow - startedElapsed)
        return if (sameBoot) maxOf(elapsedRemainder, 0L) else wall.coerceIn(0L, ProtectionPolicy.STRICT_LOCK_MILLIS)
    }
    fun setRunning(value: Boolean, error: String = "") {
        prefs.edit().putBoolean("vpn_running", value).putString("last_error", error).apply()
    }
    val updateError: String get() = prefs.getString("update_error", "").orEmpty()
    fun setUpdateError(value: String) { prefs.edit().putString("update_error", value).apply() }
    fun claimDailyDownload(): Boolean = synchronized(SharedFilterState) {
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val boot = bootCount()
        val last = prefs.getLong("download_attempt_wall", 0L)
        val priorElapsed = prefs.getLong("download_attempt_elapsed", -1L)
        val priorBoot = prefs.getInt("download_attempt_boot", -1)
        val age = if (boot >= 0 && boot == priorBoot && priorElapsed >= 0 && elapsed >= priorElapsed)
            elapsed - priorElapsed else now - last
        if (last != 0L && age < 86_400_000L) return@synchronized false
        prefs.edit().putLong("download_attempt_wall", now).putLong("download_attempt_elapsed", elapsed)
            .putInt("download_attempt_boot", boot).commit()
    }
    fun setUpdated(count: Int, sources: Int) {
        prefs.edit().putInt("domain_count", count).putInt("active_sources", sources).putLong("list_updated_at", System.currentTimeMillis()).apply()
    }
    fun privateDnsStatus(): String {
        val cm = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        val networks = cm.allNetworks.filter { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }
        val links = networks.mapNotNull { cm.getLinkProperties(it) }
        return when {
            links.any { it.privateDnsServerName != null } -> "Strict Private DNS configured — bypass risk"
            links.any { it.isPrivateDnsActive } -> "Encrypted Private DNS active — bypass risk"
            links.isEmpty() -> "Unknown / offline"
            else -> "Not active on observed networks"
        }
    }
    fun vpnConflictStatus(): String {
        val cm = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        val vpn = cm.allNetworks.any { n -> cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        return when {
            com.cleannet.shield.network.ShieldVpnService.currentlyRunning.get() -> "CleanNet interface running"
            vpn -> "Another VPN may be active"
            else -> "No VPN observed"
        }
    }
    fun currentNetwork(): String {
        val manager = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        val cap = manager.getNetworkCapabilities(manager.activeNetwork) ?: return "Disconnected"
        return when {
            cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN active"
            cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile data"
            else -> "Other network"
        }
    }
    fun clearLogs() { synchronized(SharedFilterState.logLock) { File(context.filesDir, "blocked_activity.tsv").delete() } }
    fun logBlocked(domain: String, reason: String = "adult-domain-blocklist") = synchronized(SharedFilterState.logLock) {
        try {
            val log = File(context.filesDir, "blocked_activity.tsv")
            if (log.length() > 256 * 1024) log.writeText("") // bounded local log
            log.appendText("${System.currentTimeMillis()}\t$domain\t$reason\n")
        } catch (_: Exception) { /* logging is noncritical */ }
    }
    fun recentLogs(): List<String> = synchronized(SharedFilterState.logLock) { try {
        File(context.filesDir, "blocked_activity.tsv").takeIf { it.exists() }?.readLines()?.takeLast(50)?.reversed() ?: emptyList()
    } catch (_: Exception) { emptyList() } }
}
