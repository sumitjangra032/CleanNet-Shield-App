package com.cleannet.shield

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.cleannet.shield.network.ShieldVpnService
import com.cleannet.shield.storage.ShieldStore

/** Best effort only; Android/OEM background start restrictions may prevent restart. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val store = ShieldStore(context)
        if (!store.active || store.remainingMillis() <= 0 || !store.sourceFile.exists()) return
        if (VpnService.prepare(context) != null) {
            store.setRunning(false, "VPN consent unavailable after reboot")
            return
        }
        try {
            ContextCompat.startForegroundService(context, Intent(context, ShieldVpnService::class.java))
        } catch (ex: Exception) {
            store.setRunning(false, "Restart blocked by OS: ${ex.javaClass.simpleName}")
        }
    }
}
