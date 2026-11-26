package com.cleannet.shield

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Build
import android.os.CancellationSignal
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.widget.EditText
import android.widget.LinearLayout
import android.text.InputType
import android.text.InputFilter
import android.app.AlertDialog as NativeAlertDialog
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.cleannet.shield.security.AppPin
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.cleannet.shield.network.ShieldVpnService
import com.cleannet.shield.security.ManagedProtection
import android.app.KeyguardManager
import com.cleannet.shield.storage.BlocklistUpdateWorker
import com.cleannet.shield.storage.ShieldStore
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.TimeUnit

private val background = Color(0xFF0B1220)
private val panel = Color(0xFF152238)
private val paleText = Color(0xFFA8B7CA)
private val mint = Color(0xFF62DFB5)

class MainActivity : ComponentActivity() {
    private lateinit var store: ShieldStore
    private lateinit var managed: ManagedProtection
    private lateinit var appPin: AppPin
    private var authCancellation: CancellationSignal? = null
    private var pendingSecurityAction: (() -> Unit)? = null
    private val securityResult = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val action = pendingSecurityAction
        pendingSecurityAction = null
        if (result.resultCode == Activity.RESULT_OK) action?.invoke()
    }
    private fun authenticate(action: () -> Unit) = authenticateDevice {
        if (appPin.configured) requestAppPin(action) else action()
    }
    private fun authenticateDevice(action: () -> Unit) {
        if (Build.VERSION.SDK_INT >= 30) {
            val types = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
            if (requireNotNull(getSystemService(BiometricManager::class.java)).canAuthenticate(types) == BiometricManager.BIOMETRIC_SUCCESS) {
                authCancellation?.cancel()
                val signal = CancellationSignal(); authCancellation = signal
                BiometricPrompt.Builder(this).setTitle("CleanNet Shield")
                    .setSubtitle("Confirm your identity").setAllowedAuthenticators(types).build()
                    .authenticate(signal, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (authCancellation === signal) { authCancellation = null; action() }
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (authCancellation === signal) authCancellation = null
                        }
                    })
                return
            }
        }
        val keyguard = requireNotNull(getSystemService(KeyguardManager::class.java))
        val intent = keyguard.createConfirmDeviceCredentialIntent("CleanNet Shield", "Confirm device PIN, pattern or password")
        if (intent == null) {
            android.widget.Toast.makeText(this, "Configure a secure device screen lock first", android.widget.Toast.LENGTH_LONG).show()
            return
        }
        pendingSecurityAction = action
        securityResult.launch(intent)
    }
    private fun pinField(hintText: String) = EditText(this).apply {
        hint = hintText
        inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        filters = arrayOf(InputFilter.LengthFilter(12))
        isSingleLine = true
    }
    private fun message(text: String) = android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_LONG).show()
    private fun requestAppPin(action: () -> Unit) {
        val input = pinField("Application PIN")
        NativeAlertDialog.Builder(this).setTitle("Enter application PIN").setView(input)
            .setNegativeButton("Cancel", null).setPositiveButton("Verify") { _, _ ->
                val pin = input.text.toString().toCharArray(); input.text.clear()
                lifecycleScope.launch {
                    when (withContext(Dispatchers.IO) { appPin.verify(pin) }) {
                        AppPin.Result.VERIFIED -> action()
                        AppPin.Result.WRONG -> message("Incorrect PIN")
                        AppPin.Result.THROTTLED -> message("Too many attempts; wait before trying again")
                        AppPin.Result.UNAVAILABLE -> message("PIN verification unavailable")
                    }
                }
            }.show()
    }
    // Device-authenticated PIN setup/recovery is available only outside the strict period.
    private fun configurePin() {
        if (store.active) return
        authenticateDevice {
            if (store.active) return@authenticateDevice
            val first = pinField("New PIN (6–12 digits)")
            val second = pinField("Confirm new PIN")
            val fields = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL; setPadding(32, 8, 32, 8); addView(first); addView(second)
            }
            NativeAlertDialog.Builder(this).setTitle("Set or reset application PIN").setView(fields)
                .setNegativeButton("Cancel", null).setPositiveButton("Save") { _, _ ->
                    val pin = first.text.toString().toCharArray()
                    val confirm = second.text.toString().toCharArray()
                    first.text.clear(); second.text.clear()
                    val valid = !store.active && pin.size in 6..12 && pin.all { it in '0'..'9' } && pin.contentEquals(confirm)
                    confirm.fill('\u0000')
                    if (!valid) { pin.fill('\u0000'); message("PINs must match and contain 6–12 digits") }
                    else lifecycleScope.launch {
                        val saved = withContext(Dispatchers.IO) { if (store.active) { pin.fill('\u0000'); false } else appPin.set(pin) }
                        message(if (saved) "Application PIN saved" else "PIN not saved")
                    }
                }.show()
        }
    }
    override fun onDestroy() {
        authCancellation?.cancel(); authCancellation = null
        super.onDestroy()
    }
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) startVpn()
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        store = ShieldStore(applicationContext)
        managed = ManagedProtection(this)
        appPin = AppPin(this)
        Thread { store.load() }.start()
        // One unique periodic job: first execution eligible immediately, then daily.
        val work = WorkManager.getInstance(this)
        work.cancelUniqueWork("manual-list-update") // migrate older installations
        work.enqueueUniquePeriodicWork("adult-list-update", ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<BlocklistUpdateWorker>(24, TimeUnit.HOURS).build())
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = mint, background = background)) {
                Surface(modifier = Modifier.fillMaxSize(), color = background) {
                    Dashboard(store = store, onEnable = { requestVpn() }, onStop = { authenticate { stopVpn() } }, managed = managed,
                        onVpnSettings = { startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) },
                        onPin = { configurePin() }, pinConfigured = { appPin.configured },
                        onManage = { enable -> authenticate {
                            val message = if (enable) managed.enable() else managed.release()
                            android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_LONG).show()
                        } }, visible = { lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED) })
                }
            }
        }
    }
    private fun requestVpn() {
        if (store.listCount <= 0) return
        if (!store.active && store.privateDnsStatus().startsWith("Strict Private DNS")) {
            message("Set Android Private DNS to Automatic or Off before enabling this DNS filter.")
            return
        }
        if (!appPin.configured && !store.active) { message("Set an application PIN before starting the strict period"); configurePin(); return }
        val intent = VpnService.prepare(this)
        if (intent != null) vpnConsent.launch(intent) else startVpn()
    }
    private fun startVpn() = ContextCompat.startForegroundService(this, Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_ENABLE))
    private fun stopVpn() {
        if (!store.active) stopService(Intent(this, ShieldVpnService::class.java))
    }

}

@Composable
private fun Dashboard(store: ShieldStore, onEnable: () -> Unit, onStop: () -> Unit, managed: ManagedProtection, onVpnSettings: () -> Unit, onPin: () -> Unit, pinConfigured: () -> Boolean, onManage: (Boolean) -> Unit, visible: () -> Boolean) {
    var tick by remember { mutableLongStateOf(0L) }
    var activityVisible by remember { mutableStateOf(false) }
    var managedConfirm by remember { mutableStateOf(false) }
    if (managedConfirm) AlertDialog(onDismissRequest = { managedConfirm = false },
        title = { Text("Enable managed restrictions?") },
        text = { Text("This optional Device Owner mode restricts VPN, Private DNS and date/time settings and requests uninstall protection for CleanNet Shield only. It uses always-on VPN without lockdown. It does not prevent all bypasses. Release is available after the strict period expires; device-owner provisioning itself is separate.") },
        confirmButton = { TextButton(onClick = { managedConfirm = false; onManage(true) }) { Text("Enable") } },
        dismissButton = { TextButton(onClick = { managedConfirm = false }) { Text("Cancel") } })
    LaunchedEffect(Unit) {
        while (true) { if (visible()) { tick = System.nanoTime(); delay(33) } else delay(1000) }
    }
    val remaining = remember(tick) { store.remainingMillis() }
    val parts = CountdownMath.split(remaining)
    val running = store.serviceRunning && ShieldVpnService.currentlyRunning.get()
    val prepared = store.listCount > 0
    val protected = running && prepared
    val connection = remember(tick / 1_000_000_000L) {
        store.currentNetwork()
    }
    val securityDiagnostics = remember(tick / 1_000_000_000L) {
        Triple(store.privateDnsStatus(), store.vpnConflictStatus(), managed.status())
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("CleanNet Shield", fontSize = 27.sp, color = Color.White, fontWeight = FontWeight.Bold)
        Text("DNS-only protection • Android", color = paleText, fontSize = 12.sp)
        Card(colors = CardDefaults.cardColors(containerColor = panel), shape = RoundedCornerShape(22.dp)) {
            Column(Modifier.fillMaxWidth().padding(22.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(if (protected) "◈" else "◇", fontSize = 45.sp, color = if (protected) mint else Color(0xFFFFC56E))
                Text(if (protected) "DNS filter running" else "Not protected", fontSize = 23.sp,
                    color = Color.White, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Text(if (protected) "Known domains are filtered through the local DNS VPN. Selected public DNS IPs and resolver names are restricted. Other encrypted DNS and VPNs may bypass."
                    else "DNS VPN is inactive. Adult websites are not reliably blocked.",
                    color = paleText, fontSize = 13.sp, textAlign = TextAlign.Center)
            }
        }
        Text("Strict 30-day period", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 18.sp)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("%02d".format(parts.days) to "DAYS", "%02d".format(parts.hours) to "HRS",
                "%02d".format(parts.minutes) to "MIN", "%02d".format(parts.seconds) to "SEC",
                "%03d".format(parts.milliseconds) to "MS")
                .forEach { (value, label) -> CountdownUnit(value, label, Modifier.weight(1f)) }
        }
        Text(if (store.active) "In-app early disable is unavailable. Android can still revoke or replace this VPN."
             else "Timer starts only after a VPN interface is established.", color = paleText, fontSize = 12.sp)
        Card(colors = CardDefaults.cardColors(containerColor = panel)) {
            Column(Modifier.fillMaxWidth().padding(17.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Protection diagnostics", color = Color.White, fontWeight = FontWeight.SemiBold)
                DiagnosticRow("VPN", if (running) "Reported running" else "Inactive")
                DiagnosticRow("DNS filtering", if (protected) "DNS-only" else "Inactive")
                DiagnosticRow("Domains in cache", "${store.listCount}")
                DiagnosticRow("Active list sources", if (store.activeSources > 0) "${store.activeSources}/2" else "Unknown / not recorded")
                DiagnosticRow("Current network", connection)
                DiagnosticRow("List update", if (store.lastUpdate > 0) DateFormat.getDateTimeInstance().format(Date(store.lastUpdate)) else "Never")
                DiagnosticRow("Private DNS", securityDiagnostics.first)
                DiagnosticRow("VPN conflict", securityDiagnostics.second)
                DiagnosticRow("Management", securityDiagnostics.third)
                if (store.updateError.isNotBlank()) Text("Last update incomplete; next attempt on daily schedule", color = Color(0xFFFFC56E), fontSize = 12.sp)
                DiagnosticRow("Time lock", if (store.active) "Started" else "Not started")
                if (store.lastError.isNotBlank()) Text("Last warning: ${store.lastError}", color = Color(0xFFFFC56E), fontSize = 12.sp)
            }
        }
        Button(onClick = onEnable, enabled = prepared && !running,
            modifier = Modifier.fillMaxWidth().height(52.dp)) { Text(if (!prepared) "Waiting for automatic blocklist download" else "Enable DNS Protection") }
        if (running) OutlinedButton(onClick = onStop, enabled = !store.active, modifier = Modifier.fillMaxWidth()) { Text(if (store.active) "Strict lock active" else "Disable protection") }
        OutlinedButton(onClick = onVpnSettings, modifier = Modifier.fillMaxWidth()) { Text("Android VPN settings") }
        Text("Always-on VPN can assist restart recovery. Use Private DNS Automatic or Off. Do not enable Block connections without VPN on this split tunnel.", color = paleText, fontSize = 12.sp)
        OutlinedButton(onClick = onPin, enabled = !store.active, modifier = Modifier.fillMaxWidth()) {
            Text(if (pinConfigured()) "Change / recover application PIN" else "Set application PIN")
        }
        Text("PIN changes are disabled during the strict period. Device authentication is required.", color = paleText, fontSize = 12.sp)
        Text("Blocklists: automatic first launch and every 24 hours only", color = paleText, fontSize = 12.sp)
        if (managed.isOwner) {
            OutlinedButton(onClick = { managedConfirm = true }, enabled = running && store.active, modifier = Modifier.fillMaxWidth()) { Text("Enable managed restrictions") }
            OutlinedButton(onClick = { onManage(false) }, enabled = !store.active, modifier = Modifier.fillMaxWidth()) { Text("Release managed restrictions") }
        }
        OutlinedButton(onClick = { activityVisible = !activityVisible }, modifier = Modifier.fillMaxWidth()) {
            Text(if (activityVisible) "Hide blocked activity" else "View blocked activity")
        }
        if (activityVisible) {
            val lines = remember(tick / 1_000_000_000L) { store.recentLogs() }
            Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                Column(Modifier.padding(14.dp)) {
                    Text("Blocked domains (local only)", color = Color.White)
                    lines.take(20).forEach { Text(it.replace('\t', ' '), color = paleText, fontSize = 10.sp) }
                    TextButton(onClick = { store.clearLogs() }) { Text("Clear activity logs") }
                }
            }
        }
        Text("Security disclosure: Known encrypted-DNS hostnames and selected dedicated resolver IPs are restricted. Other direct IPs, arbitrary DoH, proxies and alternative VPNs can still bypass normal mode. Managed restrictions require Device Owner provisioning. It is not an anti-bypass production release.",
            color = paleText, fontSize = 12.sp)
    }
}

@Composable private fun CountdownUnit(value: String, label: String, modifier: Modifier = Modifier) {
    Column(modifier.background(panel, RoundedCornerShape(12.dp)).padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = Color.White, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        Text(label, color = paleText, fontSize = 9.sp)
    }
}
@Composable private fun DiagnosticRow(name: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(name, color = paleText, fontSize = 12.sp)
        Text(value, color = Color.White, fontSize = 12.sp)
    }
}
