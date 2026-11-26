package com.cleannet.shield.network

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.cleannet.shield.MainActivity
import com.cleannet.shield.filter.EncryptedDnsPolicy
import com.cleannet.shield.storage.ShieldStore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Targeted DNS split tunnel. Never enable global lockdown on this implementation. */
class ShieldVpnService : VpnService() {
    companion object {
        val currentlyRunning = AtomicBoolean(false)
        const val ACTION_ENABLE = "com.cleannet.shield.ENABLE"
        const val ACTION_STOP = "com.cleannet.shield.STOP"
    }
    private val running = AtomicBoolean(false)
    @Volatile private var descriptor: ParcelFileDescriptor? = null
    private val reader = Executors.newSingleThreadExecutor()
    private val workers = ThreadPoolExecutor(4, 4, 30, TimeUnit.SECONDS,
        ArrayBlockingQueue(64), ThreadPoolExecutor.AbortPolicy()).apply { allowCoreThreadTimeOut(true) }
    private lateinit var store: ShieldStore
    private val writeLock = Any()
    private val random = java.security.SecureRandom()
    private val sockets = java.util.concurrent.ConcurrentHashMap.newKeySet<DatagramSocket>()

    override fun onCreate() {
        super.onCreate()
        store = ShieldStore(this)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        foreground("Starting DNS protection")
        if (intent?.action == ACTION_STOP && !store.active) {
            stopSelf()
            return Service.START_NOT_STICKY
        }
        if (running.compareAndSet(false, true)) reader.execute { runTunnel(intent?.action == ACTION_ENABLE) }
        else if (currentlyRunning.get()) foreground("DNS filtering active — limited bypass protection")
        return Service.START_STICKY
    }
    private fun foreground(message: String) {
        val manager = requireNotNull(getSystemService(NotificationManager::class.java))
        manager.createNotificationChannel(NotificationChannel("filtering", "DNS protection", NotificationManager.IMPORTANCE_LOW))
        val view = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        startForeground(1001, NotificationCompat.Builder(this, "filtering")
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("CleanNet Shield")
            .setContentText(message).setContentIntent(view).setOngoing(true).build())
    }
    private fun runTunnel(newSession: Boolean) {
        try {
            store.load() // disk I/O off main thread
            if (store.filter.get().blockedCount <= 0) error("Valid blocklist required")
            if (!newSession && !store.active) return // no implicit new lock after expiry/reboot
            val builder = Builder().setSession("CleanNet Shield DNS")
                .setMtu(1500).setBlocking(true)
                .addAddress("10.223.0.2", 32).addDnsServer("10.223.0.1").addRoute("10.223.0.1", 32)
                .addAddress("fd00:223::2", 128).addDnsServer("fd00:223::1").addRoute("fd00:223::1", 128)
            // Direct DNS sent to these dedicated IPs is filtered; other protocols to these IPs are denied.
            // No broad CDN routes and no default route: ordinary internet traffic stays outside the VPN.
            EncryptedDnsPolicy.dedicatedResolverIps.forEach { ip -> builder.addRoute(ip, if (':' in ip) 128 else 32) }
            val tunnel = builder.establish() ?: error("VPN permission rejected or VPN conflict")
            descriptor = tunnel
            if (!running.get()) { tunnel.close(); return }
            if (newSession && !store.active) store.startLock()
            currentlyRunning.set(true)
            store.setRunning(true)
            foreground("DNS filtering active — limited bypass protection")
            FileInputStream(tunnel.fileDescriptor).use { input ->
                FileOutputStream(tunnel.fileDescriptor).use { output ->
                    val buffer = ByteArray(65535)
                    while (running.get()) {
                        val size = input.read(buffer)
                        if (size < 0) break
                        val packet = IpUdpPackets.parse(buffer.copyOf(size)) ?: continue
                        if (packet.destPort != 53) continue
                        val q = DnsCodec.question(packet.payload) ?: continue
                        try {
                            workers.execute {
                                val response = try { resolve(packet.payload, q) }
                                    catch (_: Exception) { DnsCodec.servfail(packet.payload, q) }
                                writeResponse(output, packet, response)
                            }
                        } catch (_: RejectedExecutionException) {
                            writeResponse(output, packet, DnsCodec.servfail(packet.payload, q))
                        }
                    }
                }
            }
        } catch (ex: Exception) {
            if (running.get()) store.setRunning(false, ex.message ?: ex.javaClass.simpleName)
        } finally {
            running.set(false)
            closeResources()
            currentlyRunning.set(false)
            if (store.lastError.isBlank()) store.setRunning(false, "VPN stopped or revoked")
            stopSelf()
        }
    }
    private fun writeResponse(output: FileOutputStream, packet: UdpPacket, response: ByteArray) {
        synchronized(writeLock) {
            if (running.get()) try { output.write(IpUdpPackets.response(packet, response)) } catch (e: Exception) {
                store.setRunning(false, "VPN packet output failed")
                running.set(false)
                runCatching { descriptor?.close() }
            }
        }
    }
    private fun blockReason(domain: String): String? = when {
        store.filter.get().isBlocked(domain) -> "adult-domain-blocklist"
        EncryptedDnsPolicy.isKnownResolver(domain) -> "known-encrypted-dns-endpoint"
        else -> null
    }
    private fun resolve(payload: ByteArray, q: DnsQuestion): ByteArray {
        blockReason(q.name)?.let {
            store.logBlocked(q.name, it)
            return DnsCodec.nxdomain(payload, q)
        }
        val answer = forward(payload, q) ?: return DnsCodec.servfail(payload, q)
        val parsed = DnsCodec.inspectAnswer(answer, q) ?: return DnsCodec.servfail(payload, q)
        // The updated list may have arrived while the query was in flight.
        for (domain in parsed.aliases + q.name) {
            val reason = blockReason(domain) ?: continue
            store.logBlocked(domain, if (domain == q.name) reason else "alias-$reason")
            return DnsCodec.nxdomain(payload, q)
        }
        if (parsed.truncated || answer.size > DnsCodec.udpLimit(payload, q)) return DnsCodec.truncate(payload, q)
        return answer
    }
    private fun candidateNetworks(cm: ConnectivityManager): List<Network> = cm.allNetworks.filter { network ->
        val cap = cm.getNetworkCapabilities(network)
        cap != null && !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }.sortedByDescending { network ->
        val cap = cm.getNetworkCapabilities(network)
        (if (network == cm.activeNetwork) 4 else 0) +
            (if (cap?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 2 else 0) +
            (if (cap?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) 1 else 0)
    }
    /** Protected connected sockets avoid loops and off-path responses. No unfiltered public-resolver fallback. */
    private fun forward(payload: ByteArray, q: DnsQuestion): ByteArray? {
        val cm = requireNotNull(getSystemService(ConnectivityManager::class.java))
        // Bound total latency, and fail over to another available resolver/network if needed.
        var attempts = 0
        for (network in candidateNetworks(cm)) {
            val servers = cm.getLinkProperties(network)?.dnsServers.orEmpty()
            for (upstream in servers) {
                if (!running.get() || ++attempts > 3) return null
                if (upstream == InetAddress.getByName("10.223.0.1") || upstream == InetAddress.getByName("fd00:223::1")) continue
                try {
                    DatagramSocket().use { socket ->
                        sockets.add(socket)
                        try {
                            if (!running.get() || !protect(socket)) return null
                            network.bindSocket(socket)
                            socket.soTimeout = 1800
                            socket.connect(upstream, 53)
                            // Randomize upstream transaction ID independently of the client.
                            val request = payload.copyOf()
                            val id = random.nextInt(65536)
                            request[0] = (id ushr 8).toByte(); request[1] = id.toByte()
                            socket.send(DatagramPacket(request, request.size))
                            val response = ByteArray(65535)
                            val packet = DatagramPacket(response, response.size)
                            socket.receive(packet)
                            val wire = response.copyOf(packet.length)
                            if (DnsCodec.inspectAnswer(wire, q.copy(id = id)) != null) {
                                wire[0] = payload[0]; wire[1] = payload[1]
                                return wire
                            }
                        } finally { sockets.remove(socket) }
                    }
                } catch (_: Exception) { /* try remaining configured upstream */ }
            }
        }
        return null
    }
    private fun closeResources() {
        runCatching { descriptor?.close() }
        descriptor = null
        sockets.forEach { runCatching { it.close() } }
        workers.shutdownNow()
    }
    override fun onRevoke() {
        running.set(false)
        closeResources()
        currentlyRunning.set(false)
        store.setRunning(false, "VPN permission revoked or another VPN activated")
        stopSelf()
        super.onRevoke()
    }
    override fun onDestroy() {
        running.set(false)
        closeResources()
        reader.shutdownNow()
        currentlyRunning.set(false)
        if (store.lastError.isBlank()) store.setRunning(false, "VPN stopped")
        super.onDestroy()
    }
}
