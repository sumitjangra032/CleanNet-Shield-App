package com.cleannet.shield.storage

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.cleannet.shield.filter.BlocklistParser
import com.cleannet.shield.filter.DomainFilter
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Reputable adult-only lists; never send any browsing data to these sources. */
object BlocklistUpdater {
    private val sources = listOf(
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
    )
    data class Result(val count: Int, val successfulSources: Int, val error: String?)

    @Synchronized fun update(store: ShieldStore): Result {
        val merged = HashSet<String>()
        var successes = 0
        val errors = ArrayList<String>()
        for (source in sources) {
            try {
                val url = URL(source)
                val connection = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10_000
                    readTimeout = 15_000
                    instanceFollowRedirects = false
                    setRequestProperty("Accept", "text/plain")
                }
                try {
                    if (connection.responseCode != 200) error("HTTP ${connection.responseCode}")
                    val size = connection.contentLengthLong
                    if (size > 32L * 1024 * 1024) error("File too large")
                    var bytes = 0L
                    val reader = connection.inputStream.bufferedReader(Charsets.UTF_8)
                    val list = reader.useLines { lines ->
                        BlocklistParser.parse(lines.onEach {
                            bytes += it.length + 1L
                            if (bytes > 32L * 1024 * 1024) error("Blocklist exceeds size limit")
                        })
                    }
                    if (list.size < 1000) error("Suspiciously short list: ${list.size} domains")
                    merged.addAll(list)
                    successes++
                } finally { connection.disconnect() }
            } catch (ex: Exception) { errors.add(ex.javaClass.simpleName + ": " + (ex.message ?: "download failed")) }
        }
        if (merged.size < 1000 || (successes != sources.size && store.listCount > 0))
            return Result(store.listCount, 0, errors.joinToString("; ").ifBlank { "No valid blocklist" })
        val file = store.sourceFile
        val staged = File(file.parentFile, "domains.tmp")
        return try {
            val nextFilter = DomainFilter(merged)
            staged.bufferedWriter(Charsets.UTF_8).use { output ->
                merged.sorted().forEach { output.appendLine(it) }
            }
            // Copying through atomic rename (same directory) retains previous list if validation/download fails.
            Files.move(staged.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            store.replaceFilter(nextFilter)
            store.setUpdated(merged.size, successes)
            Result(merged.size, successes, errors.takeIf { it.isNotEmpty() }?.joinToString("; "))
        } catch (ex: Exception) {
            staged.delete()
            Result(store.listCount, 0, ex.message)
        }
    }
}

class BlocklistUpdateWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val store = ShieldStore(applicationContext)
        // Persist the attempt before I/O: OS interruption must not cause extra downloads.
        if (!store.claimDailyDownload()) return Result.success()
        val cm = requireNotNull(applicationContext.getSystemService(android.net.ConnectivityManager::class.java))
        if (cm.activeNetwork == null) {
            store.setUpdateError("Offline; skipped daily attempt")
            return Result.success()
        }
        val result = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            store.load()
            BlocklistUpdater.update(store)
        }
        store.setUpdateError(result.error.orEmpty())
        // Failure is recorded, not retried; the next periodic cycle remains scheduled.
        return Result.success()
    }
}
