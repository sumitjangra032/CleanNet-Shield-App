package com.cleannet.shield.filter

import java.net.IDN
import java.util.Locale

/** Exact entries match the domain and all of its subdomains. Never match string suffixes. */
object Domains {
    fun normalize(raw: String): String? {
        val cleaned = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (cleaned.isEmpty() || cleaned.length > 253 || cleaned.any { it.isWhitespace() }) return null
        val ascii = try { IDN.toASCII(cleaned, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }
                    catch (_: IllegalArgumentException) { return null }
        if (ascii.length > 253 || '.' !in ascii || ascii.substringAfterLast('.').all { it.isDigit() } || ascii.split('.').any { it.isEmpty() || it.length > 63 }) return null
        return ascii
    }
}

/** Immutable domain index; hash lookup per suffix avoids giant object graphs on Android. */
class DomainFilter(
    blocked: Collection<String>,
    allowed: Collection<String> = emptyList(),
    private val manuallyBlocked: Collection<String> = emptyList()
) {
    private val blocks = blocked.mapNotNull(Domains::normalize).toHashSet()
    private val allows = allowed.mapNotNull(Domains::normalize).toHashSet()
    private val overrides = manuallyBlocked.mapNotNull(Domains::normalize).toHashSet()
    val blockedCount get() = blocks.size + overrides.size

    fun isBlocked(domain: String): Boolean {
        val value = Domains.normalize(domain) ?: return false
        var suffix = value
        while (true) {
            if (suffix in overrides) return true
            val dot = suffix.indexOf('.')
            if (dot < 0) break
            suffix = suffix.substring(dot + 1)
        }
        suffix = value
        while (true) {
            if (suffix in allows) return false
            val dot = suffix.indexOf('.')
            if (dot < 0) break
            suffix = suffix.substring(dot + 1)
        }
        suffix = value
        while (true) {
            if (suffix in blocks) return true
            val dot = suffix.indexOf('.')
            if (dot < 0) return false
            suffix = suffix.substring(dot + 1)
        }
    }
}

object BlocklistParser {
    /** Supports plain domain lines, wildcard domains, hosts files and common adblock syntax. */
    fun parseLine(raw: String): String? {
        val line = raw.substringBefore('#').trim()
        if (line.isEmpty() || line.startsWith('!') || line.startsWith('[') || line.startsWith('/')) return null
        val host = when {
            line.startsWith("||") -> line.removePrefix("||").substringBefore('^')
            line.startsWith("*.") -> line.removePrefix("*.")
            else -> {
                val tokens = line.split(Regex("\\s+"))
                if (tokens.size > 1 && tokens[0] in setOf("0.0.0.0", "127.0.0.1", "::", "::1")) tokens[1]
                else if (tokens.size == 1) tokens[0] else return null
            }
        }
        return Domains.normalize(host)
    }

    fun parse(content: Sequence<String>, maxEntries: Int = 2_000_000): Set<String> {
        val domains = HashSet<String>()
        for (line in content) {
            val domain = parseLine(line) ?: continue
            domains.add(domain)
            if (domains.size >= maxEntries) break
        }
        return domains
    }
}
