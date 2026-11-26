package com.cleannet.shield.network

import java.util.Locale

data class DnsQuestion(val id: Int, val name: String, val end: Int, val questionType: Int)
data class DnsAnswer(val aliases: Set<String>, val truncated: Boolean)

/** Bounded DNS wire parsing; no recursion, and compression loops are rejected. */
object DnsCodec {
    private fun u16(data: ByteArray, at: Int) = ((data[at].toInt() and 255) shl 8) or (data[at + 1].toInt() and 255)
    private data class Name(val value: String, val next: Int)
    private fun name(data: ByteArray, offset: Int, compressed: Boolean): Name? {
        var p = offset
        var next = -1
        var length = 0
        var steps = 0
        val labels = ArrayList<String>()
        val visited = HashSet<Int>()
        while (p in data.indices && ++steps <= 256 && visited.add(p)) {
            val n = data[p].toInt() and 255
            if (n == 0) return Name(labels.joinToString(".").lowercase(Locale.ROOT), if (next < 0) p + 1 else next)
            if ((n and 0xc0) == 0xc0) {
                if (!compressed || p + 1 >= data.size) return null
                val target = ((n and 63) shl 8) or (data[p + 1].toInt() and 255)
                if (target >= p || target < 12) return null
                if (next < 0) next = p + 2
                p = target
                continue
            }
            if (n > 63 || p + 1 + n > data.size) return null
            length += n + 1
            if (length > 254) return null
            val label = String(data, p + 1, n, Charsets.US_ASCII)
            if (!label.all { it.code in 33..126 && it != '.' && it != '\\' }) return null
            labels.add(label)
            p += n + 1
        }
        return null
    }
    fun question(payload: ByteArray): DnsQuestion? {
        if (payload.size < 17 || (payload[2].toInt() and 0xF8) != 0 || u16(payload, 4) != 1) return null
        val n = name(payload, 12, false) ?: return null
        if (n.next + 4 > payload.size || u16(payload, n.next + 2) != 1) return null
        return DnsQuestion(u16(payload, 0), n.value, n.next + 4, u16(payload, n.next))
    }
    /** Check the echoed question, then validate answer RRs and inspect CNAME/DNAME and SVCB/HTTPS targets. */
    fun inspectAnswer(data: ByteArray, q: DnsQuestion): DnsAnswer? {
        if (data.size < 12 || u16(data, 0) != q.id || (data[2].toInt() and 0xf8) != 0x80 || u16(data, 4) != 1) return null
        val n = name(data, 12, true) ?: return null
        if (n.value != q.name || n.next + 4 > data.size || u16(data, n.next) != q.questionType || u16(data, n.next + 2) != 1) return null
        if ((data[2].toInt() and 2) != 0) return DnsAnswer(emptySet(), true)
        val counts = listOf(u16(data, 6), u16(data, 8), u16(data, 10))
        if (counts.sum() > 512) return null
        var p = n.next + 4
        val aliases = HashSet<String>()
        for ((section, count) in counts.withIndex()) repeat(count) {
            val owner = name(data, p, true) ?: return null
            p = owner.next
            if (p + 10 > data.size) return null
            val type = u16(data, p)
            val clazz = u16(data, p + 2)
            val start = p + 10
            val end = start + u16(data, p + 8)
            if (end > data.size) return null
            if (clazz == 1 && section == 0 && type in setOf(5, 39, 64, 65)) {
                val at = start + if (type == 64 || type == 65) 2 else 0
                if (at >= end) return null
                val target = name(data, at, true) ?: return null
                if (target.next > end || (type in setOf(5,39) && target.next != end)) return null
                if (target.value.isNotEmpty()) aliases.add(target.value)
            }
            p = end
        }
        if (p != data.size) return null
        return DnsAnswer(aliases, false)
    }
    fun errorResponse(request: ByteArray, q: DnsQuestion, code: Int): ByteArray {
        val result = request.copyOf(q.end)
        result[2] = ((request[2].toInt() and 1) or 0x80).toByte()
        result[3] = (0x80 or (code and 15)).toByte()
        for (i in 6 until 12) result[i] = 0
        return result
    }
    fun nxdomain(request: ByteArray, q: DnsQuestion) = errorResponse(request, q, 3)
    fun servfail(request: ByteArray, q: DnsQuestion) = errorResponse(request, q, 2)
    /** Clients without EDNS get at most 512 bytes; with EDNS, cap to safe IPv6 path MTU. */
    fun udpLimit(request: ByteArray, q: DnsQuestion): Int {
        // Ordinary DNS question followed by a single OPT pseudo-record.
        val p = q.end
        if (u16(request, 6) != 0 || u16(request, 8) != 0 || u16(request, 10) != 1 || p + 11 > request.size || request[p].toInt() != 0 || u16(request, p + 1) != 41) return 512
        return u16(request, p + 3).coerceIn(512, 1232)
    }
    fun truncate(request: ByteArray, q: DnsQuestion): ByteArray = errorResponse(request, q, 0).also { it[2] = (it[2].toInt() or 2).toByte() }
}
