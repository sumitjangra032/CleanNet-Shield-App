package com.cleannet.shield.network

import java.net.InetAddress

/** UDP-only packet codec. Unsupported packets must NOT be mistaken for successful filtering. */
data class UdpPacket(val ipv6: Boolean, val source: ByteArray, val destination: ByteArray,
                     val sourcePort: Int, val destPort: Int, val payload: ByteArray)

object IpUdpPackets {
    private fun u16(b: ByteArray, p: Int) = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun put16(b: ByteArray, p: Int, v: Int) { b[p] = (v ushr 8).toByte(); b[p + 1] = v.toByte() }
    fun parse(data: ByteArray): UdpPacket? {
        if (data.isEmpty()) return null
        val ver = data[0].toInt() ushr 4 and 15
        val v6 = ver == 6
        val ipSize = if (v6) 40 else if (ver == 4) (data[0].toInt() and 15) * 4 else return null
        if (data.size < ipSize + 8 || (!v6 && ipSize < 20)) return null
        val protocol = if (v6) data[6].toInt() and 255 else data[9].toInt() and 255
        if (protocol != 17) return null
        if (!v6 && (u16(data, 6) and 0x3FFF) != 0) return null
        val total = if (v6) 40 + u16(data, 4) else u16(data, 2)
        if (total < ipSize + 8 || total > data.size) return null
        val udpLength = u16(data, ipSize + 4)
        if (udpLength < 8 || ipSize + udpLength > total) return null
        val source = data.copyOfRange(if (v6) 8 else 12, if (v6) 24 else 16)
        val dest = data.copyOfRange(if (v6) 24 else 16, if (v6) 40 else 20)
        return UdpPacket(v6, source, dest, u16(data, ipSize), u16(data, ipSize + 2),
            data.copyOfRange(ipSize + 8, ipSize + udpLength))
    }

    private fun checksum(data: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i < data.size) {
            sum += (data[i].toInt() and 255) * 256 + if (i + 1 < data.size) (data[i + 1].toInt() and 255) else 0
            i += 2
        }
        while (sum ushr 16 != 0L) sum = (sum and 65535L) + (sum ushr 16)
        return (sum.toInt() xor 65535) and 65535
    }

    fun response(p: UdpPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeader = if (p.ipv6) 40 else 20
        val udpLen = dnsResponse.size + 8
        val out = ByteArray(ipHeader + udpLen)
        if (p.ipv6) {
            out[0] = 0x60
            put16(out, 4, udpLen)
            out[6] = 17
            out[7] = 64
            p.destination.copyInto(out, 8)
            p.source.copyInto(out, 24)
        } else {
            out[0] = 0x45
            put16(out, 2, out.size)
            out[8] = 64
            out[9] = 17
            p.destination.copyInto(out, 12)
            p.source.copyInto(out, 16)
            put16(out, 10, checksum(out.copyOfRange(0, 20)))
        }
        put16(out, ipHeader, p.destPort)
        put16(out, ipHeader + 2, p.sourcePort)
        put16(out, ipHeader + 4, udpLen)
        dnsResponse.copyInto(out, ipHeader + 8)
        val pseudo = ByteArray((if (p.ipv6) 40 else 12) + udpLen)
        p.destination.copyInto(pseudo, 0)
        p.source.copyInto(pseudo, if (p.ipv6) 16 else 4)
        if (p.ipv6) {
            pseudo[35] = udpLen.toByte()
            pseudo[34] = (udpLen ushr 8).toByte()
            pseudo[39] = 17
        } else {
            pseudo[9] = 17
            pseudo[10] = (udpLen ushr 8).toByte()
            pseudo[11] = udpLen.toByte()
        }
        out.copyInto(pseudo, pseudo.size - udpLen, ipHeader)
        val udpChecksum = checksum(pseudo).let { if (it == 0) 65535 else it }
        put16(out, ipHeader + 6, udpChecksum)
        return out
    }
}
