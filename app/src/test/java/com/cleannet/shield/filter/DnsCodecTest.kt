package com.cleannet.shield.filter

import com.cleannet.shield.network.DnsCodec
import org.junit.Assert.*
import org.junit.Test

class DnsCodecTest {
    private val query = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 116, 101, 115, 116,
        7, 101, 120, 97, 109, 112, 108, 101, 0, 0, 1, 0, 1)
    @Test fun nxdomainHasQuestionAndCorrectRcode() {
        val q = DnsCodec.question(query)!!
        assertEquals("test.example", q.name)
        val result = DnsCodec.nxdomain(query, q)
        assertEquals(3, result[3].toInt() and 15)
        assertEquals(query.size, result.size)
    }
    @Test fun malformedDnsRejected() = assertNull(DnsCodec.question(byteArrayOf(1, 2, 3)))
}
