package com.cleannet.shield.filter

import com.cleannet.shield.network.DnsCodec
import com.cleannet.shield.network.IpUdpPackets
import org.junit.Assert.*
import org.junit.Test
import kotlin.random.Random

class DnsHardeningTest {
    private val query = byteArrayOf(0x12,0x34,1,0,0,1,0,0,0,0,0,0,4,116,101,115,116,7,101,120,97,109,112,108,101,0,0,1,0,1)
    @Test fun validatesQuestionAndAlias() {
        val q = DnsCodec.question(query)!!
        val header = DnsCodec.errorResponse(query,q,0).also { it[7]=1 }
        val response = header + byteArrayOf(0xc0.toByte(),12,0,5,0,1,0,0,0,60,0,2,0xc0.toByte(),12)
        assertEquals(setOf("test.example"),DnsCodec.inspectAnswer(response,q)?.aliases)
        assertNull(DnsCodec.inspectAnswer(response,q.copy(id=1)))
        assertNull(DnsCodec.inspectAnswer(response,q.copy(name="wrong.example")))
        assertNull(DnsCodec.inspectAnswer(response.copyOf(response.size-1),q))
    }
    @Test fun responseSizesAndMalformedPackets() {
        val q = DnsCodec.question(query)!!
        assertEquals(512,DnsCodec.udpLimit(query,q))
        assertEquals(true,DnsCodec.inspectAnswer(DnsCodec.truncate(query,q),q)?.truncated)
        val rng=Random(12345)
        repeat(10000) {
            val data=ByteArray(rng.nextInt(0,512)); rng.nextBytes(data)
            DnsCodec.question(data); DnsCodec.inspectAnswer(data,q); IpUdpPackets.parse(data)
        }
    }
}
