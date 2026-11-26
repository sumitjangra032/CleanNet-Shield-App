import com.cleannet.shield.network.DnsCodec
import com.cleannet.shield.network.IpUdpPackets
import com.cleannet.shield.filter.Domains
import com.cleannet.shield.filter.EncryptedDnsPolicy
import kotlin.random.Random

fun hardeningChecks() {
    val query = byteArrayOf(0x12,0x34,1,0,0,1,0,0,0,0,0,0,4,116,101,115,116,7,101,120,97,109,112,108,101,0,0,1,0,1)
    val q = DnsCodec.question(query)!!
    val answer = DnsCodec.errorResponse(query,q,0).also { it[7]=1 }
    // CNAME RDATA points back to the original question's name.
    val alias = answer + byteArrayOf(0xc0.toByte(),12,0,5,0,1,0,0,0,60,0,2,0xc0.toByte(),12)
    check(DnsCodec.inspectAnswer(alias,q)?.aliases == setOf("test.example"))
    check(DnsCodec.inspectAnswer(alias,q.copy(id=99)) == null)
    check(DnsCodec.inspectAnswer(alias,q.copy(name="wrong.example")) == null)
    check(DnsCodec.inspectAnswer(alias,q.copy(questionType=28)) == null)
    check(DnsCodec.inspectAnswer(alias.copyOf(alias.size-1),q) == null)
    val loop = alias.copyOf().also { it[it.lastIndex] = (it.size-2).toByte() }
    check(DnsCodec.inspectAnswer(loop,q) == null)
    val a = answer + byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,60,0,4,1,2,3,4)
    check(DnsCodec.inspectAnswer(a,q)?.aliases?.isEmpty() == true)
    check(DnsCodec.inspectAnswer(DnsCodec.truncate(query,q),q)?.truncated == true)
    check(DnsCodec.inspectAnswer(DnsCodec.servfail(query,q),q) != null)
    check(DnsCodec.udpLimit(query,q)==512)
    val edns = query.copyOf().also { it[11]=1 } + byteArrayOf(0,0,41,16,0,0,0,0,0,0,0)
    check(DnsCodec.udpLimit(edns,q)==1232)
    check(Domains.normalize("0.0.0.0")==null && Domains.normalize("127.0.0.1")==null)
    check(EncryptedDnsPolicy.dedicatedResolverIps.size == EncryptedDnsPolicy.dedicatedResolverIps.toSet().size)
    val rng=Random(12345)
    repeat(10000) {
        val data=ByteArray(rng.nextInt(0,512)); rng.nextBytes(data)
        DnsCodec.question(data); DnsCodec.inspectAnswer(data,q); IpUdpPackets.parse(data)
    }
    println("14 hardening assertions passed (including 10,000 malformed/random packet inputs)")
}
