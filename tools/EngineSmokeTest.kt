import com.cleannet.shield.filter.BlocklistParser
import com.cleannet.shield.filter.DomainFilter
import com.cleannet.shield.filter.Domains
import com.cleannet.shield.network.DnsCodec
import com.cleannet.shield.network.IpUdpPackets
import com.cleannet.shield.network.UdpPacket
import com.cleannet.shield.CountdownMath

fun main() {
    check(Domains.normalize("ExAMPLE.COM.") == "example.com")
    check(Domains.normalize("bad domain.com") == null)
    val list = BlocklistParser.parse(sequenceOf(
        "0.0.0.0 adult.example", "||other.example^", "*.third.example", "!comment", "bad domain"
    ))
    check(list.size == 3) { "list=$list" }
    val filter = DomainFilter(list, allowed = listOf("safe.adult.example"), manuallyBlocked = listOf("forbidden.safe.adult.example"))
    check(filter.isBlocked("adult.example"))
    check(filter.isBlocked("www.adult.example"))
    check(!filter.isBlocked("notadult.example"))
    check(!filter.isBlocked("safe.adult.example"))
    check(filter.isBlocked("forbidden.safe.adult.example"))
    val dns = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 97, 100, 117, 108, 116,
        7, 101, 120, 97, 109, 112, 108, 101, 0, 0, 1, 0, 1)
    val q = DnsCodec.question(dns) ?: error("DNS parse failed")
    check(q.name == "adult.example")
    val nxdomain = DnsCodec.nxdomain(dns, q)
    check((nxdomain[3].toInt() and 15) == 3)
    check(DnsCodec.question(byteArrayOf(0, 0)) == null)
    val packet = UdpPacket(false, byteArrayOf(10, 0, 0, 2), byteArrayOf(10, 0, 0, 1), 55555, 53, dns)
    val response = IpUdpPackets.response(packet, nxdomain)
    val decoded = IpUdpPackets.parse(response) ?: error("IPv4 output parse failed")
    check(decoded.sourcePort == 53 && decoded.destPort == 55555)
    check(decoded.payload.contentEquals(nxdomain))
    val ipv6src = byteArrayOf(0x20, 0x01, 0x0d, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)
    val ipv6dst = byteArrayOf(0x20, 0x01, 0x0d, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
    val ipv6 = IpUdpPackets.response(UdpPacket(true, ipv6src, ipv6dst, 44444, 53, dns), nxdomain)
    val parsed6 = IpUdpPackets.parse(ipv6) ?: error("IPv6 output parse failed")
    check(parsed6.sourcePort == 53 && parsed6.payload.contentEquals(nxdomain))
    check(CountdownMath.split(86_400_000 + 3_600_000 + 61_005).let {
        it.days == 1L && it.hours == 1L && it.minutes == 1L && it.seconds == 1L && it.milliseconds == 5L
    })
    check(com.cleannet.shield.filter.EncryptedDnsPolicy.isKnownResolver("DNS.GOOGLE."))
    check(com.cleannet.shield.filter.EncryptedDnsPolicy.isKnownResolver("mozilla.cloudflare-dns.com"))
    check(!com.cleannet.shield.filter.EncryptedDnsPolicy.isKnownResolver("cloudflare.com"))
    check(!com.cleannet.shield.filter.EncryptedDnsPolicy.isKnownResolver("dns.google.example"))
    hardeningChecks()
    println("12 groups of smoke assertions passed: normalization, lists, suffixes, overrides, DNS, NXDOMAIN, IPv4, IPv6, countdown")
}
