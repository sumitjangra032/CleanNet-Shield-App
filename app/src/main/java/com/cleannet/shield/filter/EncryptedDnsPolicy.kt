package com.cleannet.shield.filter

/** Dedicated public resolver endpoints, not CDN ranges. Other endpoints remain out of scope. */
object EncryptedDnsPolicy {
    private val endpoints = DomainFilter(listOf(
        "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
        "dns.quad9.net", "dns.nextdns.io", "dns.adguard-dns.com", "doh.opendns.com",
        "doh.cleanbrowsing.org", "doh.mullvad.net", "dns.controld.com", "doh.libredns.gr", "doh.dns.sb"
    ))
    val dedicatedResolverIps = listOf(
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002", "2606:4700:4700::1113", "2606:4700:4700::1003",
        "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"
    )
    fun isKnownResolver(domain: String): Boolean = endpoints.isBlocked(domain)
}
