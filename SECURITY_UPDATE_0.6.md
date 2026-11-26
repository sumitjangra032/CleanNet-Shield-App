# CleanNet Shield v0.6 — hardened source preview

## Scope and current release gate
This is an incremental update to v0.5, not a verified production APK. The runtime has Kotlin/JDK but no Android SDK, Gradle distribution, Android dependencies or connected device. Direct GitHub and Google SDK DNS lookups failed. Public repository/documentation research was completed via web access, but external source/library cloning, Android compilation, lint and instrumentation were not possible. No APK is included. Do not rely on this version as guaranteed adult-content protection.

## Changes
- `network/DnsCodec.kt`: bounded DNS question and response parsing, echoed question/ID/type validation, compression loop rejection, answer-section CNAME/DNAME/SVCB/HTTPS target extraction, EDNS-size cap, SERVFAIL and TC responses.
- `network/ShieldVpnService.kt`: selective host routes for dedicated public DNS resolver addresses, protected connected upstream UDP sockets, randomized transaction IDs, bounded four-worker DNS queue, upstream resolver/network fallback, blocked alias checks, coordinated shutdown and output failure reporting. No full-device default route. TCP DNS clients and arbitrary encrypted DNS remain unsupported.
- `filter/EncryptedDnsPolicy.kt`: known resolver domains and 20 dedicated Google, Cloudflare and Quad9 IPv4/IPv6 addresses. Requests to other ports on these specific addresses are dropped; this intentionally also affects legitimate use of these addresses. No shared CDN network ranges are denied.
- `filter/DomainFilter.kt`: numeric-IP domain entry rejection.
- `storage/ShieldStore.kt`, `BlocklistUpdater.kt`: validated cache loading, synchronized log access, cached filter preservation, atomic file replacement, source count, one-source bootstrap if the first attempt has only one valid source. If an existing cache is present and any source fails, retain it. No new update triggers.
- `security/AppPin.kt`: 6–12 digit PIN verifier, PBKDF2-HMAC-SHA256, random salt, Android Keystore non-exportable HMAC key, constant-time comparison and persistent backoff. No PIN stored in plaintext. Device-authenticated PIN setup/recovery outside the strict period.
- `security/ManagedProtection.kt`: explicit Device Owner policy with app-only uninstall restriction, management journal and authenticated release after expiry. No lockdown or factory reset restrictions.
- `MainActivity.kt`, manifest: platform biometric/device credential authentication on Android 11+, device credentials on Android 10; PIN required for new strict sessions, dashboard diagnostics, system VPN settings, strict Private DNS configuration warning and screen-capture protection.
- `BUILD_APK_WINDOWS.cmd`, `tools/build-apk.ps1`, CI: Gradle 8.11.1 checksum-checked bootstrap, compile/test/lint, debug APK assembly and signature verification. Windows/CI workflows are unexecuted in this environment.

## User-approved update schedule
First app launch: a unique periodic WorkManager job is eligible immediately. Every 24 hours thereafter, best effort (OS scheduling can delay/skip). No manual update button, no explicit failure retry, no network/boot-triggered download. Offline first attempt is skipped until next scheduled cycle. Existing periodic job retained across relaunch; persistent timestamp guard suppresses duplicates. This schedule is independent of the 30-day strict lock.

## Tests executed here
`bash tools/test-engine.sh`: 12 original smoke-test groups and 14 additional hardening assertions, including 10,000 random/malformed inputs. These tests run only on the standalone Kotlin domain and packet logic, not Android APIs. XML parse, ZIP CRC and YAML structure checks also performed during packaging. JUnit hardening tests added for future CI. Android compilation, PIN/Keystore tests, network routing, boot, IPv6 reachability, battery, ColorOS, and APK generation remain unverified.

## Research and architectural decision
- Android VpnService: https://developer.android.com/reference/android/net/VpnService
- Device owner networking: https://developer.android.com/work/dpc/network-telephony
- RethinkDNS: https://github.com/celzero/rethink-app
- Firestack: https://github.com/celzero/firestack (full packet engine; API integration and license review required)
- NetGuard: https://github.com/M66B/NetGuard (full local firewall, GPL; no code imported)
- HaGeZi: https://github.com/hagezi/dns-blocklists
- StevenBlack: https://github.com/StevenBlack/hosts
- Resolver IPs: https://developers.google.com/speed/public-dns/docs/using ; https://developers.cloudflare.com/1.1.1.1/ip-addresses/ ; https://docs.quad9.net/services/
- AGP/Gradle: https://developer.android.com/build/releases/agp-8-9-0-release-notes ; https://gradle.org/release-checksums/
No third-party VPN source was copied or integrated. The existing split-tunnel architecture was preserved to avoid breaking normal internet traffic. A true production-grade anti-bypass release needs a tested full TCP/UDP IPv4/IPv6 packet-forwarding engine, DNS TCP handling, broader endpoint policy, explicit ECH/QUIC/custom proxy limitations, verified integration and licensing. Full-traffic VPN still cannot guarantee identification of all encrypted adult traffic. No Android normal application can enforce all-VPN coexistence or prevent uninstall.

## Device testing notes
Install only on a test phone. Set a screen lock, configure Android Private DNS to Automatic or Off, allow the first scheduled list download, set an application PIN, approve the VPN, enable Always-on VPN if desired. Never enable Block connections without VPN with this split tunnel. Test legal domains, synthetic test domains and resolver routes, network changes and reboot, Android settings and PIN/biometric failure, source failure/offline behavior. Managed Device Owner mode requires separate consent/provisioning (may require reset) and should be tested only on a spare device. Do not provision without understanding recovery and manual restriction release after expiry. A normal app can be force-stopped, replaced or uninstalled; cross-reboot offline clock tampering remains possible.
