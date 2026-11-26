# CleanNet Shield 0.4 — DNS preview

Changes relative to the previous prototype:
- Blocking TUN reads instead of nonblocking busy-loop behavior; connected upstream UDP socket and DNS response flag check; malformed ordinary DNS questions dropped.
- In-app stopping permitted only after lock expiry; explicit new activation starts a fresh lock, ordinary service recovery does not renew an expired existing lock.
- Dashboard countdown refresh reduced when activity is not resumed; background updates scheduled with network constraints, initial update scheduled if no cache exists.
- Blocklist updater serialized, blocking downloads run on IO dispatcher; incomplete source updates preserve previous merged cache rather than shrinking coverage. Initial update requires both sources available.
- Cache read failure handled, cached domain count derived from actual in-memory index; boot checks cache file existence.
- Windows build script and pre-existing CI workflow provided. Neither executed in this environment.

Modified files: MainActivity.kt, BootReceiver.kt, network/ShieldVpnService.kt, network/DnsCodec.kt, storage/ShieldStore.kt, storage/BlocklistUpdater.kt, app/build.gradle.kts. Added BUILD_APK_WINDOWS.cmd and this report.

Verification: standalone Kotlin smoke tests passed (11 groups). Android compilation not executed: SDK/Gradle absent; download hosts fail DNS resolution. No APK produced. Device integration, network performance, and Android service lifecycle are unverified.

Not production-ready: DNS-only split tunnel; no full packet forwarding, TCP DNS, encrypted DNS interception, general VPN/proxy enforcement, PIN/biometric or Device Owner implementation. Strict lock is in-app only; cross-reboot wall-clock trust remains limited. Always-on and lockdown behavior needs separate device testing; lockdown can disrupt connectivity with this split-tunnel architecture. Do not enable lockdown until tested. No guaranteed battery impact or adult content coverage. Do not rely on this as sole protection.
