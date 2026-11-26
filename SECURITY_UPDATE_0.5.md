# Changes in 0.5

Modified: MainActivity.kt (single periodic scheduling, diagnostics, managed UI and system credential authentication); BlocklistUpdater.kt (no explicit retry, offline skip, persistent attempt gate); ShieldStore.kt (attempt record, diagnostics, reason logging); ShieldVpnService.kt (known resolver domain denial, preserve revocation warning); app/build.gradle.kts (version); AndroidManifest.xml (admin receiver); tools/test-engine.sh and EngineSmokeTest.kt (resolver matcher tests); README.md.
Added: filter/EncryptedDnsPolicy.kt; security/ManagedProtection.kt; res/xml/shield_admin.xml.

Not complete: full traffic TCP/UDP forwarding, arbitrary DoH/DoT prevention, full lockdown, separate app PIN/Keystore and biometric, device-owner provisioning/recovery tests, trusted time. No Android compilation or APK. Known hostname blocking only applies to DNS queries received by the local tunnel. System credential prompt is not independent app PIN authentication. Policy release after expiry requires user action. Android timing may defer periodic updates. Existing already-running legacy job may not stop instantly on upgrade. No explicit retry.
