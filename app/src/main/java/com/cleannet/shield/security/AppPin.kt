package com.cleannet.shield.security

import android.content.Context
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** Device-local PIN verifier: random salt, PBKDF2 and non-exportable Keystore HMAC key. */
class AppPin(private val context: Context) {
    private val prefs = context.getSharedPreferences("shield_pin_v1", Context.MODE_PRIVATE)
    val configured get() = prefs.contains("verifier")
    private val alias = "cleannet.shield.pin.hmac.v1"
    enum class Result { VERIFIED, WRONG, THROTTLED, UNAVAILABLE }
    private fun bootCount() = android.provider.Settings.Global.getInt(context.contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1)
    private fun key(create: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(alias, null) as? SecretKey
        if (existing != null) return existing
        check(create) { "PIN key unavailable" }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).build())
        }.generateKey()
    }
    private fun derive(pin: CharArray, salt: ByteArray, create: Boolean): ByteArray {
        val spec = PBEKeySpec(pin, salt, 210_000, 256)
        val digest = try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded }
            finally { spec.clearPassword() }
        return try { Mac.getInstance("HmacSHA256").apply { init(key(create)); update(salt) }.doFinal(digest) }
            finally { digest.fill(0) }
    }
    @Synchronized fun set(pin: CharArray): Boolean = try {
        require(pin.size in 6..12 && pin.all { it in '0'..'9' })
        val salt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val verifier = derive(pin, salt, true)
        prefs.edit().putString("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString("verifier", Base64.encodeToString(verifier, Base64.NO_WRAP))
            .remove("failed").remove("wait_elapsed").remove("wait_wall").commit()
    } catch (_: Exception) { false } finally { pin.fill('\u0000') }
    @Synchronized fun verify(pin: CharArray): Result = try {
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val boot = bootCount()
        val sameBoot = boot >= 0 && boot == prefs.getInt("wait_boot", -1)
        if (if (sameBoot) elapsed < prefs.getLong("wait_elapsed", 0) else now < prefs.getLong("wait_wall", 0)) Result.THROTTLED
        else if (!configured || pin.size !in 6..12 || pin.any { it !in '0'..'9' }) Result.WRONG
        else {
            val salt = Base64.decode(prefs.getString("salt", null) ?: error("Missing salt"), Base64.NO_WRAP)
            val expected = Base64.decode(prefs.getString("verifier", null) ?: error("Missing verifier"), Base64.NO_WRAP)
            val candidate = derive(pin, salt, false)
            val match = MessageDigest.isEqual(candidate, expected)
            candidate.fill(0)
            if (match) {
                if (prefs.edit().remove("failed").remove("wait_elapsed").remove("wait_wall").commit()) Result.VERIFIED else Result.UNAVAILABLE
            } else {
                val count = (prefs.getInt("failed", 0) + 1).coerceAtMost(20)
                val delay = if (count >= 5) (30_000L shl (count - 5).coerceAtMost(5)) else 0L
                val persisted = prefs.edit().putInt("failed", count).putLong("wait_wall", now + delay)
                    .putLong("wait_elapsed", elapsed + delay).putInt("wait_boot", boot).commit()
                if (persisted) Result.WRONG else Result.UNAVAILABLE
            }
        }
    } catch (_: Exception) { Result.UNAVAILABLE } finally { pin.fill('\u0000') }
}
