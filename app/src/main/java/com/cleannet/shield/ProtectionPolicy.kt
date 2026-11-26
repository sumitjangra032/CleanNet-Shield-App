package com.cleannet.shield

import java.time.Duration

/** An immutable policy definition. This does NOT activate network protection. */
object ProtectionPolicy {
    const val STRICT_LOCK_DAYS: Long = 30
    const val STRICT_LOCK_MILLIS: Long = 30L * 24 * 60 * 60 * 1000
    val strictLockDuration: Duration = Duration.ofDays(STRICT_LOCK_DAYS)
}

data class CountdownParts(
    val days: Long,
    val hours: Long,
    val minutes: Long,
    val seconds: Long,
    val milliseconds: Long
)

/** Pure formatting/domain arithmetic; no reliance on wall-clock changes. */
object CountdownMath {
    fun split(remainingMillis: Long): CountdownParts {
        var remaining = remainingMillis.coerceAtLeast(0)
        val days = remaining / 86_400_000
        remaining %= 86_400_000
        val hours = remaining / 3_600_000
        remaining %= 3_600_000
        val minutes = remaining / 60_000
        remaining %= 60_000
        val seconds = remaining / 1_000
        val millis = remaining % 1_000
        return CountdownParts(days, hours, minutes, seconds, millis)
    }
}

/** Explicit states prevent a future dashboard from implying protection without a healthy VPN. */
enum class ProtectionStatus {
    NOT_CONFIGURED,
    PREPARING,
    ACTIVE,
    DEGRADED,
    STOPPED
}
