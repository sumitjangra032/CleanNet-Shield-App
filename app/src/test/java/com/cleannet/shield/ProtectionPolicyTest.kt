package com.cleannet.shield

import org.junit.Assert.assertEquals
import org.junit.Test

class ProtectionPolicyTest {
    @Test fun strictLockHasExactlyThirtyDays() {
        assertEquals(30L, ProtectionPolicy.STRICT_LOCK_DAYS)
        assertEquals(2_592_000_000L, ProtectionPolicy.STRICT_LOCK_MILLIS)
    }

    @Test fun countdownSplitsMixedDuration() {
        val p = CountdownMath.split(86_400_000L + 3_600_000L + 120_000L + 4_567L)
        assertEquals(CountdownParts(1, 1, 2, 4, 567), p)
    }

    @Test fun negativeTimeClampsToZero() {
        assertEquals(CountdownParts(0, 0, 0, 0, 0), CountdownMath.split(-42))
    }

    @Test fun thirtyDaysHasNoOverflow() {
        assertEquals(CountdownParts(30, 0, 0, 0, 0), CountdownMath.split(ProtectionPolicy.STRICT_LOCK_MILLIS))
    }
}
