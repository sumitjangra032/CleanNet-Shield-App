package com.cleannet.shield.filter

import org.junit.Assert.*
import org.junit.Test

class DomainFilterTest {
    @Test fun suffixBoundariesAndOverrides() {
        val f = DomainFilter(setOf("adult.example"), setOf("safe.adult.example"), setOf("bad.safe.adult.example"))
        assertTrue(f.isBlocked("adult.example"))
        assertTrue(f.isBlocked("www.adult.example"))
        assertFalse(f.isBlocked("notadult.example"))
        assertFalse(f.isBlocked("safe.adult.example"))
        assertTrue(f.isBlocked("bad.safe.adult.example"))
    }
    @Test fun parsesCommonFormats() {
        val lines = sequenceOf("0.0.0.0 adult.example", "||example.adult^", "*.sub.example", "!comment")
        assertEquals(3, BlocklistParser.parse(lines).size)
    }
    @Test fun normalizeRejectsInvalid() {
        assertNull(Domains.normalize("spaced domain.com"))
        assertNull(Domains.normalize("example"))
        assertEquals("test.example", Domains.normalize("TEST.EXAMPLE."))
    }
}
