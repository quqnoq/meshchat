package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ExchangeLimitsTest {
    private class Clock(var ns: Long = 1_000_000_000L) {
        fun advanceMs(ms: Long) {
            ns += ms * 1_000_000L
        }
    }

    @Test
    fun lineClockIsQuietWhenNoLineIsInProgress() {
        val c = Clock()
        val lc = LineClock { c.ns }
        c.advanceMs(10 * 60_000L)
        assertFalse(lc.stalled(15_000L))
    }

    @Test
    fun lineClockTripsOnlyAfterTheLimitOnceALineHasStarted() {
        val c = Clock()
        val lc = LineClock { c.ns }
        lc.lineStarted()
        c.advanceMs(14_999L)
        assertFalse(lc.stalled(15_000L))
        c.advanceMs(2L)
        assertTrue(lc.stalled(15_000L))
    }

    @Test
    fun finishingALineResetsTheClock() {
        val c = Clock()
        val lc = LineClock { c.ns }
        lc.lineStarted()
        c.advanceMs(20_000L)
        assertTrue(lc.stalled(15_000L))
        lc.lineDone()
        assertFalse(lc.stalled(15_000L))
        lc.lineStarted()
        c.advanceMs(1_000L)
        assertFalse(lc.stalled(15_000L))
    }

    @Test
    fun lineClockWorksEvenIfTheClockReadsZero() {
        val lc = LineClock { 0L }
        lc.lineStarted()
        // A start time of 0 would mean "no line in progress"; it must still count as started.
        assertFalse(lc.stalled(15_000L))
    }

    @Test
    fun aPeerGetsItsBurstThenIsRefusedThenRefills() {
        val c = Clock()
        val b = PeerBuckets(burst = 4, perSec = 2.0) { c.ns }
        repeat(4) { assertTrue(b.tryTake("AA:AA")) }
        assertFalse(b.tryTake("AA:AA"))
        c.advanceMs(500L) // one token
        assertTrue(b.tryTake("AA:AA"))
        assertFalse(b.tryTake("AA:AA"))
    }

    @Test
    fun oneFloodingPeerDoesNotUseUpAnotherPeersBudget() {
        val c = Clock()
        val b = PeerBuckets(burst = 3, perSec = 1.0) { c.ns }
        repeat(100) { b.tryTake("flooder") }
        assertFalse(b.tryTake("flooder"))
        repeat(3) { assertTrue(b.tryTake("honest")) }
    }

    @Test
    fun tokensNeverExceedTheBurst() {
        val c = Clock()
        val b = PeerBuckets(burst = 2, perSec = 10.0) { c.ns }
        assertTrue(b.tryTake("p"))
        c.advanceMs(60_000L)
        assertTrue(b.tryTake("p"))
        assertTrue(b.tryTake("p"))
        assertFalse(b.tryTake("p"))
    }

    @Test
    fun theTableStaysBoundedAndIdlePeersAreForgotten() {
        val c = Clock()
        val b = PeerBuckets(burst = 1, perSec = 0.0, idleMs = 1_000L, maxPeers = 3) { c.ns }
        assertTrue(b.tryTake("a"))
        assertTrue(b.tryTake("b"))
        assertTrue(b.tryTake("c"))
        // Full of active peers: a new one is refused instead of growing the table.
        assertFalse(b.tryTake("d"))
        // After they have been idle for a while the table makes room again.
        c.advanceMs(2_000L)
        assertTrue(b.tryTake("d"))
        assertEquals(false, b.tryTake("d"))
    }
}
