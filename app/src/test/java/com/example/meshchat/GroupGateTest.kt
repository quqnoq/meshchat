package com.example.meshchat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GroupGateTest {
    private var now = 0L
    private fun gate() = GroupGate(
        peerBurst = 2, peerPerSec = 1.0, totalBurst = 3, totalPerSec = 1.0,
        maxFailed = 2, nowNs = { now }
    )

    @Test
    fun onePeerCannotUseEverything() {
        val g = gate()
        assertTrue(g.admit("a", "1"))
        assertTrue(g.admit("a", "2"))
        assertFalse(g.admit("a", "3"))
        assertTrue(g.admit("b", "4"))
    }

    @Test
    fun totalIsLimitedAndRefills() {
        val g = gate()
        assertTrue(g.admit("a", "1"))
        assertTrue(g.admit("b", "2"))
        assertTrue(g.admit("c", "3"))
        assertFalse(g.admit("d", "4"))
        now += 1_000_000_000L
        assertTrue(g.admit("d", "4"))
    }

    @Test
    fun failedFrameIsNotTriedAgain() {
        val g = gate()
        g.failed("bad")
        assertFalse(g.admit("a", "bad"))
        assertTrue(g.admit("a", "good"))
    }
}
