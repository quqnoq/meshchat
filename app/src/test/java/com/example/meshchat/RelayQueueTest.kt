package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayQueueTest {
    private class Clock(var ms: Long = 1_000_000L)

    private fun queue(c: Clock, max: Int = 3, age: Long = 1_000L) =
        RelayQueue(max, age) { c.ms }

    @Test
    fun keepsPacketsInTheOrderTheyArrived() {
        val c = Clock()
        val q = queue(c)
        q.put("a", "A")
        q.put("b", "B")
        assertEquals(listOf("A", "B"), q.snapshot())
        assertTrue(q.contains("a"))
        assertTrue(q.isNotEmpty())
    }

    @Test
    fun dropsTheOldestWhenFull() {
        val c = Clock()
        val q = queue(c, max = 3)
        for (k in listOf("a", "b", "c", "d")) q.put(k, k.uppercase())
        assertEquals(listOf("B", "C", "D"), q.snapshot())
        assertFalse(q.contains("a"))
    }

    @Test
    fun aPacketOlderThanTheLimitIsDroppedAndNotPassedOn() {
        val c = Clock()
        val q = queue(c, age = 1_000L)
        q.put("a", "A")
        c.ms += 1_000L // exactly at the limit: still kept
        assertEquals(listOf("A"), q.snapshot())
        c.ms += 1L
        assertEquals(emptyList<String>(), q.snapshot())
        assertFalse(q.contains("a"))
        assertFalse(q.isNotEmpty())
    }

    @Test
    fun onlyTheOldPacketsExpire() {
        val c = Clock()
        val q = queue(c, age = 1_000L)
        q.put("old", "O")
        c.ms += 600L
        q.put("new", "N")
        c.ms += 600L // old is 1200 ms, new is 600 ms
        assertEquals(listOf("N"), q.snapshot())
    }

    @Test
    fun rewritingAPacketKeepsItsPlaceAndItsOriginalTime() {
        val c = Clock()
        val q = queue(c, age = 1_000L)
        q.put("a", "A")
        q.put("b", "B")
        c.ms += 900L
        q.put("a", "A-ttl0") // must not make it younger
        assertEquals(listOf("A-ttl0", "B"), q.snapshot())
        c.ms += 200L
        assertEquals(emptyList<String>(), q.snapshot())
    }

    @Test
    fun theClockGoingBackwardsDoesNotDropAnything() {
        val c = Clock()
        val q = queue(c, age = 1_000L)
        q.put("a", "A")
        c.ms -= 10_000L
        assertEquals(listOf("A"), q.snapshot())
    }

    @Test
    fun anExpiredPacketCanBeQueuedAgainAsNew() {
        val c = Clock()
        val q = queue(c, age = 1_000L)
        q.put("a", "A")
        c.ms += 2_000L
        assertFalse(q.isNotEmpty())
        q.put("a", "A2")
        assertEquals(listOf("A2"), q.snapshot())
        assertEquals(1, q.size)
    }
}
