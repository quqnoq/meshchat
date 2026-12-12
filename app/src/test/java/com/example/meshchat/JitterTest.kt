package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class JitterTest {
    @Test
    fun offMeansNoDelay() {
        repeat(100) { assertEquals(0L, Jitter.delayMs(0)) }
    }

    @Test
    fun delaysStayInRangeAndVary() {
        for (level in 1 until Jitter.LEVELS.size) {
            val range = Jitter.LEVELS[level]
            val delays = List(500) { Jitter.delayMs(level) }
            assertTrue(delays.all { it >= range.first && it <= range.last })
            assertTrue(delays.toSet().size > 1)
        }
    }

    @Test
    fun unknownLevelFallsBackToTheDefault() {
        val range = Jitter.LEVELS[Jitter.DEFAULT_LEVEL]
        for (level in listOf(-1, 99)) {
            val delay = Jitter.delayMs(level)
            assertTrue(delay >= range.first && delay <= range.last)
        }
    }
}
