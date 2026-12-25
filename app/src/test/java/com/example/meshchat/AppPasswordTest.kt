package com.example.meshchat

import org.junit.Assert.*
import org.junit.Test

class AppPasswordTest {
    @Test
    fun onlyTheSamePasswordMatches() {
        val stored = AppPassword.create("rahasia-banget")
        assertTrue(AppPassword.matches("rahasia-banget", stored))
        assertFalse(AppPassword.matches("rahasia-bange", stored))
        assertNotEquals(stored, AppPassword.create("rahasia-banget"))
        assertFalse(AppPassword.matches("rahasia-banget", "rusak"))
    }

    @Test
    fun wrongTriesAreSlowedDown() {
        assertEquals(0L, AppPassword.waitAfter(4))
        assertEquals(30_000L, AppPassword.waitAfter(5))
        assertEquals(60_000L, AppPassword.waitAfter(6))
        assertEquals(900_000L, AppPassword.waitAfter(1000))
    }
}
