package com.example.meshchat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CarriedSeenTest {
    @Test
    fun rememberedForTheWholeValidTime() {
        val first = CarriedSeen(emptySet())
        assertTrue(first.add("a", 100))
        assertFalse(CarriedSeen(first.save()).add("a", 141))
        assertTrue(CarriedSeen(first.save()).add("a", 142))
    }
}
