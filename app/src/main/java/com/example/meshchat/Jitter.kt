package com.example.meshchat

import java.security.SecureRandom

// Random pause before queued messages are handed to a peer, so that the moment of
// forwarding is less tied to the moment of connecting.
object Jitter {
    // Level 0 is off. The values are the shortest and longest delay in milliseconds.
    val LEVELS = listOf(0..0, 100..300, 200..600, 400..900)
    const val DEFAULT_LEVEL = 2

    private val random = SecureRandom()

    fun delayMs(level: Int): Long {
        val range = LEVELS.getOrElse(level) { LEVELS[DEFAULT_LEVEL] }
        return (range.first + random.nextInt(range.last - range.first + 1)).toLong()
    }
}
