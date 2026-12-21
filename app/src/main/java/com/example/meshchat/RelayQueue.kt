package com.example.meshchat

// The store-and-forward queue of packets this phone passes on to other phones.
//
// It holds at most maxEntries packets (the oldest is dropped first) and drops a packet once
// it has been in the queue for more than maxAgeMs. The time limit is safe because a packet
// that has been queued here for longer than the age phones accept (12 hours, plus a margin
// for clock differences) is certainly older than that, so every phone would refuse it anyway.
// Without it a packet that nobody asked for stayed in the queue, and was offered to every
// phone that connected, until 256 newer packets pushed it out.
//
// The class uses no Android types. The caller passes a clock that keeps counting while the
// phone sleeps and does not jump when the user changes the date, and locks on the queue
// object around every call (it does no locking of its own).
class RelayQueue(
    private val maxEntries: Int,
    private val maxAgeMs: Long,
    private val nowMs: () -> Long = { System.currentTimeMillis() }
) {
    private class Entry(var line: String, val addedMs: Long)

    private val map = LinkedHashMap<String, Entry>()

    val size: Int
        get() = map.size

    fun contains(key: String): Boolean = map.containsKey(key)

    // A new key is added at the end. An existing key keeps its place and its original time,
    // so rewriting a packet (for example to set its hop count to 0) does not make it younger.
    fun put(key: String, line: String) {
        val existing = map[key]
        if (existing != null) {
            existing.line = line
            return
        }
        map[key] = Entry(line, nowMs())
        while (map.size > maxEntries) {
            val first = map.keys.firstOrNull() ?: break
            map.remove(first)
        }
    }

    fun isNotEmpty(): Boolean {
        purgeExpired()
        return map.isNotEmpty()
    }

    // The packets still worth passing on, oldest first.
    fun snapshot(): List<String> {
        purgeExpired()
        return map.values.map { it.line }
    }

    private fun purgeExpired() {
        val now = nowMs()
        map.entries.removeAll { now - it.value.addedMs > maxAgeMs }
    }
}
