package com.example.meshchat

// Limits for one Bluetooth exchange and for what one peer may offer. These classes use no
// Android types, so they can be unit-tested.

// Tells whether one line has been arriving for too long. A peer that sends a line one byte
// at a time can hold one of the few connection slots for the whole exchange timeout. The
// reader calls lineStarted() when the first character of a line arrives and lineDone()
// when the line is finished (or reading failed). A watchdog thread asks stalled().
//
// Time spent waiting for a line to START is not counted: a peer may pause before its first
// frame (building its announcement, or the random send delay). Only the time a single line
// takes to arrive is limited.
class LineClock(private val nowNs: () -> Long = { System.nanoTime() }) {
    // 0 means no line is in progress.
    @Volatile
    private var startNs = 0L

    fun lineStarted() {
        val now = nowNs()
        startNs = if (now == 0L) 1L else now
    }

    fun lineDone() {
        startNs = 0L
    }

    fun stalled(limitMs: Long): Boolean {
        val start = startNs
        return start != 0L && nowNs() - start > limitMs * 1_000_000L
    }
}

// A separate token bucket for every peer address. The app-wide limit on new packets is shared
// by all peers, so without this one peer could use all of it up and keep honest peers from
// being served. Each peer gets `burst` tokens and `perSec` more every second.
//
// Unknown peers are tracked up to `maxPeers`; entries unused for `idleMs` are dropped. When
// the table is full of active peers a new peer is refused instead of growing the table.
class PeerBuckets(
    private val burst: Int,
    private val perSec: Double,
    private val idleMs: Long = 120_000L,
    private val maxPeers: Int = 256,
    private val nowNs: () -> Long = { System.nanoTime() }
) {
    private class Bucket(var tokens: Double, var lastNs: Long)

    private val buckets = HashMap<String, Bucket>()

    fun tryTake(peer: String): Boolean = synchronized(buckets) {
        val now = nowNs()
        if (buckets.size >= maxPeers) {
            buckets.entries.removeAll { now - it.value.lastNs > idleMs * 1_000_000L }
        }
        var b = buckets[peer]
        if (b == null) {
            if (buckets.size >= maxPeers) return@synchronized false
            b = Bucket(burst.toDouble(), now)
            buckets[peer] = b
        }
        b.tokens = minOf(burst.toDouble(), b.tokens + (now - b.lastNs) / 1e9 * perSec)
        b.lastNs = now
        if (b.tokens < 1.0) {
            false
        } else {
            b.tokens -= 1.0
            true
        }
    }
}

// Which pasted messages were already opened, kept a little longer (41 hours) than such a
// message stays valid. Each entry is "hash|hour".
class CarriedSeen(saved: Set<String>, private val keepHours: Long = 41L, private val max: Int = 2048) {
    private val entries = LinkedHashMap<String, Long>()

    init {
        saved.mapNotNull { raw ->
            val i = raw.lastIndexOf('|')
            val hour = if (i > 0) raw.substring(i + 1).toLongOrNull() else null
            if (hour == null) null else raw.substring(0, i) to hour
        }.sortedBy { it.second }.forEach { entries[it.first] = it.second }
    }

    fun add(id: String, nowHour: Long): Boolean {
        entries.values.removeAll { nowHour - it > keepHours }
        if (id in entries) return false
        entries[id] = nowHour
        while (entries.size > max) entries.remove(entries.keys.first())
        return true
    }

    fun save(): Set<String> = entries.map { "${it.key}|${it.value}" }.toSet()
}
