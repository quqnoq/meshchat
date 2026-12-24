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

// Decides whether a group message may be decrypted. Deriving its key is slow on purpose
// (Argon2id, 32 MiB), and anyone in range who knows the room name can send frames that
// pass the signature check. So each peer, and all peers together, get a limited number of
// attempts, and an attempt that failed is not repeated.
//
// A frame refused by the limit is not remembered, so it is tried again when it is offered
// later.
class GroupGate(
    peerBurst: Int = 32,
    peerPerSec: Double = 0.5,
    totalBurst: Int = 64,
    totalPerSec: Double = 1.0,
    private val maxFailed: Int = 1024,
    nowNs: () -> Long = { System.nanoTime() }
) {
    private val perPeer = PeerBuckets(peerBurst, peerPerSec, nowNs = nowNs)
    private val total = PeerBuckets(totalBurst, totalPerSec, nowNs = nowNs)
    private val failed = LinkedHashSet<String>()

    // `id` identifies the frame together with the passphrase it is tried with.
    fun admit(peer: String, id: String): Boolean {
        if (synchronized(failed) { id in failed }) return false
        return perPeer.tryTake(peer) && total.tryTake("all")
    }

    fun failed(id: String) {
        synchronized(failed) {
            failed.add(id)
            while (failed.size > maxFailed) failed.remove(failed.first())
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
